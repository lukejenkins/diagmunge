#!/usr/bin/env python3
"""dlf_to_pcap.py — write a Wireshark-readable pcap from a DIAG capture.

The public diagmunge front-end for DIAG → pcap (the offline sibling of
diaggulp's live --pcap-out). Decodes a DIAG/HDLC/DLF capture with diaggrok's
MIT/Apache-clean parsers and encapsulates GSMTAP-eligible records (LTE RRC/NAS)
into a classic .pcap on UDP/4729, plus a sibling Exported-PDU .nr.pcap for NR
signalling (NR RRC/NAS, link type 252). Wireshark (tshark) is an output oracle
only.

Usage:
    diagmunge-dlf-to-pcap capture.dlf
    diagmunge-dlf-to-pcap capture.hdlc.zst -o out.pcap
    diagmunge-dlf-to-pcap capture.dlf --log-code 0xB0C0
"""
from __future__ import annotations

import argparse
import bz2
import gzip
import lzma
import sys
from datetime import datetime
from pathlib import Path

import diaggrok
from diagmunge import exported_pdu, gsmtap
from diaggrok.dlf import iter_records, UnsupportedFormatError, UnknownFormatError
from diagmunge.pcap import PcapngWriter, PcapWriter, udp4_frame

# GNSS ts64->UTC calibration is OPTIONAL: a diaggrok without ts64_cal (the public
# carve does not ship it) still converts, on the synthetic monotonic clock that
# --synthetic-time selects explicitly.
try:
    from diaggrok.ts64_cal import build_calibrator
except ImportError:
    build_calibrator = None
try:
    from diaggrok.ts64_cal import rollover_note
except ImportError:                     # a diaggrok older than the rollover check
    rollover_note = None

_FRAME_STEP_S = 0.001  # 1 ms between successive synthetic-timestamp frames


def _uncalibrated_note(calibrator) -> str | None:
    """One stderr line saying why frame times fell back to the synthetic clock.

    None when the calibrator is usable. Without this, a capture whose 0x1476
    records hold no GPS fix (week 65535) got today's date on every frame, which
    looks exactly like a calibrated pcap.
    """
    if calibrator is None or calibrator.is_calibrated:
        return None
    if calibrator.num_anchors == 0:
        why = "no 0x1476 record with a valid GPS time"
    else:
        why = (f"{calibrator.num_anchors} GNSS anchor(s) rejected: "
               f"{calibrator.reject_reason or 'no usable fit'}")
    return (f"dlf_to_pcap: {why}; frame timestamps are synthetic "
            f"(run time, not capture time)")
_COMPRESSION_SUFFIXES = (".gz", ".bz2", ".xz", ".zst")
# ``.pcapng`` is the pcap-native DIAG capture container; ``iter_records`` refuses
# to deframe it, so a pcap capture is routed through diaggrok's DGE1-over-UDP
# reader (:func:`_iter_pcap_container_records`) instead. Listed here so
# ``_default_output`` strips the suffix for the output name.
_CAPTURE_SUFFIXES = (".dlf", ".hdlc", ".bin", ".qmdl", ".qmdl2", ".pcapng")


class PcapSink:
    """Encode one parsed DIAG record to a pcap frame in the right framing.

    GSMTAP-eligible codes (LTE) are UDP/4729-wrapped and written to ``writer``;
    Exported-PDU-eligible codes (NR) are written to ``nr_writer`` as raw
    Exported-PDU blocks. The two eligible-code sets are disjoint (LTE vs NR).
    This is the single seam shared by the offline batch driver and diaggulp's
    live path, so the two cannot drift.
    """

    def __init__(self, writer, *, nr_writer=None):
        self._writer = writer
        self._nr_writer = nr_writer
        self._nr_eligible = (exported_pdu.eligible_codes()
                             if nr_writer is not None else frozenset())
        self.written = 0
        self.nr_written = 0
        self.encode_skipped = 0
        self.nr_encode_skipped = 0
        self.by_sub: dict[int, int] = {}
        self.by_nr: dict[str, int] = {}

    def is_nr(self, log_code: int) -> bool:
        return self._nr_writer is not None and log_code in self._nr_eligible

    def write_record(self, log_code: int, ts_unix: float, record) -> bool:
        """Encode ``record`` and write one frame; return True if a frame was
        written, False if the encoder declined (empty PDU / unknown channel)."""
        if self.is_nr(log_code):
            frame = exported_pdu.encode(log_code, record)
            if frame is None:
                self.nr_encode_skipped += 1
                return False
            self._nr_writer.write_frame(ts_unix, frame.to_bytes())
            self.nr_written += 1
            self.by_nr[frame.dissector_name] = self.by_nr.get(frame.dissector_name, 0) + 1
            return True
        frame = gsmtap.encode(log_code, record)
        if frame is None:
            self.encode_skipped += 1
            return False
        wire = udp4_frame(frame.to_bytes(), dst_port=gsmtap.GSMTAP_UDP_PORT)
        if isinstance(self._writer, PcapngWriter):
            # pcapng carries the full EARFCN the 14-bit GSMTAP arfcn cannot.
            self._writer.write_frame(ts_unix, wire, comment=frame.channel_comment())
        else:
            self._writer.write_frame(ts_unix, wire)
        self.written += 1
        self.by_sub[frame.sub_type] = self.by_sub.get(frame.sub_type, 0) + 1
        return True


def _frame_ts(ts64, *, calibrator, base_epoch, counter):
    """Wall-clock UTC for a frame: calibrated ts64->UTC when available, else the
    synthetic ``base_epoch + counter * step`` monotonic fallback."""
    if calibrator is not None and calibrator.is_calibrated:
        unix = calibrator.ts64_to_unix(ts64)
        if unix is not None:
            return unix
    return base_epoch + counter * _FRAME_STEP_S


def diag_to_pcap(data, writer, wanted, base_epoch=0.0, nr_writer=None,
                 calibrator=None):
    """Decode ``data`` bytes and write GSMTAP (LTE) + Exported-PDU (NR) frames.

    Thin bytes-in wrapper over :func:`diag_to_pcap_records`: it feeds
    ``iter_records(data)`` — diaggrok's dependency-free flat-DLF / HDLC / qmdl2
    reader — so every caller that hands pre-read bytes is byte-for-byte unchanged.
    A pcap container cannot be routed through here (``iter_records`` recognises it
    but raises ``UnsupportedFormatError``); ``main`` sends a pcap capture through
    :func:`iter_capture_records_for_pcap` into :func:`diag_to_pcap_records`.

    Returns a stats dict: eligible/parse_failed/written/encode_skipped/
    nr_written/nr_encode_skipped plus by_sub/by_nr breakdowns.
    """
    return diag_to_pcap_records(iter_records(data), writer, wanted,
                                base_epoch=base_epoch, nr_writer=nr_writer,
                                calibrator=calibrator)


def diag_to_pcap_records(records, writer, wanted, base_epoch=0.0, nr_writer=None,
                         calibrator=None):
    """Encode a ``(log_code, ts64, payload)`` record stream to GSMTAP/Exported-PDU.

    The record-consuming core shared by the bytes path (:func:`diag_to_pcap`) and
    the pcap path (``main`` → :func:`iter_capture_records_for_pcap`) — reader-
    agnostic, so a pcap container's records encode identically to a flat-DLF's.

    Returns a stats dict: eligible/parse_failed/written/encode_skipped/
    nr_written/nr_encode_skipped plus by_sub/by_nr breakdowns.
    """
    sink = PcapSink(writer, nr_writer=nr_writer)
    stats = {"eligible": 0, "parse_failed": 0}
    for log_code, ts64, payload in records:
        if log_code not in wanted:
            continue
        stats["eligible"] += 1
        record = diaggrok.parse(log_code, ts64, payload)
        if record is None:
            stats["parse_failed"] += 1
            continue
        counter = sink.nr_written if sink.is_nr(log_code) else sink.written
        ts_unix = _frame_ts(ts64, calibrator=calibrator,
                            base_epoch=base_epoch, counter=counter)
        sink.write_record(log_code, ts_unix, record)
    stats.update(
        written=sink.written, encode_skipped=sink.encode_skipped,
        nr_written=sink.nr_written, nr_encode_skipped=sink.nr_encode_skipped,
        by_sub=sink.by_sub, by_nr=sink.by_nr)
    return stats


def _read_capture(path: Path) -> bytes:
    name = path.name
    if name.endswith(".bz2"):
        with bz2.open(path, "rb") as f:
            return f.read()
    if name.endswith(".gz"):
        with gzip.open(path, "rb") as f:
            return f.read()
    if name.endswith(".xz"):
        with lzma.open(path, "rb") as f:
            return f.read()
    if name.endswith(".zst"):
        import zstandard
        with open(path, "rb") as f:
            return zstandard.ZstdDecompressor().stream_reader(f).read()
    return path.read_bytes()


def _iter_pcap_container_records(cap: Path):
    """Yield ``(log_code, ts64, payload)`` from a pcap/pcapng CONTAINER.

    ``diaggrok.dlf.iter_records`` recognises a pcap container but raises
    ``UnsupportedFormatError`` — the dependency-free library reader does not take
    the DGE1-over-UDP carve. diaggrok's pcap-native
    :func:`diagmunge.diag_source.open_diag_source` does: it deframes the
    DGE1-over-UDP DIAG stream in a ``.pcap`` / ``.pcapng`` (optionally ``.zst``)
    container, streaming with constant memory, and yields a :class:`Record` whose
    ``log_time`` is the same ts64 ``iter_records`` reports (both come from
    ``diaggrok.hdlc.iter_log_records_stream``), so the GSMTAP timestamp / GNSS
    calibration semantics are preserved.

    Scope (the diagmunge / diaggrok inward-only dependency boundary): this
    fixes the FORMAT bug — a standalone
    ``.pcapng[.zst]`` container now converts. It does NOT chain a multi-part
    ``<stem>.<NN>.pcapng[.zst]`` *session*, because resolving one part into the
    ordered part set needs the tools-side ``pcap_part_key`` /
    ``resolve_capture_parts`` grammar, and diagmunge's only permitted cross-package
    edge is to diaggrok. Session chaining belongs to the capture-corpus tooling
    that owns the multi-part ``.NN.pcapng.zst`` layout, whereas this front-end
    converts an individual capture container.
    """
    from diagmunge.diag_source import open_diag_source
    for rec in open_diag_source(str(cap)):
        yield rec.log_code, rec.log_time, rec.payload


def iter_capture_records_for_pcap(cap: Path, data=None):
    """Yield ``(log_code, ts64, payload)`` for ``cap`` — pcap-container-aware.

    The record source ``main`` feeds the encoder. A **pcap** capture routes
    through :func:`_iter_pcap_container_records` (diaggrok's DGE1-over-UDP reader);
    a **non-pcap** capture (.dlf / .hdlc / .qmdl / .bin, any compression) is read
    byte-for-byte as before via :func:`diaggrok.dlf.iter_records`.

    ``data`` is ``cap``'s already-read bytes, passed by ``main`` so the pcap sniff
    and a non-pcap decode reuse one read; when ``None`` the bytes are read here
    (the test seam).
    """
    from diaggrok.dlf import _looks_like_pcap
    cap = Path(cap)
    if data is None:
        data = _read_capture(cap)
    if _looks_like_pcap(data):
        yield from _iter_pcap_container_records(cap)
    else:
        yield from iter_records(data)


def _default_output(path: Path) -> Path:
    name = path.name
    for suffix in _COMPRESSION_SUFFIXES:
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    for suffix in _CAPTURE_SUFFIXES:
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    return path.parent / (name + ".diaggrok.pcap")


def _nr_output(gsmtap_out: Path) -> Path:
    """``foo.diaggrok.pcap`` -> ``foo.diaggrok.nr.pcap`` (sibling NR pcap).

    NR rides Exported-PDU (link type 252), which cannot share a pcap file with
    the GSMTAP path's Ethernet link type. Shared with diaggulp's live path.
    """
    name = gsmtap_out.name
    for suffix in (".pcapng", ".pcap"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    return gsmtap_out.parent / (name + ".nr.pcap")


def _open_outputs(out_path: Path, *, with_nr=True):
    """Open the GSMTAP writer (+ optional NR sibling). Returns
    (writer, nr_writer, files, nr_path)."""
    f = open(out_path, "wb")
    # A ``.pcapng`` output gets per-packet comments carrying the full LTE EARFCN,
    # which the 14-bit GSMTAP arfcn field cannot hold for bands 41/66/71.
    writer = (PcapngWriter(f, application="diagmunge dlf_to_pcap")
              if Path(out_path).suffix == ".pcapng" else PcapWriter(f))
    files = [f]
    nr_writer = None
    nr_path = None
    if with_nr:
        nr_path = _nr_output(out_path)
        nrf = open(nr_path, "wb")
        nr_writer = PcapWriter(nrf, linktype=exported_pdu.DLT_WIRESHARK_UPPER_PDU)
        files.append(nrf)
    return writer, nr_writer, files, nr_path


def _finalize_outputs(files, nr_path, nr_written) -> None:
    """Close writers; remove a header-only NR sibling (no NR frames)."""
    for fh in files:
        fh.close()
    if nr_path is not None and nr_written == 0:
        try:
            nr_path.unlink()
        except OSError:
            pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture", help="DIAG/HDLC/DLF capture (optionally compressed)")
    ap.add_argument("-o", "--output",
                    help="output .pcap (default <capture>.diaggrok.pcap); a "
                         ".pcapng path also writes a per-packet 'earfcn=<n>' "
                         "comment, the only place a band 41/66/71 EARFCN "
                         "survives")
    ap.add_argument("--log-code", action="append", metavar="CODE",
                    help="restrict to this hex log code (repeatable); "
                         "default = all pcap-eligible codes")
    ap.add_argument("--synthetic-time", action="store_true",
                    help="force synthetic monotonic frame timestamps; skip the "
                         "GNSS ts64->UTC calibration")
    ap.add_argument("--era-hint", type=datetime.fromisoformat, metavar="DATE",
                    help="a date near the capture's (YYYY-MM-DD), to correct a modem "
                         "whose GPS dates are 1024 weeks early")
    args = ap.parse_args(argv)

    cap = Path(args.capture)
    if not cap.exists():
        print(f"dlf_to_pcap: capture not found: {cap}", file=sys.stderr)
        return 2

    if args.log_code:
        try:
            wanted = frozenset(int(c, 16) for c in args.log_code)
        except ValueError:
            print(f"dlf_to_pcap: invalid --log-code: {args.log_code}", file=sys.stderr)
            return 2
        unknown = wanted - gsmtap.eligible_codes() - exported_pdu.eligible_codes()
        if unknown:
            codes = ", ".join(f"0x{c:04X}" for c in sorted(unknown))
            print(f"dlf_to_pcap: warning: no encoder for {codes}", file=sys.stderr)
    else:
        wanted = gsmtap.eligible_codes() | exported_pdu.eligible_codes()

    out = Path(args.output) if args.output else _default_output(cap)

    try:
        data = _read_capture(cap)
    except Exception as exc:  # noqa: BLE001 — surface any read/decompress error
        print(f"dlf_to_pcap: failed to read {cap}: {exc}", file=sys.stderr)
        return 1

    try:
        base_epoch = cap.stat().st_mtime
    except OSError:
        base_epoch = 0.0

    # Route the record read through the pcap-container-aware source. A pcap
    # capture is deframed via diaggrok's DGE1-over-UDP reader; a non-pcap capture
    # keeps the exact ``iter_records(data)`` path. One factory so the GNSS
    # calibration pass and the encode pass read the same record stream.
    def _records():
        return iter_capture_records_for_pcap(cap, data)

    calibrator = None
    try:
        if not args.synthetic_time:
            if build_calibrator is None:
                print("dlf_to_pcap: this diaggrok has no ts64_cal; frame "
                      "timestamps are synthetic", file=sys.stderr)
            else:
                # Passed only when given, so an older diaggrok still works.
                hint = {"era_hint": args.era_hint} if args.era_hint else {}
                calibrator = build_calibrator(_records(), **hint)
                note = _uncalibrated_note(calibrator)
                if note:
                    print(note, file=sys.stderr)
                elif rollover_note is not None and (note := rollover_note(calibrator)):
                    print(f"dlf_to_pcap: {note}", file=sys.stderr)

        writer, nr_writer, files, nr_path = _open_outputs(out)
    except (UnsupportedFormatError, UnknownFormatError) as exc:
        print(f"dlf_to_pcap: cannot decode {cap}: {exc}", file=sys.stderr)
        return 1
    try:
        stats = diag_to_pcap_records(_records(), writer, wanted,
                                     base_epoch=base_epoch,
                                     nr_writer=nr_writer, calibrator=calibrator)
    except (UnsupportedFormatError, UnknownFormatError) as exc:
        _finalize_outputs(files, nr_path, 0)
        print(f"dlf_to_pcap: cannot decode {cap}: {exc}", file=sys.stderr)
        return 1
    _finalize_outputs(files, nr_path, stats["nr_written"])

    if stats["written"] == 0:
        print(f"dlf_to_pcap: WARNING: no GSMTAP frames written (header-only "
              f"pcap) -> {out}", file=sys.stderr)
    sub = ", ".join(f"sub{s}={n}" for s, n in sorted(stats["by_sub"].items())) or "none"
    print(f"dlf_to_pcap: {stats['written']} frames -> {out} "
          f"(eligible={stats['eligible']}, parse_failed={stats['parse_failed']}, "
          f"encode_skipped={stats['encode_skipped']}; {sub})", file=sys.stderr)
    if stats["nr_written"]:
        nr = ", ".join(f"{k}={v}" for k, v in sorted(stats["by_nr"].items()))
        print(f"dlf_to_pcap: {stats['nr_written']} NR frames -> {nr_path} ({nr})",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
