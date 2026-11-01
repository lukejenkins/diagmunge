"""Streaming, pcap-native DIAG record source.

Reads a pcap/pcapng (optionally .zst) capture and yields dual-timestamped
DIAG records with constant memory. The pcap is the archival master; no .dlf
is produced. Assembled from diaggulp (container I/O), diagmunge's DGE1
transport and diaggrok.hdlc (record framing) — no new framing here.

It lives in diagmunge, not diaggrok, because DGE1 is diagmunge's transport and
diaggrok never imports diagmunge. It needs diaggrok for HDLC framing
(the ``decode`` / ``munge`` extra). The F3 functions (:func:`open_f3_source`,
:func:`iter_packets_from_source`) also need ``diaggrok.f3correlate`` and import
it on first use, so the LOG-record path works against a diaggrok build that
ships only the decoders.
"""
from __future__ import annotations

import importlib.util
import sys
import tempfile
from pathlib import Path
from dataclasses import dataclass, replace
from types import ModuleType
from typing import Iterator, Optional, Sequence, Tuple, Union

from diaggrok import hdlc

from .transport import Dge1SeqTracker, parse_dge1_header


def _default_scratch_dir() -> str:
    """The sanctioned scratch dir when the full diaggrok is installed (never
    tmpfs); the system temp dir on a decoders-only diaggrok."""
    try:
        from diaggrok import paths  # noqa: PLC0415 - absent from a decoders-only build
    except ImportError:
        return tempfile.gettempdir()
    return str(paths.scratch_dir())


def _repo_tools_diaggulp() -> Path:
    """The diaggulp script of a source checkout; only diaggrok.paths knows the
    checkout root, so this raises ModuleNotFoundError without it."""
    from diaggrok import paths  # noqa: PLC0415
    return paths._repo_root() / "tools" / "diaggulp.py"

# ``diaggulp`` supplies the container I/O (``iter_udp_payloads``: pcap / pcapng,
# optionally .zst). It is imported lazily, at first use, and accepted only if it
# actually carries that API: in a source checkout a bare ``import diaggulp`` can
# fail outright, or bind to an empty namespace package of the same name, so the
# fallback loads the checkout's diaggulp script by file path.
_DIAGGULP_API = "iter_udp_payloads"
_diaggulp_mod: Optional[ModuleType] = None


def _load_diaggulp_from_tools() -> ModuleType:
    """Load a source checkout's diaggulp script and register it as ``diaggulp``.

    The script imports only ``diagmunge`` and the stdlib / ``zstandard``, so a
    file-location import resolves without its directory on ``sys.path``.
    Registering the result in ``sys.modules['diaggulp']`` replaces any empty
    namespace-package binding, so a later ``import diaggulp`` sees the real
    module too.
    """
    tools_file = _repo_tools_diaggulp()
    spec = importlib.util.spec_from_file_location("diaggulp", tools_file)
    if spec is None or spec.loader is None:  # pragma: no cover - defensive
        raise ModuleNotFoundError(
            f"diagmunge.diag_source: cannot locate diaggulp at {tools_file}"
        )
    module = importlib.util.module_from_spec(spec)
    sys.modules["diaggulp"] = module  # register before exec (self-reference safe)
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop("diaggulp", None)
        raise
    return module


def _diaggulp() -> ModuleType:
    """Return the ``diaggulp`` container-I/O module, importing it on first use.

    See the module-level note: a plain ``import diaggulp`` may fail *or* bind to
    an empty namespace package, so we validate that the
    module carries :data:`_DIAGGULP_API` and fall back to the file load if not.
    """
    global _diaggulp_mod
    if _diaggulp_mod is not None:
        return _diaggulp_mod
    try:
        import diaggulp as candidate  # noqa: PLC0415 - lazy by design
    except ModuleNotFoundError:
        candidate = None
    if candidate is None or not hasattr(candidate, _DIAGGULP_API):
        candidate = _load_diaggulp_from_tools()
    _diaggulp_mod = candidate
    return candidate

# A DIAG source is EITHER a single capture path (legacy — one ``.dlf``/``.pcap``)
# OR an ordered sequence of part paths (the multi-part ``.pcapng.zst`` master).
DiagSource = Union[str, Sequence[str]]


@dataclass(frozen=True)
class Record:
    """One DIAG LOG record with both clocks and an optional part-set locator.

    ``log_time`` is the modem-internal ts64 from the record header. ``wire_ts``
    is the host wire-arrival time (ns) of the datagram carrying this record's
    terminating ``0x7E`` — ``None`` only on legacy ``.dlf`` inbound interop.
    ``ordinal`` is the 0-based record index (the source-agnostic locator, OQ#1).

    ``part_index`` / ``packet_index`` locate the datagram that carried this
    record's **first** byte, within the ordered part set — the pcap-native
    "packet X in part-file Y" locator. Both are ``None`` on a
    legacy single-path call (a bare ``str`` source), so existing callers are
    byte-for-byte unaffected. ``packet_index`` counts every payload
    ``diaggulp.iter_udp_payloads(part, port)`` yields for that part, so it
    round-trips back to the record by re-reading that part.
    """
    log_code: int
    log_time: int
    payload: bytes
    wire_ts: Optional[int]
    ordinal: int
    part_index: Optional[int] = None
    packet_index: Optional[int] = None


class _WireClock:
    __slots__ = ("current",)

    def __init__(self) -> None:
        self.current: Optional[int] = None


class _StartLoc:
    """Shared marker for the (part, packet) of the frame currently being flushed.

    The twin of :class:`_WireClock`: where ``_WireClock`` records the *terminating*
    datagram (read at record-yield time), this records the datagram holding the
    frame's *first* byte. It is stamped right before the completing frame chunk is
    yielded, so the lazy framer reads it for exactly that frame.
    """
    __slots__ = ("current",)

    def __init__(self) -> None:
        self.current: Optional[Tuple[int, int]] = None


def _normalize_source(source: DiagSource) -> Tuple[list, bool]:
    """Return ``(ordered_parts, attribute_locator)``.

    A bare ``str`` is the legacy single-capture path: one part, no locator
    (``part_index``/``packet_index`` stay ``None``). Any other sequence is a
    part set: locators are populated.
    """
    if isinstance(source, str):
        return [source], False
    parts = list(source)
    if not parts:
        raise ValueError("open_diag_source: empty part set")
    return parts, True


def open_diag_source(
    source: DiagSource,
    *,
    port: Optional[int] = None,
    scratch_dir: Optional[str] = None,
    hdlc_stats: Optional["hdlc.HdlcStats"] = None,
) -> Iterator[Record]:
    """Yield :class:`Record` for every DIAG LOG record in ``source``.

    ``source`` is either a single capture path (legacy — unchanged) or an ordered
    sequence of part paths (the multi-part pcap master). The parts are chained
    into ONE datagram stream *before* framing, so the single DGE1 sequence
    tracker, wire clock, and HDLC residual span the split between part N and
    N+1 — a record straddling that boundary reassembles from both parts.

    ``scratch_dir`` is where a ``.zst`` part is transiently decompressed; it
    defaults to the sanctioned scratch dir (never tmpfs). Parts
    decompress one-at-a-time, so peak extra disk is one decompressed part.

    ``hdlc_stats``: pass an :class:`~diaggrok.hdlc.HdlcStats` to
    collect the per-opcode / QSH / binding census on this same single streaming
    pass — the pcap-native equivalent of the whole-file walk's ``HdlcStats``.
    It is threaded straight into :func:`~diaggrok.hdlc.iter_log_records_stream`,
    which the framer already drives, so no extra pass is taken. When supplied,
    ``crc_census`` is enabled so ``opcode_frames_crc_ok`` populates too (the
    population count downstream reads); this is **stats-only** — ``verify_crc``
    stays ``False``, so the yielded record stream is byte-for-byte what it is
    without the argument. Leave it ``None`` (the default) and the census is
    skipped entirely, exactly as before — existing callers are unaffected.

    Constant memory: the only retained state is the bounded DGE1 window, one
    in-flight HDLC frame, and the single-frame residual.
    """
    parts, attribute = _normalize_source(source)
    if scratch_dir is None:
        scratch_dir = _default_scratch_dir()

    clock = _WireClock()
    start = _StartLoc()
    tracker = Dge1SeqTracker()

    def _framed_chunks() -> Iterator[bytes]:
        # We feed the framer ONE HDLC frame per chunk (splitting the DGE1-payload
        # stream on the unambiguous 0x7E delimiter ourselves) so a per-frame
        # start-locator can be stamped just before the frame is handed over. The
        # framer's output is identical for any chunking (its equivalence
        # contract), so records/ordinals/wire_ts are unchanged vs the old
        # per-datagram feed. ``0x7E`` inside a frame is byte-stuffed, so a literal
        # 0x7E is always a delimiter — the same invariant the framer relies on.
        frame_buf = bytearray()
        frame_start: Optional[Tuple[int, int]] = None  # None ⇔ frame_buf empty
        for part_index, path in enumerate(parts):
            for packet_index, (wire_ts, datagram) in enumerate(
                _diaggulp().iter_udp_payloads(path, port, scratch_dir=scratch_dir)
            ):
                parsed = parse_dge1_header(datagram)
                if parsed is None:
                    tracker.note_malformed()
                    continue
                payload, seq, restart = parsed
                if not tracker.track(seq, restart):
                    continue  # late/duplicate — matches udp-listen behavior
                # clock always reflects the current datagram, so a frame that
                # completes here (or the flushed tail) is attributed this
                # datagram's wire_ts — the terminating-datagram guarantee.
                clock.current = wire_ts
                segments = payload.split(b"\x7e")
                for i, seg in enumerate(segments):
                    is_last = i == len(segments) - 1
                    if frame_start is None and (seg or not is_last):
                        # first byte of a fresh frame lands in this datagram
                        frame_start = (part_index, packet_index)
                    frame_buf += seg
                    if not is_last:
                        # a delimiter followed ``seg`` — the frame is complete
                        start.current = frame_start
                        yield bytes(frame_buf) + b"\x7e"
                        frame_buf = bytearray()
                        frame_start = None
        if frame_buf:
            # unterminated trailing frame — let the framer's flush_tail process it
            start.current = frame_start
            yield bytes(frame_buf)

    for ordinal, (log_code, ts64, rec_payload) in enumerate(
        hdlc.iter_log_records_stream(
            _framed_chunks(),
            stats=hdlc_stats,
            crc_census=hdlc_stats is not None,
        )
    ):
        loc = start.current if attribute else None
        yield Record(
            log_code=log_code,
            log_time=ts64,
            payload=rec_payload,
            wire_ts=clock.current,
            ordinal=ordinal,
            part_index=loc[0] if loc else None,
            packet_index=loc[1] if loc else None,
        )


def iter_packets_from_source(
    source: DiagSource, codes, *, port: Optional[int] = None,
    scratch_dir: Optional[str] = None,
) -> Iterator["Packet"]:
    """Yield wire-stamped :class:`~diaggrok.f3correlate.Packet` for LOG records
    whose ``log_code`` is in ``codes``, streamed from the pcap master.

    The binary side of correlation: reuses :func:`open_diag_source` (which already
    attributes ``wire_ts`` per datagram) and re-shapes each :class:`Record` into a
    ``Packet``. ``version`` is the first payload byte, matching
    :func:`~diaggrok.f3correlate.iter_log_packets`. ``source`` accepts the same
    single-path-or-part-set forms as :func:`open_diag_source`.
    """
    from diaggrok.f3correlate import Packet  # noqa: PLC0415 - see module docstring
    want = set(codes)
    for rec in open_diag_source(source, port=port, scratch_dir=scratch_dir):
        if rec.log_code in want and rec.payload:
            yield Packet(
                ts=rec.log_time,
                code=rec.log_code,
                version=rec.payload[0],
                payload=rec.payload,
                wire_ts=rec.wire_ts,
            )


def iter_dge1_payloads(
    source: DiagSource,
    *,
    port: Optional[int] = None,
    scratch_dir: Optional[str] = None,
    with_part: bool = False,
) -> Iterator[tuple]:
    """Yield ``(wire_ts, dge1_payload)`` for each in-order, non-duplicate DGE1
    datagram in ``source`` — the shared deframe core beneath the F3 path.

    ``with_part=True`` yields ``(part_index, wire_ts, dge1_payload)`` instead —
    the index of the part the datagram was read from, so a carve can split its
    output per part (the overhang rule is in
    :mod:`diaggrok.part_artifacts`). Additive: the default shape is unchanged.

    ``source`` is a single capture path or an ordered part set, exactly as
    :func:`open_diag_source`. The parts are chained into ONE datagram stream, so
    a single :class:`Dge1SeqTracker` spans the split between part N and N+1 and a
    late/duplicate datagram is dropped identically to the udp-listen path. The
    yielded payloads are the raw ``0x7E``-delimited HDLC frame bytes (the F3
    tokenizer and the head-sample qdb matcher both consume this stream).

    Returns the shared tracker's ``gap_report()`` (via ``StopIteration.value``)
    so a consumer needing loss accounting (a black-box ``.dlf`` carve) can reuse this one deframe core instead of cloning it. This is
    additive and transparent to the F3 ``for``-loop callers, which ignore a
    generator's return value.

    Constant memory: the only retained state is the bounded DGE1 window; parts
    decompress one-at-a-time into ``scratch_dir`` (default sanctioned scratch,
    never tmpfs).
    """
    parts, _attribute = _normalize_source(source)
    if scratch_dir is None:
        scratch_dir = _default_scratch_dir()
    tracker = Dge1SeqTracker()
    for part_index, path in enumerate(parts):
        for wire_ts, datagram in _diaggulp().iter_udp_payloads(
            path, port, scratch_dir=scratch_dir
        ):
            parsed = parse_dge1_header(datagram)
            if parsed is None:
                tracker.note_malformed()
                continue
            payload, seq, restart = parsed
            if not tracker.track(seq, restart):
                continue
            if with_part:
                yield part_index, wire_ts, payload
            else:
                yield wire_ts, payload
    return tracker.gap_report()


def open_f3_source(
    source: DiagSource,
    qdb=None,
    *,
    port: Optional[int] = None,
    scratch_dir: Optional[str] = None,
    with_part: bool = False,
) -> Iterator:
    """Yield wire-stamped :class:`~diaggrok.f3correlate.F3Sample` from the pcap
    master — the F3 twin of :func:`open_diag_source`.

    ``with_part=True`` yields ``(part_index, sample)`` instead: the part whose
    datagram carried the sample's terminating ``0x7E``, stamped at the same point
    as ``wire_ts`` — the overhang rule of :mod:`diaggrok.part_artifacts`, so a
    frame straddling part N / N+1 is attributed once, to N+1. Additive:
    the default shape is unchanged.

    F3 frames (0x79 plaintext / 0x99 QSR4-terse, bare or 0x98-wrapped) are not
    0x10 LOG records, so :func:`iter_log_records_stream` skips them. We instead
    drive :func:`~diaggrok.f3correlate.iter_f3_samples_stream` with the same
    DGE1-deframed chunk stream (via :func:`iter_dge1_payloads`), sharing one
    :class:`_WireClock`: each pulled datagram stamps ``clock.current`` before its
    payload is fed to the F3 tokenizer, so a sample yielded while consuming that
    chunk is attributed that datagram's wire_ts (the datagram carrying the
    frame's terminating 0x7E) — the identical guarantee :func:`open_diag_source`
    relies on.

    ``source`` accepts the same single-path-or-part-set forms as
    :func:`open_diag_source`; a 0x99 frame straddling a part boundary reassembles
    because :func:`iter_f3_samples_stream` holds the trailing residual across the
    chained parts.
    """
    from diaggrok.f3correlate import iter_f3_samples_stream  # noqa: PLC0415
    clock = _WireClock()
    part = [0]

    def _chunks() -> Iterator[bytes]:
        for part_index, wire_ts, payload in iter_dge1_payloads(
            source, port=port, scratch_dir=scratch_dir, with_part=True
        ):
            clock.current = wire_ts
            part[0] = part_index
            yield payload

    for sample in iter_f3_samples_stream(_chunks(), qdb, flush_tail=True):
        sample = replace(sample, wire_ts=clock.current)
        yield (part[0], sample) if with_part else sample
