"""Tests for diagmunge.munge.dlf_to_pcap — DIAG capture → GSMTAP/Exported-PDU pcap.

Mirrors tests/test_diag_pcap.py (the private tool this publicly ports). Builds a
synthetic flat-DLF capture, drives the code, re-reads the pcap in pure Python.
"""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
from datetime import datetime
from pathlib import Path

import pytest

from diagmunge import gsmtap
from diaggrok.dlf import pack_records
from diagmunge.pcap import PcapWriter
from diaggrok.parsers.diag_0xb0c0 import (
    LTE_RRC_V20_CHANNEL_BCCH_DL_SCH,
    LTE_RRC_V20_CHANNEL_OFFSET,
    LTE_RRC_V20_CHANNEL_PCCH,
    LTE_RRC_V20_CHANNEL_UL_CCCH,
)

from diagmunge.munge import dlf_to_pcap

LOG_LTE_RRC_OTA_MSG = 0xB0C0
_V20_HEADER_SIZE = 19


def _make_v20_b0c0(channel_type, body, *, pci=0x64, earfcn=2300, sfn=512, subfn=3):
    # pci in hex: the synthetic-cell convention the shared PII gate's
    # earfcn-pci-pair rule (diaggrok.pii_scan) leaves alone.
    buf = bytearray(_V20_HEADER_SIZE)
    buf[0] = 20
    buf[1] = 15
    buf[2] = 0x30
    struct.pack_into("<H", buf, 4, pci)
    struct.pack_into("<H", buf, 6, earfcn)
    struct.pack_into("<H", buf, 8, (sfn << 4) | (subfn & 0xF))
    buf[10] = 1
    buf[LTE_RRC_V20_CHANNEL_OFFSET] = channel_type
    struct.pack_into("<H", buf, 17, len(body))
    return bytes(buf) + body


def _detection_primer(n=8):
    return [(LOG_LTE_RRC_OTA_MSG, 10 + i,
             _make_v20_b0c0(LTE_RRC_V20_CHANNEL_PCCH, b"")) for i in range(n)]


def test_diag_to_pcap_writes_gsmtap_frames(tmp_path):
    data = pack_records(_detection_primer() + [
        (LOG_LTE_RRC_OTA_MSG, 1000, _make_v20_b0c0(
            LTE_RRC_V20_CHANNEL_UL_CCCH, b"\xde\xad\xbe\xef")),
    ])
    out = tmp_path / "out.pcap"
    with open(out, "wb") as f:
        stats = dlf_to_pcap.diag_to_pcap(
            data, PcapWriter(f), frozenset({LOG_LTE_RRC_OTA_MSG}),
            base_epoch=1000.0)
    assert stats["written"] == 1
    assert stats["eligible"] == 9  # 8 primers (empty→encode_skipped) + 1 real
    assert stats["encode_skipped"] == 8


def test_distinct_channels_map_to_distinct_subtypes(tmp_path):
    data = pack_records(_detection_primer() + [
        (LOG_LTE_RRC_OTA_MSG, 1000, _make_v20_b0c0(
            LTE_RRC_V20_CHANNEL_UL_CCCH, b"\xde\xad")),
        (LOG_LTE_RRC_OTA_MSG, 2000, _make_v20_b0c0(
            LTE_RRC_V20_CHANNEL_BCCH_DL_SCH, b"\x11\x22")),
    ])
    out = tmp_path / "o.pcap"
    with open(out, "wb") as f:
        stats = dlf_to_pcap.diag_to_pcap(
            data, PcapWriter(f), frozenset({LOG_LTE_RRC_OTA_MSG}))
    assert stats["written"] == 2
    assert stats["by_sub"] == {
        gsmtap.GSMTAP_LTE_RRC_SUB_UL_CCCH: 1,
        gsmtap.GSMTAP_LTE_RRC_SUB_BCCH_DL_SCH: 1,
    }


def test_pcapsink_declines_empty_pdu():
    from types import SimpleNamespace
    sink = dlf_to_pcap.PcapSink(writer=None)
    # channel_name maps to a sub-type but msg_data empty -> gsmtap.encode None
    rec = SimpleNamespace(msg_data=b"", channel_name="PCCH", earfcn=0, sfn=0)
    assert sink.write_record(0xB0C0, 0.0, rec) is False
    assert sink.encode_skipped == 1


def _iter_pcap_gsmtap(pcap_bytes):
    assert struct.unpack_from("<I", pcap_bytes, 0)[0] == 0xA1B2C3D4
    off, n = 24, len(pcap_bytes)
    while off + 16 <= n:
        _s, _u, incl, _o = struct.unpack_from("<IIII", pcap_bytes, off)
        off += 16
        frame = pcap_bytes[off:off + incl]
        off += incl
        gh = frame[14 + 20 + 8: 14 + 20 + 8 + 16]
        yield struct.unpack_from("!B", gh, 2)[0], gh[12], frame[14 + 20 + 8 + 16:]


def _write_capture(tmp_path, records):
    cap = tmp_path / "capture.dlf"
    cap.write_bytes(pack_records(_detection_primer() + list(records)))
    return cap


def test_cli_default_output_name_and_frames(tmp_path):
    cap = _write_capture(tmp_path, [
        (LOG_LTE_RRC_OTA_MSG, 1000, _make_v20_b0c0(
            LTE_RRC_V20_CHANNEL_UL_CCCH, b"\xaa\xbb")),
    ])
    assert dlf_to_pcap.main([str(cap)]) == 0
    out = tmp_path / "capture.diaggrok.pcap"
    assert out.exists()
    frames = list(_iter_pcap_gsmtap(out.read_bytes()))
    assert len(frames) == 1
    assert frames[0] == (gsmtap.GSMTAP_TYPE_LTE_RRC,
                         gsmtap.GSMTAP_LTE_RRC_SUB_UL_CCCH, b"\xaa\xbb")


def test_ineligible_code_gives_header_only_pcap(tmp_path):
    cap = _write_capture(tmp_path, [(0x1234, 1000, b"\x00\x01\x02\x03")])
    out = tmp_path / "o.pcap"
    assert dlf_to_pcap.main([str(cap), "-o", str(out)]) == 0
    assert out.read_bytes()[:4] == b"\xd4\xc3\xb2\xa1"      # valid magic
    assert list(_iter_pcap_gsmtap(out.read_bytes())) == []
    # No NR frames -> the sibling .nr.pcap must not be left behind.
    assert not (tmp_path / "o.nr.pcap").exists()


def test_import_diagmunge_stays_diaggrok_free():
    # The core-import contract: `import diagmunge` must not pull diaggrok.
    # dlf_to_pcap imports diaggrok at top level, so munge/__init__ must not
    # eagerly import it. Assert the submodule is not auto-loaded.
    import importlib
    import sys as _sys
    # Restore the original modules afterwards. A test module that imported
    # diagmunge at collection holds the ORIGINAL objects; left purged, a later
    # `from diagmunge import DiagClient` inside a tool builds a second class, and
    # that test's monkeypatch on the first one silently misses: four
    # test_diag_ts_f_anchor_libusb_6539 tests dialled real libusb / TCP.
    saved = {k: v for k, v in _sys.modules.items() if k.startswith("diagmunge")}
    try:
        for m in list(saved):
            del _sys.modules[m]
        importlib.import_module("diagmunge")
        assert "diagmunge.munge.dlf_to_pcap" not in _sys.modules
        # The output framers import diaggrok.codes at top level, so the same rule
        # holds for them: `import diagmunge` must not load them either.
        for m in ("gsmtap", "gsmtap_sink", "exported_pdu"):
            assert f"diagmunge.{m}" not in _sys.modules
    finally:
        for m in [k for k in _sys.modules if k.startswith("diagmunge")]:
            del _sys.modules[m]
        _sys.modules.update(saved)


def test_runs_against_a_diaggrok_without_ts64_cal(tmp_path, monkeypatch, capsys):
    # The public diaggrok carve does not ship ts64_cal. dlf_to_pcap must still
    # import and convert there, on the synthetic monotonic clock, and say so.
    import importlib
    import sys as _sys
    monkeypatch.setitem(_sys.modules, "diaggrok.ts64_cal", None)
    monkeypatch.delitem(_sys.modules, "diagmunge.munge.dlf_to_pcap", raising=False)
    bare = importlib.import_module("diagmunge.munge.dlf_to_pcap")
    cap = _write_capture(tmp_path, [
        (LOG_LTE_RRC_OTA_MSG, 1000, _make_v20_b0c0(
            LTE_RRC_V20_CHANNEL_UL_CCCH, b"\xaa\xbb")),
    ])
    out = tmp_path / "o.pcap"
    assert bare.main([str(cap), "-o", str(out)]) == 0
    assert len(list(_iter_pcap_gsmtap(out.read_bytes()))) == 1
    assert "synthetic" in capsys.readouterr().err


def _one_frame_capture(tmp_path):
    return _write_capture(tmp_path, [
        (LOG_LTE_RRC_OTA_MSG, 1000, _make_v20_b0c0(
            LTE_RRC_V20_CHANNEL_UL_CCCH, b"\xaa\xbb")),
    ])


def test_no_gnss_anchor_says_the_clock_is_synthetic(tmp_path, capsys):
    # ts64_cal IS present, but the capture holds no 0x1476 record with a
    # valid GPS time. The frames get run-time stamps; stderr must say so.
    cap = _one_frame_capture(tmp_path)
    assert dlf_to_pcap.main([str(cap), "-o", str(tmp_path / "o.pcap")]) == 0
    err = capsys.readouterr().err
    assert "no 0x1476 record with a valid GPS time" in err
    assert "synthetic" in err


class _StubCal:
    rollover_cycles = 0
    rollover_suspect = False

    def __init__(self, calibrated, anchors=0, reject_reason=None):
        self.is_calibrated = calibrated
        self.num_anchors = anchors
        self.reject_reason = reject_reason

    def ts64_to_unix(self, ts64):
        return 1_700_000_000.0


def test_calibrated_capture_prints_no_synthetic_note(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(dlf_to_pcap, "build_calibrator",
                        lambda recs: _StubCal(True, anchors=150))
    cap = _one_frame_capture(tmp_path)
    assert dlf_to_pcap.main([str(cap), "-o", str(tmp_path / "o.pcap")]) == 0
    assert "synthetic" not in capsys.readouterr().err


def test_rejected_anchors_name_the_reject_reason(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(dlf_to_pcap, "build_calibrator",
                        lambda recs: _StubCal(False, anchors=3,
                                              reject_reason="drift out of range"))
    cap = _one_frame_capture(tmp_path)
    assert dlf_to_pcap.main([str(cap), "-o", str(tmp_path / "o.pcap")]) == 0
    err = capsys.readouterr().err
    assert "3 GNSS anchor(s) rejected: drift out of range" in err
    assert "synthetic" in err


def test_a_rolled_gps_week_is_named_and_the_era_hint_is_passed_on(tmp_path, monkeypatch, capsys):
    calls, hint = [], datetime(2030, 1, 1)

    def build(recs, **kw):
        calls.append(kw)
        cal = _StubCal(True, anchors=150)
        cal.rollover_suspect, cal.rollover_cycles = not kw, len(kw)
        return cal
    monkeypatch.setattr(dlf_to_pcap, "build_calibrator", build)
    cap, out = _one_frame_capture(tmp_path), str(tmp_path / "o.pcap")
    assert dlf_to_pcap.main([str(cap), "-o", out]) == 0
    assert "rollover suspected" in capsys.readouterr().err
    assert dlf_to_pcap.main([str(cap), "-o", out, "--era-hint", hint.date().isoformat()]) == 0
    assert "rollover corrected" in capsys.readouterr().err
    assert [k.get("era_hint") for k in calls] == [None, hint]


def test_explicit_synthetic_time_prints_no_note(tmp_path, capsys):
    # --synthetic-time is the user asking for it; no warning is owed.
    cap = _one_frame_capture(tmp_path)
    assert dlf_to_pcap.main([str(cap), "-o", str(tmp_path / "o.pcap"),
                             "--synthetic-time"]) == 0
    assert "no 0x1476" not in capsys.readouterr().err


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not on PATH")
def test_tshark_dissects_lte_rrc(tmp_path):
    cap = _write_capture(tmp_path, [
        (LOG_LTE_RRC_OTA_MSG, 1000, _make_v20_b0c0(
            LTE_RRC_V20_CHANNEL_BCCH_DL_SCH, bytes.fromhex("6003a0"))),
    ])
    out = tmp_path / "o.pcap"
    assert dlf_to_pcap.main([str(cap), "-o", str(out)]) == 0
    # An EMPTY Wireshark profile, not the host's: GSMTAP rides
    # UDP/4729, and a user Decode-As entry can unbind it.
    profile = tmp_path / "ws-empty-profile"
    profile.mkdir()
    res = subprocess.run(
        ["tshark", "-r", str(out), "-T", "fields", "-e", "_ws.col.Protocol"],
        capture_output=True, text=True,
        env={**os.environ, "WIRESHARK_CONFIG_DIR": str(profile)})
    assert "LTE RRC" in res.stdout or "lte" in res.stdout.lower(), res.stdout + res.stderr
