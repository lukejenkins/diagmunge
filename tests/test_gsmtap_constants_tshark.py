"""Black-box confirmation of every GSMTAP v2 constant diagmunge uses.

The GSMTAP constants in :mod:`diagmunge.gsmtap` are facts about the GSMTAP
protocol. This module grounds each one in Wireshark's own *output*, never in
any source file: the value strings and bitmasks tshark reports for its
``gsmtap.*`` fields (``tshark -G values`` / ``-G fields`` / ``-G decodes``), and
a round trip in which a pcap written by diagmunge (``GsmtapFrame.to_bytes`` +
``udp4_frame`` + ``PcapWriter``) is dissected by stock tshark under an empty
profile and the decoded version / header length / type / sub-type / ARFCN
flags are read back.

Constant                     tshark evidence
---------------------------  ---------------------------------------------------
GSMTAP_UDP_PORT = 4729       ``-G decodes``: ``udp.port 4729 gsmtap``
GSMTAP_VERSION = 2           round trip: ``gsmtap.version`` = 2, no
                             ``gsmtap.version.invalid``; a version-3 frame
                             gets ``gsmtap.version.invalid``
GSMTAP_HDR_LEN_WORDS = 4     round trip: "Header Length: 16 bytes"
GSMTAP_TYPE_LTE_RRC = 13     ``-G values``: ``gsmtap.type 13 "LTE RRC"``
GSMTAP_TYPE_LTE_NAS = 18     ``-G values``: ``gsmtap.type 18 "LTE NAS"``
GSMTAP_ARFCN_MASK = 0x3FFF   ``-G fields``: ``gsmtap.arfcn`` bitmask 0x3fff
GSMTAP_ARFCN_F_UPLINK        ``-G fields``: ``gsmtap.uplink`` bitmask 0x4000
GSMTAP_ARFCN_F_PCS           ``-G fields``: ``gsmtap.pcs_band`` bitmask 0x8000
GSMTAP_LTE_RRC_SUB_*         round trip: sub-type N dissects as the
                             ``lte-rrc.<CHANNEL>_Message_element`` it names
GSMTAP_LTE_NAS_PLAIN = 0     round trip: dissects byte-for-byte like an
                             Exported-PDU record naming ``nas-eps_plain``
GSMTAP_LTE_NAS_SEC_HEADER=1  same, against ``nas-eps``

Run it directly to reproduce: ``../../.venv/bin/python -m pytest -q
tests/test_gsmtap_constants_tshark.py`` from ``libs/diagmunge``. Skipped when
tshark is not on PATH.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

import pytest

from tshark_oracle import run_stock_tshark

from diagmunge import gsmtap
from diagmunge.exported_pdu import DLT_WIRESHARK_UPPER_PDU, exported_pdu_block
from diagmunge.gsmtap import GsmtapFrame
from diagmunge.pcap import PcapWriter, udp4_frame

pytestmark = pytest.mark.skipif(shutil.which("tshark") is None,
                                reason="tshark not on PATH")


def _tshark_g(report: str) -> list[list[str]]:
    """Rows of ``tshark -G <report>`` (tab-split) under an empty profile."""
    with tempfile.TemporaryDirectory(prefix="ws-empty-profile-") as cfg:
        env = {**os.environ, "WIRESHARK_CONFIG_DIR": cfg}
        out = subprocess.run(["tshark", "-G", report], capture_output=True,
                             text=True, timeout=120, env=env, check=True)
    return [line.split("\t") for line in out.stdout.splitlines()]


def _write_gsmtap(path, frames: list[GsmtapFrame]) -> None:
    with open(path, "wb") as f:
        w = PcapWriter(f)
        for i, fr in enumerate(frames):
            w.write_frame(1.0 + i, udp4_frame(fr.to_bytes(), gsmtap.GSMTAP_UDP_PORT))


def _fields(pcap, *fields: str) -> list[list[str]]:
    """Per-frame values of ``fields`` (one stock-tshark run per field)."""
    cols = []
    for field in fields:
        out = run_stock_tshark(pcap, field=field)
        assert out.returncode == 0, out.stderr
        cols.append(out.stdout.splitlines())
    return [list(row) for row in zip(*cols)]


# --- dissector tables: value strings and bitmasks -------------------------

def test_gsmtap_type_value_strings():
    values = {(r[1], r[2]): r[3] for r in _tshark_g("values")
              if len(r) >= 4 and r[0] == "V" and r[1] == "gsmtap.type"}
    assert values[("gsmtap.type", str(gsmtap.GSMTAP_TYPE_LTE_RRC))] == "LTE RRC"
    assert values[("gsmtap.type", str(gsmtap.GSMTAP_TYPE_LTE_NAS))] == "LTE NAS"


@pytest.mark.parametrize("field,const", [
    ("gsmtap.arfcn", "GSMTAP_ARFCN_MASK"),
    ("gsmtap.uplink", "GSMTAP_ARFCN_F_UPLINK"),
    ("gsmtap.pcs_band", "GSMTAP_ARFCN_F_PCS"),
])
def test_arfcn_bitmasks(field, const):
    masks = {r[2]: r[6] for r in _tshark_g("fields")
             if len(r) >= 7 and r[0] == "F" and r[2].startswith("gsmtap.")}
    assert int(masks[field], 16) == getattr(gsmtap, const)


def test_udp_port_binding():
    rows = _tshark_g("decodes")
    assert ["udp.port", str(gsmtap.GSMTAP_UDP_PORT), "gsmtap"] in [r[:3] for r in rows]


# --- round trip: diagmunge writes, tshark decodes -------------------------

def test_header_round_trip(tmp_path):
    pcap = tmp_path / "hdr.pcap"
    _write_gsmtap(pcap, [
        GsmtapFrame(type=gsmtap.GSMTAP_TYPE_LTE_RRC, sub_type=0,
                    payload=b"\x00" * 8, arfcn=100),
        GsmtapFrame(type=gsmtap.GSMTAP_TYPE_LTE_NAS, sub_type=0,
                    payload=b"\x07\x41", arfcn=100 | gsmtap.GSMTAP_ARFCN_F_UPLINK),
        GsmtapFrame(type=gsmtap.GSMTAP_TYPE_LTE_RRC, sub_type=0,
                    payload=b"\x00" * 8, arfcn=512 | gsmtap.GSMTAP_ARFCN_F_PCS),
    ])
    rows = _fields(pcap, "gsmtap.version", "gsmtap.hdr_len", "gsmtap.type",
                   "gsmtap.arfcn", "gsmtap.uplink", "gsmtap.pcs_band",
                   "gsmtap.version.invalid")
    hdr = str(gsmtap.GSMTAP_HDR_LEN_WORDS * 4)
    v = str(gsmtap.GSMTAP_VERSION)
    assert rows == [
        [v, hdr, str(gsmtap.GSMTAP_TYPE_LTE_RRC), "100", "0", "0", ""],
        [v, hdr, str(gsmtap.GSMTAP_TYPE_LTE_NAS), "100", "1", "0", ""],
        [v, hdr, str(gsmtap.GSMTAP_TYPE_LTE_RRC), "512", "0", "1", ""],
    ]


def test_version_3_is_not_dissected(tmp_path):
    """tshark knows only version 2: a v3 frame is flagged, so the GSMTAPv3
    constants cannot be confirmed this way (they stay unconfirmed)."""
    pcap = tmp_path / "v3.pcap"
    with open(pcap, "wb") as f:
        w = PcapWriter(f)
        v3 = gsmtap.GsmtapV3Frame(type=gsmtap.GSMTAPV3_TYPE_LTE_RRC, sub_type=0,
                                  payload=b"\x00" * 8)
        w.write_frame(1.0, udp4_frame(v3.to_bytes(), gsmtap.GSMTAP_UDP_PORT))
    rows = _fields(pcap, "gsmtap.version", "gsmtap.version.invalid")
    assert rows[0][0] == "3"
    assert rows[0][1] != ""


@pytest.mark.parametrize("const,element", [
    ("GSMTAP_LTE_RRC_SUB_DL_CCCH", "DL_CCCH"),
    ("GSMTAP_LTE_RRC_SUB_DL_DCCH", "DL_DCCH"),
    ("GSMTAP_LTE_RRC_SUB_UL_CCCH", "UL_CCCH"),
    ("GSMTAP_LTE_RRC_SUB_UL_DCCH", "UL_DCCH"),
    ("GSMTAP_LTE_RRC_SUB_BCCH_BCH", "BCCH_BCH"),
    ("GSMTAP_LTE_RRC_SUB_BCCH_DL_SCH", "BCCH_DL_SCH"),
    ("GSMTAP_LTE_RRC_SUB_PCCH", "PCCH"),
    ("GSMTAP_LTE_RRC_SUB_MCCH", "MCCH"),
])
def test_lte_rrc_sub_type_selects_channel(tmp_path, const, element):
    pcap = tmp_path / "rrc.pcap"
    _write_gsmtap(pcap, [GsmtapFrame(type=gsmtap.GSMTAP_TYPE_LTE_RRC,
                                     sub_type=getattr(gsmtap, const),
                                     payload=b"\x00" * 8)])
    out = run_stock_tshark(pcap, field=f"lte-rrc.{element}_Message_element")
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() != "", f"{const} did not dissect as {element}-Message"


# A plain Attach request, and the same wrapped in an integrity-protected-and-
# ciphered security header (MAC 0, SQN 1). The two NAS handles treat the second
# differently, which is what tells them apart.
_NAS_PLAIN = bytes.fromhex("0741")
_NAS_PROTECTED = bytes.fromhex("2700000000010741")


@pytest.mark.parametrize("const,dissector", [
    ("GSMTAP_LTE_NAS_PLAIN", "nas-eps_plain"),
    ("GSMTAP_LTE_NAS_SEC_HEADER", "nas-eps"),
])
def test_lte_nas_sub_type_selects_dissector(tmp_path, const, dissector):
    """GSMTAP LTE NAS sub-type N decodes exactly like an Exported-PDU record
    that names the stock dissector directly."""
    fields = ("nas-eps.security_header_type", "_ws.malformed")
    g_pcap = tmp_path / "nas_gsmtap.pcap"
    _write_gsmtap(g_pcap, [GsmtapFrame(type=gsmtap.GSMTAP_TYPE_LTE_NAS,
                                       sub_type=getattr(gsmtap, const), payload=pdu)
                           for pdu in (_NAS_PLAIN, _NAS_PROTECTED)])
    e_pcap = tmp_path / "nas_exp.pcap"
    with open(e_pcap, "wb") as f:
        w = PcapWriter(f, linktype=DLT_WIRESHARK_UPPER_PDU)
        for i, pdu in enumerate((_NAS_PLAIN, _NAS_PROTECTED)):
            w.write_frame(1.0 + i, exported_pdu_block(dissector, pdu))
    assert _fields(g_pcap, *fields) == _fields(e_pcap, *fields)


def test_lte_nas_handles_differ(tmp_path):
    """Guard for the test above: the two handles must decode the protected PDU
    differently, or the comparison would prove nothing."""
    pcap = tmp_path / "nas.pcap"
    with open(pcap, "wb") as f:
        w = PcapWriter(f, linktype=DLT_WIRESHARK_UPPER_PDU)
        for i, d in enumerate(("nas-eps_plain", "nas-eps")):
            w.write_frame(1.0 + i, exported_pdu_block(d, _NAS_PROTECTED))
    a, b = _fields(pcap, "nas-eps.security_header_type")
    assert a != b
