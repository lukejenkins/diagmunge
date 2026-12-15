"""LTE EARFCNs that the 14-bit GSMTAP v2 ``arfcn`` field cannot hold.

GSMTAP's ``arfcn`` is a u16 whose top two bits are flags (``0x8000`` PCS,
``0x4000`` uplink, ``GSMTAP_ARFCN_MASK = 0x3FFF``; tshark's gsmtap.pcs_band /
gsmtap.uplink / gsmtap.arfcn bitmasks, test_gsmtap_constants_tshark.py). The old encoder
passed any EARFCN up to 65535 through, so band 41's 39650 (``0x9AE2``) dissected
as a *PCS* channel 6882, and zeroed anything above 65535, so every band 66/71
cell exported as channel 0 with no other trace. Now the header gets 0 for any
EARFCN of 16384+, and the full value rides on ``GsmtapFrame.earfcn`` into a
pcapng per-packet comment (``earfcn=<n>``) that Wireshark shows and filters on.
"""
from __future__ import annotations

import io
import shutil

import pytest

from tshark_oracle import run_stock_tshark

from diagmunge import gsmtap
from diagmunge.munge.dlf_to_pcap import PcapSink, _nr_output, _open_outputs
from diagmunge.pcap import PcapngWriter, PcapWriter, udp4_frame
from diaggrok.parsers.diag_0xb0c0 import Diag0xB0C0

# Synthetic: each band's lowest downlink EARFCN, not a captured cell.
BAND66 = 66436
BAND71 = 68586
BAND41 = 39650   # 0x9AE2: would set the PCS flag
_needs_tshark = pytest.mark.skipif(shutil.which("tshark") is None,
                                   reason="tshark not on PATH")


def _b0c0(earfcn: int) -> Diag0xB0C0:
    return Diag0xB0C0(
        log_time=0, version=20, rrc_release=15, channel_type=0x09,
        channel_name="DL-DCCH", pci=1, earfcn=earfcn, sfn=100, subfn=0,
        pdu_number=1, msg_length=2, msg_data=b"\xab\xcd",
    )


# --- encoder ---------------------------------------------------------------

@pytest.mark.parametrize("earfcn", [BAND66, BAND71, BAND41, 16384, 0x4000 | 300,
                                    65535])
def test_earfcn_of_16384_or_more_never_reaches_the_header(earfcn):
    frame = gsmtap.encode_0xb0c0(_b0c0(earfcn))
    assert frame.arfcn == 0
    hdr_arfcn = int.from_bytes(frame.to_bytes()[4:6], "big")
    assert hdr_arfcn & (gsmtap.GSMTAP_ARFCN_F_PCS | gsmtap.GSMTAP_ARFCN_F_UPLINK) == 0
    assert hdr_arfcn == 0


@pytest.mark.parametrize("earfcn", [BAND66, BAND71, BAND41, 16384, 2300, 0])
def test_full_earfcn_is_carried_on_the_frame(earfcn):
    frame = gsmtap.encode_0xb0c0(_b0c0(earfcn))
    assert frame.earfcn == earfcn
    assert frame.channel_comment() == f"earfcn={earfcn}"


def test_14_bit_max_is_still_written_to_the_header():
    assert gsmtap.encode_0xb0c0(_b0c0(16383)).arfcn == 16383
    assert gsmtap.encode_0xb0c0(_b0c0(2300)).arfcn == 2300


def test_earfcn_is_not_serialised_so_header_bytes_are_unchanged_for_in_range():
    # The new field is metadata only: a 2300 frame is byte-identical to the
    # encoding from before the fix. The diagspec C++ leg pins these bytes.
    frame = gsmtap.encode_0xb0c0(_b0c0(2300))
    assert len(frame.to_bytes()) == 16 + 2
    assert frame.to_bytes()[4:6] == (2300).to_bytes(2, "big")


def test_negative_earfcn_has_no_comment():
    frame = gsmtap.encode_0xb0c0(_b0c0(-1))
    assert frame.arfcn == 0 and frame.earfcn is None
    assert frame.channel_comment() is None


def test_frames_without_an_earfcn_have_no_comment():
    assert gsmtap.GsmtapFrame(type=1, sub_type=0, payload=b"").channel_comment() is None


# --- dlf_to_pcap sink ------------------------------------------------------

class _CapturingWriter:
    def __init__(self):
        self.calls = []

    def write_frame(self, ts, frame, comment=None, interface_id=0):
        self.calls.append(comment)


def test_pcapng_sink_writes_the_earfcn_comment(tmp_path):
    out = tmp_path / "x.pcapng"
    writer, nr_writer, files, nr_path = _open_outputs(out, with_nr=False)
    assert isinstance(writer, PcapngWriter)
    sink = PcapSink(writer)
    assert sink.write_record(0xB0C0, 1.0, _b0c0(BAND66))
    for f in files:
        f.close()
    assert f"earfcn={BAND66}".encode() in out.read_bytes()


def test_classic_pcap_output_is_unchanged(tmp_path):
    out = tmp_path / "x.pcap"
    writer, _nr, files, _p = _open_outputs(out, with_nr=False)
    assert type(writer) is PcapWriter
    PcapSink(writer).write_record(0xB0C0, 1.0, _b0c0(BAND66))
    for f in files:
        f.close()
    assert b"earfcn=" not in out.read_bytes()


def test_nr_sibling_of_a_pcapng_output_drops_the_pcapng_suffix(tmp_path):
    assert _nr_output(tmp_path / "a.diaggrok.pcapng").name == "a.diaggrok.nr.pcap"
    assert _nr_output(tmp_path / "a.diaggrok.pcap").name == "a.diaggrok.nr.pcap"


# --- stock-tshark oracle ---------------------------------------------------

def _pcapng_of(tmp_path, frames_and_comments):
    path = tmp_path / "t.pcapng"
    with open(path, "wb") as f:
        w = PcapngWriter(f)
        for i, (frame_bytes, comment) in enumerate(frames_and_comments):
            w.write_frame(1.0 + i, udp4_frame(frame_bytes, dst_port=gsmtap.GSMTAP_UDP_PORT),
                          comment=comment)
    return path


def _field(pcap, field):
    out = run_stock_tshark(pcap, field)
    assert out.returncode == 0, out.stderr
    return out.stdout.split()


@_needs_tshark
def test_positive_control_raw_band41_really_sets_the_pcs_flag_in_tshark(tmp_path):
    """The gauge reads positive: the header from before the fix, with
    arfcn=39650 verbatim, is what stock tshark misreads as a PCS-band channel
    6882."""
    raw = gsmtap.GsmtapFrame(type=gsmtap.GSMTAP_TYPE_LTE_RRC, sub_type=1,
                             payload=b"\xab\xcd", arfcn=BAND41).to_bytes()
    pcap = _pcapng_of(tmp_path, [(raw, None)])
    assert _field(pcap, "gsmtap.pcs_band") in (["1"], ["True"])
    assert _field(pcap, "gsmtap.arfcn") == [str(BAND41 & gsmtap.GSMTAP_ARFCN_MASK)]


@_needs_tshark
@pytest.mark.parametrize("earfcn", [BAND41, BAND66])
def test_tshark_sees_no_flags_and_the_full_earfcn_in_the_comment(tmp_path, earfcn):
    frame = gsmtap.encode_0xb0c0(_b0c0(earfcn))
    pcap = _pcapng_of(tmp_path, [(frame.to_bytes(), frame.channel_comment())])
    assert _field(pcap, "gsmtap.pcs_band") in (["0"], ["False"])
    assert _field(pcap, "gsmtap.uplink") in (["0"], ["False"])
    assert _field(pcap, "gsmtap.arfcn") == ["0"]
    assert _field(pcap, "frame.comment") == [f"earfcn={earfcn}"]
