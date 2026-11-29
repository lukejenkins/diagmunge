"""The DIAG_SERV file-transfer REQUEST builders (:mod:`diagmunge.diag_serv_cmd`).

These are the FILE_LIST / OPEN / READ / CLOSE command frames a host sends to make
a modem's QShrink4 file server hand out a file. The load-bearing fact these tests
pin is the REQUEST byte layout, which is NOT the response layout:

* a request has **no** delayed-response header (``status`` / ``delayed_rsp_id`` /
  ``counter`` are filled in on the *response*), so it is compact: ``80 12 16 08``
  + ``format_id`` u16 + ``record_type`` u16 + fields;
* the READ request orders ``handle, length, offset``, **length before offset**,
  the reverse of the READ response (``offset`` then ``length``).

Both were measured by injecting requests into a live modem, and match a captured
FILE_LIST request ``80 12 16 08 01 00 00 00``. A sender that swapped the READ
order, or reused the response layout, would read the wrong bytes of the served
file with nothing looking wrong, so these assert against the literal wire bytes.
"""
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from diagmunge.diag_serv_cmd import (  # noqa: E402
    DIAG_SERV_CLOSE,
    DIAG_SERV_CMD,
    DIAG_SERV_FILE_LIST,
    DIAG_SERV_FORMAT_ID,
    DIAG_SERV_OPEN,
    DIAG_SERV_READ,
    DIAG_SERV_SUBSYSTEM,
    DIAG_SERV_VERSION,
    DiagServRequest,
    build_close_request,
    build_diag_id_binding_request,
    build_file_list_request,
    build_open_request,
    build_read_request,
    parse_serv_request,
)
from diagmunge.transport import _crc16 as crc16_ccitt  # noqa: E402

# A QShrink4 GUID in wire (mixed-endian) layout, as it appears on the DIAG wire.
GUID = bytes.fromhex("9f1532abb57a58054610c1b91751bb34")

# The 4-byte command prefix common to every DIAG_SERV file-transfer request:
# opcode 0x80, subsystem 0x12, command 0x16, version 0x08.
PREFIX = bytes([0x80, DIAG_SERV_SUBSYSTEM, DIAG_SERV_CMD, DIAG_SERV_VERSION])


# --------------------------------------------------------------------------- #
# Literal-wire-byte grounding
# --------------------------------------------------------------------------- #
def test_file_list_request_matches_the_captured_wire_bytes():
    # Captured verbatim from a live modem: the File List command is these
    # eight bytes.
    assert build_file_list_request() == bytes.fromhex("8012160801000000")


def test_open_request_carries_the_guid_right_after_the_record_type():
    got = build_open_request(GUID)
    expected = PREFIX + struct.pack("<HH", DIAG_SERV_FORMAT_ID, DIAG_SERV_OPEN) + GUID
    assert got == expected
    assert len(got) == 8 + 16  # prefix(4) + format(2) + rectype(2) + guid(16)
    # The guid begins immediately after the 8-byte header — no count prefix
    # (the asymmetry with the FILE_LIST response, which has one).
    assert got[8:24] == GUID


def test_read_request_orders_length_before_offset():
    # This is the asymmetry that silently corrupts a naive sender: in the
    # REQUEST length precedes offset; in the RESPONSE offset precedes length.
    handle, offset, length = 4, 0x004AB500, 4000
    got = build_read_request(handle=handle, offset=offset, length=length)
    expected = (
        PREFIX
        + struct.pack("<HH", DIAG_SERV_FORMAT_ID, DIAG_SERV_READ)
        + struct.pack("<H", handle)
        + struct.pack("<I", length)   # length FIRST
        + struct.pack("<I", offset)   # offset SECOND
    )
    assert got == expected
    # Negative control: the offset-first order a copy of the response layout
    # would produce must NOT equal what we build.
    offset_first = (
        PREFIX
        + struct.pack("<HH", DIAG_SERV_FORMAT_ID, DIAG_SERV_READ)
        + struct.pack("<H", handle)
        + struct.pack("<I", offset)
        + struct.pack("<I", length)
    )
    assert got != offset_first


def test_close_request_carries_only_the_handle():
    got = build_close_request(handle=4)
    expected = PREFIX + struct.pack("<HH", DIAG_SERV_FORMAT_ID, DIAG_SERV_CLOSE) + struct.pack("<H", 4)
    assert got == expected
    assert len(got) == 8 + 2


def test_every_request_starts_with_the_common_command_header():
    for payload in (
        build_file_list_request(),
        build_open_request(GUID),
        build_read_request(handle=1, offset=0, length=4000),
        build_close_request(handle=1),
    ):
        assert payload[:4] == PREFIX
        assert struct.unpack_from("<H", payload, 4)[0] == DIAG_SERV_FORMAT_ID


# --------------------------------------------------------------------------- #
# Round-trip: build -> parse recovers the operation and its fields
# --------------------------------------------------------------------------- #
def test_build_then_parse_round_trips_file_list():
    r = parse_serv_request(build_file_list_request())
    assert r == DiagServRequest(record_type=DIAG_SERV_FILE_LIST)


def test_build_then_parse_round_trips_open():
    r = parse_serv_request(build_open_request(GUID))
    assert r.record_type == DIAG_SERV_OPEN
    assert r.guid == GUID
    assert r.handle is None and r.offset is None


def test_build_then_parse_round_trips_read_without_swapping_offset_and_length():
    r = parse_serv_request(build_read_request(handle=4, offset=0x1234, length=4000))
    assert r.record_type == DIAG_SERV_READ
    assert r.handle == 4
    assert r.offset == 0x1234   # not 4000 — proves the parser reads them in request order
    assert r.length == 4000


def test_build_then_parse_round_trips_close():
    r = parse_serv_request(build_close_request(handle=7))
    assert r == DiagServRequest(record_type=DIAG_SERV_CLOSE, handle=7)


# --------------------------------------------------------------------------- #
# Validation — reject inputs that would frame a subtly-wrong request
# --------------------------------------------------------------------------- #
def test_open_request_rejects_a_non_16_byte_guid():
    with pytest.raises(ValueError, match="16 bytes"):
        build_open_request(GUID[:15])


def test_read_request_rejects_an_out_of_range_handle():
    with pytest.raises(ValueError):
        build_read_request(handle=0x1_0000, offset=0, length=4000)


def test_read_request_rejects_an_out_of_range_offset():
    with pytest.raises(ValueError):
        build_read_request(handle=1, offset=0x1_0000_0000, length=4000)


def test_read_request_rejects_a_zero_length_read():
    # A zero-length READ is the empty-batch probe the reassembler already refuses
    # to store; the client must not emit one.
    with pytest.raises(ValueError):
        build_read_request(handle=1, offset=0, length=0)


def test_close_request_rejects_an_out_of_range_handle():
    with pytest.raises(ValueError):
        build_close_request(handle=-1)


def test_parse_rejects_a_frame_that_is_not_a_diag_serv_request():
    with pytest.raises(ValueError):
        parse_serv_request(b"\x10\x12\x16\x08\x01\x00\x00\x00")  # wrong opcode


# --------------------------------------------------------------------------- #
# The framed request carries the CRC the wire frame showed (transport sanity)
# --------------------------------------------------------------------------- #
def test_the_captured_file_list_payload_has_the_crc_the_wire_frame_showed():
    # 80 12 16 08 01 00 00 00 -> CRC 0xd632 (LE 32 d6), the bytes the framed
    # capture carried before the 0x7e terminator.
    payload = build_file_list_request()
    assert crc16_ccitt(payload) == 0xD632


def test_the_binding_query_is_the_five_byte_form_the_modem_answers():
    # The bare four-byte form is silently dropped; the trailing 01 is required.
    assert build_diag_id_binding_request() == bytes.fromhex("4b12220201")


def test_the_record_types_agree_with_the_decoder_side():
    hdlc = pytest.importorskip("diaggrok.hdlc")
    assert (DIAG_SERV_SUBSYSTEM, DIAG_SERV_FILE_LIST, DIAG_SERV_OPEN,
            DIAG_SERV_READ, DIAG_SERV_CLOSE) == (
        hdlc.DIAG_SERV_SUBSYSTEM, hdlc.DIAG_SERV_FILE_LIST, hdlc.DIAG_SERV_OPEN,
        hdlc.DIAG_SERV_READ, hdlc.DIAG_SERV_CLOSE)
