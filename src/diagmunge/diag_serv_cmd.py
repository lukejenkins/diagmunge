# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""Build the DIAG_SERV (subsystem 0x12) file-transfer REQUESTS a host sends.

A modem's QShrink4 file server hands out files, in practice the firmware build's
``qdsp6m.qdb`` message database, over four request/response records::

    record_type 0  FILE_LIST   which files are served (GUID + size per file)
    record_type 1  OPEN        bind one GUID to a small handle
    record_type 2  READ        one chunk: handle, length, offset
    record_type 3  CLOSE       release the handle

This module builds the requests. Reading the responses back is the decoder's
side (``diaggrok.hdlc.parse_subsys_v2_header`` and
``diaggrok.diag_serv_file.DiagServFileReassembler``); :mod:`diagmunge.diagserv`
drives the whole exchange.

**The request layout is NOT the response layout.** A request has no
delayed-response header (the framework fills ``status`` / ``delayed_rsp_id`` /
``rsp_cnt`` in on the response), so it is compact::

    [0]    0x80   DIAG_SUBSYS_CMD_VER_2_F opcode
    [1]    0x12   DIAG_SERV subsystem
    [2]    0x16   QShrink4 file-transfer command
    [3]    0x08   version
    [4:6]  format_id   u16 LE = 1
    [6:8]  record_type u16 LE  (0 FILE_LIST / 1 OPEN / 2 READ / 3 CLOSE)
    [8:]   record-specific fields:
             FILE_LIST (0):  (none)                       -> bare 8-byte frame
             OPEN      (1):  guid (16)
             READ      (2):  handle u16 LE, length u32 LE, offset u32 LE
             CLOSE     (3):  handle u16 LE

⚠️ **The READ request puts length BEFORE offset**, the reverse of the READ
response (offset, then length). A sender that copied the response order would
ask for the wrong span of the file, and nothing would look wrong. The layout was
measured by injecting these requests into a live modem and matches a captured
FILE_LIST request, ``80 12 16 08 01 00 00 00``.

The builders return the raw DIAG payload (opcode first; no CRC, no HDLC escaping,
no ``0x7e``). :meth:`diagmunge.DiagClient.send` adds the framing. Stdlib-only.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

__all__ = [
    "DIAG_SERV_OPCODE",
    "DIAG_SERV_SUBSYSTEM",
    "DIAG_SERV_CMD",
    "DIAG_SERV_VERSION",
    "DIAG_SERV_FORMAT_ID",
    "DIAG_SERV_FILE_LIST",
    "DIAG_SERV_OPEN",
    "DIAG_SERV_READ",
    "DIAG_SERV_CLOSE",
    "DIAG_ID_BINDING_REQUEST",
    "DiagServRequest",
    "build_file_list_request",
    "build_open_request",
    "build_read_request",
    "build_close_request",
    "build_diag_id_binding_request",
    "parse_serv_request",
]

# The 4-byte command header common to every DIAG_SERV file-transfer request.
DIAG_SERV_OPCODE = 0x80   # DIAG_SUBSYS_CMD_VER_2_F
DIAG_SERV_SUBSYSTEM = 0x12
DIAG_SERV_CMD = 0x16      # QShrink4 file-transfer command (0x16 on every build seen)
DIAG_SERV_VERSION = 0x08  # version byte (0x08 on every build seen)
DIAG_SERV_FORMAT_ID = 1   # format_id u16 @[4:6], 1 on every build seen

# record_type values (the same numbers the responses carry).
DIAG_SERV_FILE_LIST = 0
DIAG_SERV_OPEN = 1
DIAG_SERV_READ = 2
DIAG_SERV_CLOSE = 3

_U16_MAX = 0xFFFF
_U32_MAX = 0xFFFF_FFFF

_HEADER = struct.pack("<BBBB", DIAG_SERV_OPCODE, DIAG_SERV_SUBSYSTEM, DIAG_SERV_CMD,
                      DIAG_SERV_VERSION)


def _record_header(record_type: int) -> bytes:
    """The 8-byte request header: command prefix + format_id + record_type."""
    return _HEADER + struct.pack("<HH", DIAG_SERV_FORMAT_ID, record_type)


def _check_u16(name: str, value: int) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or not (0 <= value <= _U16_MAX):
        raise ValueError(f"{name} must be a u16 (0..{_U16_MAX}), got {value!r}")


def _check_u32(name: str, value: int) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or not (0 <= value <= _U32_MAX):
        raise ValueError(f"{name} must be a u32 (0..{_U32_MAX}), got {value!r}")


def build_file_list_request() -> bytes:
    """The File List command: bare, no GUID. The flow's first command.

    The response is a FILE_LIST frame carrying ``guid_count`` and, per file, the
    GUID and its total size.
    """
    return _record_header(DIAG_SERV_FILE_LIST)


def build_open_request(guid: bytes) -> bytes:
    """The OPEN command: bind ``guid`` to a handle for the READs that follow.

    ``guid`` is the 16-byte **wire-layout** GUID (mixed-endian, as the FILE_LIST
    response announces it), not the RFC 4122 layout used in file names. The
    response is an OPEN frame whose ``handle`` feeds :func:`build_read_request`.
    """
    if len(guid) != 16:
        raise ValueError(f"guid must be 16 bytes, got {len(guid)}")
    return _record_header(DIAG_SERV_OPEN) + bytes(guid)


def build_read_request(*, handle: int, offset: int, length: int) -> bytes:
    """The READ command: ask for ``length`` bytes of the open file at ``offset``.

    ⚠️ Field order is ``handle, length, offset``: length BEFORE offset, the
    reverse of the READ response.

    ``length`` must be positive. A zero-length READ serves nothing, and a pull
    loop that advances by the bytes returned would stall on one.
    """
    _check_u16("handle", handle)
    _check_u32("offset", offset)
    _check_u32("length", length)
    if length == 0:
        raise ValueError("length must be > 0 (a zero-length READ serves no bytes)")
    return (
        _record_header(DIAG_SERV_READ)
        + struct.pack("<H", handle)
        + struct.pack("<I", length)
        + struct.pack("<I", offset)
    )


def build_close_request(handle: int) -> bytes:
    """The CLOSE command: release ``handle``. The flow's last command."""
    _check_u16("handle", handle)
    return _record_header(DIAG_SERV_CLOSE) + struct.pack("<H", handle)


# The diag_id binding table query is NOT a file-transfer record. It rides the older
# DIAG_SUBSYS_CMD_F (0x4B) opcode, subsystem 0x12, command 0x0222, and its
# response is parsed by ``diaggrok.hdlc.parse_qshrink4_binding``. The bare
# four-byte form (``4b 12 22 02``) is silently dropped; the trailing ``01`` is
# what makes the modem answer.
DIAG_ID_BINDING_REQUEST = bytes.fromhex("4b 12 22 02 01")


def build_diag_id_binding_request() -> bytes:
    """The diag_id binding query: list the processor domains (``diag_id`` → name)
    the DIAG router binds on this modem.

    It is the other half of "what does this DIAG service expose": FILE_LIST says
    which files are served, the binding says which domains exist. Every modem
    measured so far binds only APPS and the modem domain, so one that binds an
    extra domain (an audio or compute DSP, say) is worth pulling more files from.
    """
    return DIAG_ID_BINDING_REQUEST


@dataclass
class DiagServRequest:
    """A parsed DIAG_SERV request: the inverse of the builders, for round-trip
    checks and for a test fake modem.

    Fields that do not apply to ``record_type`` are ``None``.
    """

    record_type: int
    guid: bytes | None = None       # OPEN
    handle: int | None = None       # READ / CLOSE
    offset: int | None = None       # READ
    length: int | None = None       # READ


def parse_serv_request(payload: bytes) -> DiagServRequest:
    """Decode a request payload built by this module back into its fields.

    Raises ``ValueError`` if ``payload`` is not a DIAG_SERV file-transfer request
    (wrong opcode or subsystem, or too short for its record_type's layout).
    """
    if len(payload) < 8:
        raise ValueError(f"request too short: {len(payload)} bytes (< 8-byte header)")
    if payload[0] != DIAG_SERV_OPCODE or payload[1] != DIAG_SERV_SUBSYSTEM:
        raise ValueError(
            f"not a DIAG_SERV request: opcode=0x{payload[0]:02x} subsys=0x{payload[1]:02x}"
        )
    record_type = struct.unpack_from("<H", payload, 6)[0]
    if record_type == DIAG_SERV_FILE_LIST:
        return DiagServRequest(record_type=record_type)
    if record_type == DIAG_SERV_OPEN:
        if len(payload) < 8 + 16:
            raise ValueError("OPEN request too short for a 16-byte guid")
        return DiagServRequest(record_type=record_type, guid=bytes(payload[8:24]))
    if record_type == DIAG_SERV_READ:
        if len(payload) < 8 + 2 + 4 + 4:
            raise ValueError("READ request too short for handle+length+offset")
        handle = struct.unpack_from("<H", payload, 8)[0]
        length = struct.unpack_from("<I", payload, 10)[0]
        offset = struct.unpack_from("<I", payload, 14)[0]
        return DiagServRequest(record_type=record_type, handle=handle, offset=offset, length=length)
    if record_type == DIAG_SERV_CLOSE:
        if len(payload) < 8 + 2:
            raise ValueError("CLOSE request too short for a handle")
        handle = struct.unpack_from("<H", payload, 8)[0]
        return DiagServRequest(record_type=record_type, handle=handle)
    raise ValueError(f"unrecognized DIAG_SERV record_type {record_type}")
