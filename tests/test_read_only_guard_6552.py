# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""Read-only DIAG request guard.

A tool that is read-only by intent opts in with ``DiagClient(..., guard="read_only")``
(or ``client.guard = "read_only"``), and every outgoing request is checked against
an allow-list of read-class commands BEFORE it reaches the transport. An explicit
deny-list wins over the allow-list, including over a tool's own extra allows.

The table tests are the issue's "mutation-style table": each denied request
raises, each allowed one passes, and the exact frames of the "memory peek" probe
that motivated the guard (it sent POKEB and PASSWORD) are in it.
"""
from __future__ import annotations

import struct

import pytest

from diagmunge import DiagClient
from diagmunge.guard import (
    DENY_OPCODES,
    DiagRequestRefused,
    ReadOnlyGuard,
    resolve_guard,
)


def _subsys(subsys: int, cmd: int, body: bytes = b"") -> bytes:
    return struct.pack("<BBH", 0x4B, subsys, cmd) + body


def _fs_open(oflag: int, subsys: int = 19) -> bytes:
    return _subsys(subsys, 2, struct.pack("<ii", oflag, 0) + b"/nv/item_files\0")


def _peek_probe(op: int, addr: int) -> bytes:
    # The motivating probe's frame: cmd(1) + addr(4 LE) + length(2 LE), length 4.
    return struct.pack("<BIH", op, addr, 4)


ALLOWED = [
    ("VERNO", b"\x00"),
    ("EXT_BUILD_ID", b"\x7c"),
    ("TS (timestamp read)", b"\x1d"),
    ("LOG_CONFIG retrieve ranges", struct.pack("<B3xII", 0x73, 1, 0)),
    ("EVENT_REPORT enable", b"\x60\x01"),
    ("EVENT_MASK_GET", b"\x81\x00\x00\x00"),
    ("EVENT_MASK_SET", b"\x82\x00\x00\x00\x00\x00"),
    ("EXT_MSG_CONFIG", b"\x7d\x01"),
    ("NV_READ", b"\x26" + struct.pack("<H", 550) + b"\0" * 130),
    ("FS HELLO", _subsys(19, 0, b"\0" * 32)),
    ("FS QUERY", _subsys(19, 1)),
    ("FS OPEN O_RDONLY", _fs_open(0)),
    ("FS_ALTERNATE OPEN O_RDONLY", _fs_open(0, subsys=62)),
    ("FS CLOSE", _subsys(19, 3, b"\0" * 4)),
    ("FS READ", _subsys(19, 4, b"\0" * 12)),
    ("FS OPENDIR", _subsys(19, 11, b"/\0")),
    ("FS READDIR", _subsys(19, 12, b"\0" * 8)),
    ("FS CLOSEDIR", _subsys(19, 13, b"\0" * 4)),
    ("FS STAT", _subsys(19, 15, b"/nv\0")),
    ("FS LSTAT", _subsys(19, 16, b"/nv\0")),
    ("FS FSTAT", _subsys(19, 17, b"\0" * 4)),
    ("FS STATFS", _subsys(19, 19, b"/\0")),
    ("FS DEV_INFO", _subsys(19, 21)),
    ("FS GET", _subsys(19, 39, b"\0" * 8 + b"/nv/item_files/x\0")),
    # The probe's third "peek" opcode was really LOG_CONFIG: read-class, so allowed.
    ("peek-probe 0x73 leg (really LOG_CONFIG)", _peek_probe(0x73, 0x80000000)),
]

DENIED = [
    # The motivating probe's exact frames: POKEB (a memory WRITE) and PASSWORD,
    # at both addresses it used.
    ("peek-probe POKEB @0x80000000", _peek_probe(0x05, 0x80000000)),
    ("peek-probe POKEB @0x14680000", _peek_probe(0x05, 0x14680000)),
    ("peek-probe PASSWORD @0x80000000", _peek_probe(0x46, 0x80000000)),
    ("peek-probe PASSWORD @0x14680000", _peek_probe(0x46, 0x14680000)),
    ("POKEW", b"\x06" + b"\0" * 8),
    ("POKED", b"\x07" + b"\0" * 8),
    ("NV_POKE", b"\x12" + b"\0" * 8),
    ("NV_WRITE", b"\x27" + struct.pack("<H", 550) + b"\0" * 130),
    ("CONTROL / MODE_CHANGE", b"\x29\x02\x00"),
    ("ERR_CLEAR", b"\x2b\x00"),
    ("DLOAD", b"\x3a"),
    ("SPC", b"\x41" + b"000000"),
    ("PR_LIST_WR", b"\x48" + b"\0" * 4),
    ("SMS_WRITE", b"\x54" + b"\0" * 4),
    ("SBI_WRITE", b"\x76" + b"\0" * 4),
    ("FS WRITE", _subsys(19, 5, b"\0" * 12)),
    ("FS SYMLINK", _subsys(19, 6, b"a\0b\0")),
    ("FS UNLINK", _subsys(19, 8, b"/nv/x\0")),
    ("FS MKDIR", _subsys(19, 9, b"\0\0/x\0")),
    ("FS RMDIR", _subsys(19, 10, b"/x\0")),
    ("FS RENAME", _subsys(19, 14, b"a\0b\0")),
    ("FS CHMOD", _subsys(19, 18, b"\0\0/x\0")),
    ("FS DELTREE", _subsys(19, 37, b"/\0")),
    ("FS PUT", _subsys(19, 38, b"\0" * 12)),
    ("FS TRUNCATE", _subsys(19, 40, b"\0" * 8)),
    ("FS FTRUNCATE", _subsys(19, 41, b"\0" * 8)),
    ("FS HOTPLUG_FORMAT", _subsys(19, 44)),
    ("FS_ALTERNATE WRITE", _subsys(62, 5, b"\0" * 12)),
    # OPEN is read-class only with oflag == 0. O_CREAT has two dialects (AMSS
    # 0x0100, POSIX 0x0040); both are refused because nothing but 0 is allowed.
    ("FS OPEN O_WRONLY", _fs_open(0x0001)),
    ("FS OPEN O_RDWR", _fs_open(0x0002)),
    ("FS OPEN O_CREAT (AMSS)", _fs_open(0x0100)),
    ("FS OPEN O_CREAT (POSIX)", _fs_open(0x0040)),
    ("FS OPEN O_TRUNC", _fs_open(0x0200)),
    ("FS OPEN without an oflag", _subsys(19, 2, b"\0\0")),
    # SSR / forced-crash commands: subsys 0x25, cmd 0x9803 + crash-type selector.
    ("SSR err_fatal", _subsys(0x25, 0x9803, b"\x00")),
    ("SSR wdog bite", _subsys(0x25, 0x9803, b"\x01")),
    ("SSR null ptr", _subsys(0x25, 0x9803, b"\x02")),
    ("SSR div by 0", _subsys(0x25, 0x9803, b"\x03")),
    # Fail closed: anything not on the allow-list.
    ("unknown opcode (STATUS)", b"\x0c"),
    ("unknown subsystem (GPS OEM control: DRE enable)", _subsys(13, 0x64, b"\xca")),
    ("SUBSYS_CMD_VER_2", b"\x80\x13\x00\x00" + b"\0" * 8),
    ("unknown FS sub-opcode", _subsys(19, 99)),
    ("truncated SUBSYS_CMD", b"\x4b\x13\x00"),
    ("empty request", b""),
]


@pytest.mark.parametrize("name,req", ALLOWED, ids=[n for n, _ in ALLOWED])
def test_read_class_requests_pass(name, req):
    ReadOnlyGuard().check(req)


@pytest.mark.parametrize("name,req", DENIED, ids=[n for n, _ in DENIED])
def test_write_class_and_unknown_requests_are_refused(name, req):
    with pytest.raises(DiagRequestRefused) as ei:
        ReadOnlyGuard().check(req)
    assert ei.value.request == req
    assert "read-only DIAG guard refused" in str(ei.value)


def test_the_write_class_opcode_set_is_covered():
    # Memory/NV pokes and writes, control, error clear, download, SPC, PASSWORD,
    # PRL/SMS/SBI writes: the guard must refuse every one of them.
    assert {0x05, 0x06, 0x07, 0x12, 0x27, 0x29, 0x2B, 0x3A, 0x41, 0x46,
            0x48, 0x54, 0x76} <= set(DENY_OPCODES)


def test_a_refusal_is_not_an_oserror():
    # Transport retry loops catch OSError as transient; a refusal must not be
    # swallowed as one.
    assert not issubclass(DiagRequestRefused, OSError)
    assert issubclass(DiagRequestRefused, ValueError)


def test_deny_wins_even_if_a_write_opcode_lands_on_the_allow_list(monkeypatch):
    # Deny-first matters only when an allow entry is wrong; fail-closed alone
    # would hide its absence, so plant the mistake and check the refusal.
    from diagmunge import guard as g
    monkeypatch.setitem(g.ALLOW_OPCODES, 0x27, "NV_WRITE (careless)")
    monkeypatch.setitem(g.FS_READ_SUBCMDS, 5, "WRITE (careless)")
    monkeypatch.setitem(g.FS_READ_SUBCMDS, 3, "CLOSE")
    with pytest.raises(DiagRequestRefused, match="write-class"):
        ReadOnlyGuard().check(b"\x27" + b"\0" * 4)
    with pytest.raises(DiagRequestRefused, match="write-class"):
        ReadOnlyGuard().check(_subsys(19, 5, b"\0" * 12))
    monkeypatch.setitem(g.FS_SUBSYSTEMS, 0x25, "careless")
    monkeypatch.setitem(g.FS_READ_SUBCMDS, 0x9803, "careless")
    with pytest.raises(DiagRequestRefused, match="SSR"):
        ReadOnlyGuard().check(_subsys(0x25, 0x9803, b"\x00"))


def test_extra_allows_extend_the_allow_list():
    g = ReadOnlyGuard(extra_opcodes={0x0C}, extra_subsys_cmds={(13, 0x64)})
    g.check(b"\x0c")
    g.check(_subsys(13, 0x64, b"\xca"))


@pytest.mark.parametrize("kw", [
    {"extra_opcodes": {0x27}},                 # NV_WRITE
    {"extra_opcodes": {0x46}},                 # PASSWORD
    {"extra_subsys_cmds": {(19, 5)}},          # FS WRITE
    {"extra_subsys_cmds": {(62, 38)}},         # FS_ALTERNATE PUT
    {"extra_subsys_cmds": {(0x25, 0x9803)}},   # SSR
])
def test_a_careless_extra_allow_cannot_override_the_deny_list(kw):
    with pytest.raises(ValueError, match="deny"):
        ReadOnlyGuard(**kw)


# ── DiagClient integration ────────────────────────────────────────────────


class _RecordingTransport:
    def __init__(self):
        self.writes: list[bytes] = []

    def write(self, data: bytes) -> None:
        self.writes.append(data)

    def read(self, timeout=None) -> bytes:
        return b""

    def close(self) -> None:
        pass


def test_an_unguarded_client_sends_anything():
    # Default unchanged: write tools (efs_put, NV writers) don't opt in.
    t = _RecordingTransport()
    DiagClient(t).send(0x27, b"\0" * 4)
    assert len(t.writes) == 1


def test_a_guarded_client_refuses_before_the_transport_sees_a_byte():
    t = _RecordingTransport()
    c = DiagClient(t, guard="read_only")
    with pytest.raises(DiagRequestRefused):
        c.send(0x27, b"\0" * 4)
    assert t.writes == []


def test_a_guarded_client_still_sends_read_class_requests():
    # Positive control: the harness does see a write when the guard allows it.
    t = _RecordingTransport()
    c = DiagClient(t, guard="read_only")
    c.send(0x00, b"")
    assert len(t.writes) == 1 and t.writes[0].endswith(b"\x7e")


def test_the_guard_can_be_turned_on_after_a_factory_built_the_client():
    t = _RecordingTransport()
    c = DiagClient(t)
    c.guard = "read_only"
    assert isinstance(c.guard, ReadOnlyGuard)
    with pytest.raises(DiagRequestRefused):
        c.send(0x05, struct.pack("<IH", 0x80000000, 4))
    assert t.writes == []
    c.guard = None
    c.send(0x05, struct.pack("<IH", 0x80000000, 4))
    assert len(t.writes) == 1


def test_unlock_spc_is_refused_under_the_guard():
    # unlock_spc sends DIAG_SPC_F 0x41; it used to send PASSWORD 0x46.
    # Both are on the deny list: SPC and password commands change modem
    # security state, so a read-only tool must not send either.
    t = _RecordingTransport()
    with pytest.raises(DiagRequestRefused):
        DiagClient(t, guard="read_only").unlock_spc()
    assert t.writes == []


@pytest.mark.parametrize("spec", ["readonly", "read-only", "on", 1])
def test_an_unknown_guard_spec_is_loud(spec):
    with pytest.raises(ValueError):
        resolve_guard(spec)
