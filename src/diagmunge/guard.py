# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""Read-only DIAG request guard.

Survey, NV-scan and dump tools are read-only by intent. This module makes that
a property of the transport instead of the code review: a tool opts in with
``DiagClient(..., guard="read_only")`` (or sets ``client.guard`` after a factory
built the client), and every request is checked BEFORE a byte reaches the
modem. The motivating bug was a "memory peek" probe that actually sent ``0x05``
POKEB (a memory write) and ``0x46`` PASSWORD, on by default. Under this guard
that becomes a :class:`DiagRequestRefused` with a clear message instead of a
frame on the wire.

Rules, applied to the **un-framed** request (opcode byte + payload):

1. **Deny first.** :data:`DENY_OPCODES`, every SUBSYS_FS write-class sub-opcode
   (:data:`FS_WRITE_SUBCMDS`) and every subsystem in :data:`DENY_SUBSYSTEMS` are
   refused, whatever else is configured. An extra allow that names one of them
   is a :class:`ValueError` when the guard is built, not a silent override.
2. **Then allow.** :data:`ALLOW_OPCODES`, plus ``0x4B`` SUBSYS_FS read-class
   sub-opcodes (:data:`FS_READ_SUBCMDS`). FS OPEN passes only with
   ``oflag == 0`` (O_RDONLY, no other bits). O_CREAT has two real encodings,
   AMSS ``0x0100`` and POSIX ``0x0040``, so masking "write bits" in one dialect
   would miss the other.
3. **Everything else is refused** (fail closed): unknown opcodes, other
   subsystems, ``0x80`` SUBSYS_CMD_VER_2, truncated frames. A tool that needs a
   known-safe subsystem query passes it in ``extra_subsys_cmds``.

Out of scope: whether a read opcode is *safe* on a given chipset. That stays
per-tool knowledge.

Opcode and EFS2 sub-opcode values follow the published DIAG command numbering. Stdlib-only, like the rest of the transport core.
"""
from __future__ import annotations

import struct
from typing import Callable, Iterable

__all__ = [
    "ALLOW_OPCODES",
    "DENY_OPCODES",
    "DENY_SUBSYSTEMS",
    "FS_READ_SUBCMDS",
    "FS_SUBSYSTEMS",
    "FS_WRITE_SUBCMDS",
    "DiagRequestRefused",
    "ReadOnlyGuard",
    "resolve_guard",
]

_SUBSYS_CMD_F = 0x4B
_FS_OPEN = 2

# Refused whatever is configured: memory and NV writes, mode control, download
# mode, and the security-code commands (a wrong PASSWORD is processed, not
# ignored, by real modems).
DENY_OPCODES: dict[int, str] = {
    0x05: "POKEB (memory write)", 0x06: "POKEW (memory write)",
    0x07: "POKED (memory write)", 0x12: "NV_POKE", 0x27: "NV_WRITE",
    0x29: "CONTROL (mode change / reset)", 0x2B: "ERR_CLEAR", 0x3A: "DLOAD",
    0x41: "SPC", 0x46: "PASSWORD", 0x48: "PR_LIST_WR", 0x54: "SMS_WRITE",
    0x76: "SBI_WRITE",
}

# Read-class top-level commands. Mask/report config changes only what the
# modem streams to this session; it writes no persistent state.
ALLOW_OPCODES: dict[int, str] = {
    0x00: "VERNO", 0x1D: "TS (timestamp read)", 0x26: "NV_READ",
    0x60: "EVENT_REPORT", 0x73: "LOG_CONFIG", 0x7C: "EXT_BUILD_ID",
    0x7D: "EXT_MSG_CONFIG", 0x81: "EVENT_MASK_GET", 0x82: "EVENT_MASK_SET",
}

FS_SUBSYSTEMS: dict[int, str] = {19: "FS", 62: "FS_ALTERNATE"}

FS_READ_SUBCMDS: dict[int, str] = {
    0: "HELLO", 1: "QUERY", 2: "OPEN (O_RDONLY only)", 3: "CLOSE", 4: "READ",
    11: "OPENDIR", 12: "READDIR", 13: "CLOSEDIR", 15: "STAT", 16: "LSTAT",
    17: "FSTAT", 19: "STATFS", 21: "DEV_INFO", 39: "GET",
}

FS_WRITE_SUBCMDS: dict[int, str] = {
    5: "WRITE", 6: "SYMLINK", 8: "UNLINK", 9: "MKDIR", 10: "RMDIR",
    14: "RENAME", 18: "CHMOD", 26: "PUT_DEPRECATED", 30: "CHOWN",
    34: "SET_RESERVATION", 35: "SET_QUOTA", 37: "DELTREE", 38: "PUT",
    40: "TRUNCATE", 41: "FTRUNCATE", 44: "HOTPLUG_FORMAT",
}

# Whole subsystems refused: subsys 0x25 carries the DIAG-triggered SSR / forced
# crash commands (`4B 25 03 98 <type>`: err_fatal, wdog bite, null ptr, div 0).
DENY_SUBSYSTEMS: dict[int, str] = {0x25: "DEBUG (SSR / forced crash)"}


class DiagRequestRefused(ValueError):
    """A request the read-only guard will not send.

    A ``ValueError``, not an ``OSError``: transport retry loops treat
    ``OSError`` as transient, and a refusal must never be retried or swallowed.
    """

    def __init__(self, request: bytes, reason: str) -> None:
        self.request = bytes(request)
        self.reason = reason
        head = self.request[:8].hex(" ") or "(empty)"
        super().__init__(f"read-only DIAG guard refused request [{head}]: "
                         f"{reason}")


def _deny_reason(op: int, subsys: "int | None", cmd: "int | None") -> str:
    if op in DENY_OPCODES:
        return f"opcode 0x{op:02x} {DENY_OPCODES[op]} is write-class"
    if subsys in DENY_SUBSYSTEMS:
        return f"subsystem 0x{subsys:02x} {DENY_SUBSYSTEMS[subsys]}"
    if subsys in FS_SUBSYSTEMS and cmd in FS_WRITE_SUBCMDS:
        return f"{FS_SUBSYSTEMS[subsys]} {FS_WRITE_SUBCMDS[cmd]} is write-class"
    return ""


class ReadOnlyGuard:
    """Callable request check: ``guard(request)`` returns or raises.

    ``extra_opcodes`` / ``extra_subsys_cmds`` (``(subsys_id, subsys_cmd)``
    pairs) extend the allow-list for one tool's known-safe queries. Naming a
    denied opcode, an FS write sub-opcode or a denied subsystem there raises
    ``ValueError`` immediately.
    """

    def __init__(self, *, extra_opcodes: Iterable[int] = (),
                 extra_subsys_cmds: Iterable[tuple[int, int]] = ()) -> None:
        self.extra_opcodes = frozenset(extra_opcodes)
        self.extra_subsys_cmds = frozenset(tuple(p) for p in extra_subsys_cmds)
        clash = [_deny_reason(op, None, None) for op in self.extra_opcodes]
        clash += [_deny_reason(_SUBSYS_CMD_F, s, c) for s, c in self.extra_subsys_cmds]
        clash = [c for c in clash if c]
        if clash:
            raise ValueError("extra allow names a deny-listed command: "
                             + "; ".join(clash))

    def check(self, request: bytes) -> None:
        req = bytes(request)
        if not req:
            raise DiagRequestRefused(req, "empty request")
        op = req[0]
        if op != _SUBSYS_CMD_F:
            reason = _deny_reason(op, None, None)
            if reason:
                raise DiagRequestRefused(req, reason)
            if op in ALLOW_OPCODES or op in self.extra_opcodes:
                return
            raise DiagRequestRefused(
                req, f"opcode 0x{op:02x} is not on the read-only allow-list")
        if len(req) < 4:
            raise DiagRequestRefused(req, "truncated SUBSYS_CMD (< 4 bytes)")
        _, subsys, cmd = struct.unpack_from("<BBH", req)
        reason = _deny_reason(op, subsys, cmd)
        if reason:
            raise DiagRequestRefused(req, reason)
        if (subsys, cmd) in self.extra_subsys_cmds:
            return
        if subsys in FS_SUBSYSTEMS and cmd in FS_READ_SUBCMDS:
            if cmd == _FS_OPEN:
                if len(req) < 8:
                    raise DiagRequestRefused(req, "FS OPEN without an oflag")
                oflag = struct.unpack_from("<i", req, 4)[0]
                if oflag != 0:
                    raise DiagRequestRefused(
                        req, f"FS OPEN oflag=0x{oflag & 0xFFFFFFFF:x}; only "
                             "O_RDONLY (0) is read-class")
            return
        raise DiagRequestRefused(
            req, f"SUBSYS_CMD subsystem {subsys} cmd 0x{cmd:04x} is not on the "
                 "read-only allow-list")

    __call__ = check


def resolve_guard(spec: "None | str | Callable[[bytes], None]"
                  ) -> "Callable[[bytes], None] | None":
    """``None`` → no guard; ``"read_only"`` → :class:`ReadOnlyGuard`; a
    callable is used as-is. Anything else is a ``ValueError``, so a typo never
    silently leaves a tool unguarded."""
    if spec is None:
        return None
    if isinstance(spec, str):
        if spec == "read_only":
            return ReadOnlyGuard()
        raise ValueError(f"unknown DIAG guard {spec!r} (expected 'read_only')")
    if callable(spec):
        return spec
    raise ValueError(f"DIAG guard must be None, 'read_only' or a callable, "
                     f"not {spec!r}")
