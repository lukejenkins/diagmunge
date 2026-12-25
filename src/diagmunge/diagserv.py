# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""Download the files a modem serves over DIAG_SERV: in practice its qdb, the
message database that turns the firmware's terse F3 debug messages back into text.

    from diagmunge import DiagClient
    from diagmunge.diagserv import SERV_GUARD, list_files, pull_all

    client = DiagClient.from_serial("/dev/ttyUSB0", open_retries=5, guard=SERV_GUARD)
    try:
        listing = list_files(client)          # one 8-byte request; opens nothing
        for f in listing.files:
            print(f.guid_file, f.size)
        for got in pull_all(client, "qdb/", on_progress=print):
            print(got.path or got.error)
    finally:
        client.close()

The same functions back ``python -m diagmunge.diagserv`` and any front end.

The exchange is FILE_LIST → OPEN → READ × N → CLOSE (request layouts in
:mod:`diagmunge.diag_serv_cmd`). Every function takes either a
:class:`diagmunge.DiagClient` or any object with the small :class:`Transport`
interface, which is how the tests drive it with a fake modem.

Three outcomes are kept apart, because a fleet sweep needs to tell them apart:

* :class:`NoFileServer`: the port does not answer FILE_LIST at all. Older
  modems (before QShrink4) have no file server.
* :class:`NothingServed`: the server answers but hands out no bytes. It
  announces no file, announces a file of size 0, or opens the file and then
  returns nothing at offset 0. The firmware names a qdb it does not carry.
* :class:`PullError`: anything else (a refused OPEN, a READ that stalls).

A pulled file counts as complete only when every byte from 0 to the announced
size is held (:attr:`PullResult.verified_complete`); a prefix of the file is
never reported as the file.

Response parsing is the decoder's job and comes from diaggrok
(``diaggrok.hdlc``, ``diaggrok.diag_serv_file``), so this module needs the
``decode`` extra. Do not import it from ``diagmunge/__init__``.

⚠️ Safety. Only DIAG_SERV file-protocol requests and the diag_id binding query
are sent. Nothing writes NV, flashes or changes a mask. :data:`SERV_GUARD` makes
that a property of the client: it allows exactly those requests, plus
everything the read-only guard allows, and refuses the rest before a byte is
written.
"""
from __future__ import annotations

import argparse
import struct
import sys
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Iterable, Protocol

from diaggrok.diag_serv_file import DiagServFileReassembler
from diaggrok.hdlc import (
    DiagServFileEntry,
    Qshrink4Binding,
    Subsys0x80Header,
    parse_qshrink4_binding,
    parse_subsys_v2_header,
)

from .diag_serv_cmd import (
    DIAG_ID_BINDING_REQUEST,
    DIAG_SERV_CMD,
    DIAG_SERV_FILE_LIST,
    DIAG_SERV_OPCODE,
    DIAG_SERV_OPEN,
    DIAG_SERV_READ,
    DIAG_SERV_SUBSYSTEM,
    DIAG_SERV_VERSION,
    build_close_request,
    build_diag_id_binding_request,
    build_file_list_request,
    build_open_request,
    build_read_request,
    parse_serv_request,
)
from .guard import DiagRequestRefused, ReadOnlyGuard
from .transport import PortBusyError, bad_cmd_hint

__all__ = [
    "DEFAULT_CHUNK",
    "DEFAULT_TIMEOUT_S",
    "DEFAULT_READ_RETRIES",
    "SERV_GUARD",
    "Transport",
    "ClientTransport",
    "PullError",
    "NoFileServer",
    "NothingServed",
    "ServedFile",
    "FileList",
    "PullResult",
    "Pulled",
    "ModemOffering",
    "list_files",
    "pull_file",
    "pull_all",
    "assess_offering",
    "enumerate_offering",
    "check_against",
    "is_diag_serv_reply",
    "is_binding_reply",
    "DIAG_ERROR_OPCODES",
    "main",
]

#: The READ chunk size the file server uses on every transfer seen.
DEFAULT_CHUNK = 4000
DEFAULT_TIMEOUT_S = 3.0
#: A READ with no reply within the timeout is re-sent at the same offset this
#: many times before the pull gives up. One modem stalled a READ for over 3 s
#: about two thirds of the way into a 6.5 MB file; a 15 s wait got it whole.
#: 3 s x (1 + 4) covers that, and the usual case keeps the short timeout.
DEFAULT_READ_RETRIES = 4

#: ``on_progress(done, total, line)``: bytes held so far, the announced size
#: (``None`` when unknown), and a short line of text for a person.
Progress = Callable[[int, "int | None", str], None]


def _no_progress(done: int, total: "int | None", line: str) -> None:
    return None


# --------------------------------------------------------------------------- #
# The guard
# --------------------------------------------------------------------------- #
_READ_ONLY = ReadOnlyGuard()


def _serv_guard(request: bytes) -> None:
    """Allow DIAG_SERV file-protocol requests and the binding query; send
    everything else through the read-only guard."""
    req = bytes(request)
    if req == DIAG_ID_BINDING_REQUEST:
        return
    if req[:2] == bytes([DIAG_SERV_OPCODE, DIAG_SERV_SUBSYSTEM]):
        if req[2:4] != bytes([DIAG_SERV_CMD, DIAG_SERV_VERSION]):
            raise DiagRequestRefused(req, "DIAG_SERV request with an unknown "
                                          "command or version byte")
        try:
            parse_serv_request(req)
        except ValueError as exc:
            raise DiagRequestRefused(req, f"not a DIAG_SERV file request: {exc}") from None
        return
    _READ_ONLY(req)


#: A :class:`diagmunge.DiagClient` guard for qdb pulls: ``client.guard = SERV_GUARD``.
SERV_GUARD = _serv_guard


# --------------------------------------------------------------------------- #
# Replies: an answer, or a refusal
# --------------------------------------------------------------------------- #
#: DIAG error replies. Each echoes the request it refuses, opcode first.
DIAG_ERROR_OPCODES = {
    0x13: "bad command",
    0x14: "bad parameters",
    0x15: "bad length",
    0x18: "bad mode",
}
_SERV_ECHO = bytes([DIAG_SERV_OPCODE, DIAG_SERV_SUBSYSTEM, DIAG_SERV_CMD, DIAG_SERV_VERSION])
_BINDING_ECHO = DIAG_ID_BINDING_REQUEST[:4]


def _is_error_reply(body: bytes) -> bool:
    return len(body) >= 2 and body[0] in DIAG_ERROR_OPCODES


def is_diag_serv_reply(body: bytes) -> bool:
    """True for a DIAG_SERV response, or a DIAG error reply echoing a DIAG_SERV
    request.

    A modem without a file server (anything before QShrink4) answers FILE_LIST
    at once with ``13 80 12 16 08 …``. Treating that as noise made the flow wait
    out its timeout and report what a dead port would get. The echo may carry
    stale bytes ahead of the request, so the request header is looked
    for anywhere in it.
    """
    body = bytes(body)
    if len(body) >= 2 and body[0] == DIAG_SERV_OPCODE and body[1] == DIAG_SERV_SUBSYSTEM:
        return True
    return _is_error_reply(body) and _SERV_ECHO in body[1:]


def is_binding_reply(body: bytes) -> bool:
    """True for the diag_id binding reply (``0x4B`` / ``0x12`` / ``0x0222``), or
    a DIAG error reply echoing the binding query."""
    body = bytes(body)
    if (len(body) >= 4 and body[0] == 0x4B and body[1] == DIAG_SERV_SUBSYSTEM
            and struct.unpack_from("<H", body, 2)[0] == 0x0222):
        return True
    return _is_error_reply(body) and _BINDING_ECHO in body[1:]


def _raise_if_refused(body: bytes, what: str) -> None:
    """Raise when ``body`` is a DIAG error reply to ``what``.

    A clean refusal of FILE_LIST is :class:`NoFileServer`, read off the modem's
    own answer rather than off a timeout. An echo with stale bytes ahead of the
    request says the modem parsed a different frame, not that it lacks a
    file server, so it is a plain :class:`PullError`.
    """
    if not _is_error_reply(body):
        return
    if not _is_clean_echo(body):
        raise PullError(f"{what} refused ({_error_name(body)}), but "
                        f"{bad_cmd_hint(DIAG_SERV_OPCODE, bytes(body[1:]))}")
    if what == "FILE_LIST":
        raise NoFileServer(f"FILE_LIST refused by the modem ({_error_name(body)}): "
                           "this modem runs no file server")
    raise PullError(f"{what} refused by the modem ({_error_name(body)})")


def _is_clean_echo(body: bytes) -> bool:
    """The echo starts with our request, not with stale bytes."""
    return bytes(body[1:2]) == bytes([DIAG_SERV_OPCODE])


def _error_name(body: bytes) -> str:
    return f"{DIAG_ERROR_OPCODES[body[0]]}, 0x{body[0]:02x}"


# --------------------------------------------------------------------------- #
# Transport seam
# --------------------------------------------------------------------------- #
class Transport(Protocol):
    """What the flow needs from a DIAG channel.

    ``send`` writes one raw DIAG request (opcode first, unframed).
    ``recv_diag_serv`` returns the next frame :func:`is_diag_serv_reply` accepts
    (opcode first, CRC removed): a DIAG_SERV response, or a DIAG error reply
    that echoes a DIAG_SERV request. It skips unrelated frames and returns
    ``None`` on timeout. ``recv_binding`` does the same with
    :func:`is_binding_reply`.
    """

    def send(self, payload: bytes) -> None: ...
    def recv_diag_serv(self, timeout: float) -> bytes | None: ...
    def recv_binding(self, timeout: float) -> bytes | None: ...


class ClientTransport:
    """:class:`Transport` over a :class:`diagmunge.DiagClient`.

    Frames that are not the reply being waited for (log packets, events, a
    late reply to an earlier request) are dropped.
    """

    def __init__(self, client) -> None:
        self.client = client

    def send(self, payload: bytes) -> None:
        self.client.send(payload[0], payload[1:])

    def _recv_matching(self, timeout: float, match) -> bytes | None:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            try:
                opcode, payload = self.client.recv(timeout=remaining)
            except TimeoutError:
                return None
            body = bytes([opcode]) + payload
            if match(body):
                return body

    def recv_diag_serv(self, timeout: float) -> bytes | None:
        return self._recv_matching(timeout, is_diag_serv_reply)

    def recv_binding(self, timeout: float) -> bytes | None:
        return self._recv_matching(timeout, is_binding_reply)


def _as_transport(channel) -> Transport:
    if hasattr(channel, "recv_diag_serv"):
        return channel
    return ClientTransport(channel)


# --------------------------------------------------------------------------- #
# Results and errors
# --------------------------------------------------------------------------- #
class PullError(RuntimeError):
    """The exchange could not finish (a refused OPEN, a stalled READ, …)."""


class NoFileServer(PullError):
    """The port gave no answer to FILE_LIST: this modem runs no file server."""


class NothingServed(PullError):
    """The file server answered but handed out no bytes.

    ``guid`` is the file-layout GUID it announced (``None`` if it announced
    none) and ``size`` the size it announced. A size of 0 means the firmware
    names a qdb it does not carry.
    """

    def __init__(self, message: str, *, guid: "str | None" = None,
                 size: "int | None" = None) -> None:
        super().__init__(message)
        self.guid = guid
        self.size = size


@dataclass(frozen=True)
class ServedFile:
    """One file a FILE_LIST announced."""

    guid: bytes           # wire layout, what OPEN takes
    guid_wire: str        # the same, as text
    guid_file: str        # RFC 4122 layout, as qdb file names use it
    size: int

    @classmethod
    def from_entry(cls, e: DiagServFileEntry) -> "ServedFile":
        return cls(guid=bytes(e.guid), guid_wire=e.guid_str(),
                   guid_file=e.guid_str_file_layout(), size=e.file_size)


@dataclass(frozen=True)
class FileList:
    """What a FILE_LIST answered."""

    files: tuple[ServedFile, ...]
    guid_count: int
    #: Does ``guid_count`` agree with the number of entries the frame length holds?
    count_matches: bool
    #: Bytes after the last whole entry that the layout does not explain.
    trailing_bytes: int
    header: Subsys0x80Header = field(repr=False, compare=False)

    @property
    def serves_nothing(self) -> bool:
        """True when no announced file has any bytes to hand out."""
        return not any(f.size for f in self.files)


@dataclass
class PullResult:
    guid_wire: str | None = None
    guid_file: str | None = None
    file_size: int | None = None
    bytes_held: int = 0
    chunks: int = 0
    complete: bool = False
    data: bytes = b""
    record_types: dict[str, int] = field(default_factory=dict)
    read_acks: int = 0     # empty delayed-response READ acks skipped
    read_retries: int = 0  # READs re-sent after a timeout
    stale_reads: int = 0   # late replies to a retried READ, dropped by offset
    #: Every file the FILE_LIST announced, not only the one pulled.
    entries: tuple[DiagServFileEntry, ...] = ()

    @property
    def verified_complete(self) -> bool:
        """Every byte from 0 to the announced size is held. ``complete`` alone
        is the reassembler's view; this also checks the length of ``data``."""
        return (self.complete and self.file_size is not None
                and len(self.data) == self.file_size)


@dataclass
class Pulled:
    """One file from :func:`pull_all`: written to ``path``, or not, with ``error``."""

    file: ServedFile
    path: Path | None = None
    result: PullResult | None = None
    error: str | None = None


# --------------------------------------------------------------------------- #
# The flow
# --------------------------------------------------------------------------- #
def _name(record_type: int) -> str:
    return {0: "FILE_LIST", 1: "OPEN", 2: "READ", 3: "CLOSE"}.get(record_type, f"rt{record_type}")


def _file_list_header(transport: Transport, timeout: float) -> Subsys0x80Header:
    transport.send(build_file_list_request())
    body = transport.recv_diag_serv(timeout)
    if body is None:
        raise NoFileServer(f"no DIAG_SERV response to FILE_LIST within {timeout}s "
                           "(this modem runs no file server)")
    _raise_if_refused(body, "FILE_LIST")
    hdr = parse_subsys_v2_header(body)
    if hdr is None:
        raise PullError(f"unparseable DIAG_SERV response to FILE_LIST: {body[:16].hex()}")
    if hdr.record_type != DIAG_SERV_FILE_LIST:
        raise PullError(f"expected a FILE_LIST (record_type {DIAG_SERV_FILE_LIST}), "
                        f"got record_type={hdr.record_type}")
    return hdr


def list_files(channel, *, timeout: float = DEFAULT_TIMEOUT_S) -> FileList:
    """Send FILE_LIST and say what the modem serves. One request; nothing is
    opened or read, so it is safe to run against any DIAG port.

    Raises :class:`NoFileServer` when the port does not answer, never an empty
    list: "announces nothing" and "said nothing" are different findings.
    """
    hdr = _file_list_header(_as_transport(channel), timeout)
    return FileList(
        files=tuple(ServedFile.from_entry(e) for e in hdr.guid_entries),
        guid_count=hdr.guid_count,
        count_matches=bool(hdr.guid_count_matches_entries),
        trailing_bytes=hdr.file_list_trailing_bytes or 0,
        header=hdr)


def _is_extra_pd(name: str) -> bool:
    """A bound domain that is neither APPS nor the modem: a DSP that might serve
    its own qdb."""
    n = (name or "").strip().lower()
    return bool(n) and n != "apps" and "modem" not in n


@dataclass
class ModemOffering:
    """What a DIAG port's file service exposes, and whether it is more than the
    usual one modem qdb.

    ``binding`` is the diag_id table, or ``None`` if the port did not answer the
    query (a caveat, not proof of modem-only). ``offers_more`` is the verdict and
    ``reasons`` explains it."""

    binding: Qshrink4Binding | None
    file_entries: tuple[DiagServFileEntry, ...]
    offers_more: bool
    reasons: tuple[str, ...]

    @property
    def pd_names(self) -> tuple[str, ...]:
        return tuple(e.name for e in self.binding.entries) if self.binding else ()

    @property
    def extra_pds(self) -> tuple[str, ...]:
        return tuple(n for n in self.pd_names if _is_extra_pd(n))


def assess_offering(binding: Qshrink4Binding | None, file_entries) -> ModemOffering:
    """Decide whether a modem offers more than the modem-only baseline. Pure.

    ``offers_more`` needs positive evidence: a bound domain that is not APPS or
    the modem, or more than one announced file. An unreadable binding does not
    change the verdict; it is listed in ``reasons`` so a modem-only verdict is
    never read off a query that got no answer.
    """
    entries = tuple(file_entries)
    reasons: list[str] = []
    extra = tuple(n for n in
                  (tuple(e.name for e in binding.entries) if binding else ())
                  if _is_extra_pd(n))
    if extra:
        reasons.append(f"binding exposes non-modem PD(s): {list(extra)} — pull target")
    if len(entries) > 1:
        reasons.append(f"FILE_LIST announces {len(entries)} files (baseline is 1) — grab all")
    if binding is None:
        reasons.append("diag_id binding unreadable — PD set unknown; "
                       "cannot CONFIRM modem-only (not counted as offering more)")
    if not reasons:
        reasons.append("modem-only baseline: {APPS, modem root_pd}, 1 file served")
    return ModemOffering(binding=binding, file_entries=entries,
                         offers_more=bool(extra) or len(entries) > 1,
                         reasons=tuple(reasons))


def enumerate_offering(channel, *, timeout: float = DEFAULT_TIMEOUT_S) -> ModemOffering:
    """Ask for the diag_id binding and the FILE_LIST, then :func:`assess_offering`.

    The binding query is best effort (some modems refuse it). A FILE_LIST with no
    answer raises :class:`NoFileServer`: a modem that serves no list is not
    richer, it is out of reach.
    """
    transport = _as_transport(channel)
    binding = None
    transport.send(build_diag_id_binding_request())
    body = transport.recv_binding(timeout)
    if body is not None and not _is_error_reply(body):
        binding = parse_qshrink4_binding(body)
    hdr = _file_list_header(transport, timeout)
    return assess_offering(binding, hdr.guid_entries)


def _render(guid: bytes) -> str:
    h = guid.hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def _select_entry(hdr: Subsys0x80Header, guid: bytes | None) -> DiagServFileEntry:
    if not hdr.guid_entries:
        raise NothingServed("FILE_LIST announced no files; nothing to open")
    if guid is None:
        return hdr.guid_entries[0]
    for entry in hdr.guid_entries:
        if entry.guid == guid:
            return entry
    # Falling back to entry 0 would hand back one file's bytes under another
    # file's name. A mislabelled qdb is worse than none.
    offered = ", ".join(e.guid_str() for e in hdr.guid_entries)
    raise PullError(f"requested guid {_render(guid)} is not in the FILE_LIST; offered: {offered}")


def pull_file(channel, *, chunk: int = DEFAULT_CHUNK,
              timeout: float = DEFAULT_TIMEOUT_S, guid: bytes | None = None,
              read_retries: int = DEFAULT_READ_RETRIES,
              on_progress: Progress = _no_progress) -> PullResult:
    """FILE_LIST → OPEN → READ × N → CLOSE, and rebuild the served file.

    ``guid`` (wire layout) picks the file; the default is the first announced,
    the only one any modem met so far offers. A READ with no reply within
    ``timeout`` is re-sent at the same offset up to ``read_retries`` times; a
    late reply to an earlier try is then dropped by its offset.

    Raises :class:`NoFileServer`, :class:`NothingServed` or :class:`PullError`.
    Check :attr:`PullResult.verified_complete` before trusting the bytes.
    """
    transport = _as_transport(channel)
    result = PullResult()
    counts: dict[str, int] = {}
    reasm = DiagServFileReassembler()

    def _count(rt: int) -> None:
        counts[_name(rt)] = counts.get(_name(rt), 0) + 1

    def _recv(what: str) -> Subsys0x80Header:
        body = transport.recv_diag_serv(timeout)
        if body is None:
            raise PullError(f"no DIAG_SERV response to {what} within {timeout}s")
        _raise_if_refused(body, what)
        hdr = parse_subsys_v2_header(body)
        if hdr is None:
            raise PullError(f"unparseable DIAG_SERV response to {what}: {body[:16].hex()}")
        # One reassembler holds every response, so file size, completeness and
        # gaps all come from one definition.
        reasm.add(hdr)
        _count(hdr.record_type)
        return hdr

    def _recv_read(offset_: int, tries: int) -> Subsys0x80Header | None:
        """The READ data frame, skipping the empty delayed-response ack.

        A QShrink4 file server answers each READ with an empty ack
        (``read_len == 0``) that carries a non-zero ``delayed_rsp_id``, then
        sends the bytes in a later frame with the same id. A server that
        answers at once sends the bytes in the first frame.

        ⚠️ Only an empty frame WITH a ``delayed_rsp_id`` is that ack. An empty
        READ with ``delayed_rsp_id == 0`` is a genuine zero-length answer: the
        modem will not serve this file. It is returned, so the caller reports
        :class:`NothingServed` instead of timing out.
        """
        while True:
            body = transport.recv_diag_serv(timeout)
            if body is None:
                if tries:
                    return None  # the caller re-sends the READ
                retried = f" after {read_retries} retries" if read_retries else ""
                raise PullError(f"no DIAG_SERV READ data at offset 0x{offset_:x} "
                                f"within {timeout}s{retried}")
            # A refusal is an answer: re-sending the READ cannot change it. At
            # offset 0 it is the same finding as a 0-byte READ (NothingServed).
            if _is_error_reply(body) and offset_ == 0 and _is_clean_echo(body):
                raise NothingServed(
                    f"READ at offset 0 refused by the modem ({_error_name(body)}): it "
                    f"announces {result.guid_file} (size {result.file_size}) but will "
                    "not serve it; this firmware does not carry the file",
                    guid=result.guid_file, size=result.file_size)
            _raise_if_refused(body, f"READ at offset 0x{offset_:x}")
            hdr = parse_subsys_v2_header(body)
            if hdr is None:
                raise PullError(f"unparseable DIAG_SERV READ response: {body[:16].hex()}")
            if hdr.record_type == DIAG_SERV_READ and not hdr.payload and hdr.delayed_rsp_id:
                result.read_acks += 1
                continue
            if (hdr.record_type == DIAG_SERV_READ and hdr.file_offset is not None
                    and hdr.file_offset != offset_):
                result.stale_reads += 1
                continue
            reasm.add(hdr)
            _count(hdr.record_type)
            return hdr

    # 1. FILE_LIST: what is served, and which file to pull.
    fl = _file_list_header(transport, timeout)
    result.entries = fl.guid_entries
    entry = _select_entry(fl, guid)
    result.guid_wire = entry.guid_str()
    result.guid_file = entry.guid_str_file_layout()
    result.file_size = entry.file_size
    # The reassembler takes the FILE_LIST's scalar guid / file_size, which are
    # entry 0's. Pulling entry 1 against them would size the transfer against
    # the wrong file, so point them at the entry asked for.
    reasm.add(replace(fl, guid=entry.guid, file_size=entry.file_size))
    _count(fl.record_type)
    size = result.file_size or 0
    on_progress(0, size or None, f"FILE_LIST: {len(fl.guid_entries)} file(s); "
                f"pulling {result.guid_file} ({size} B)")

    # 2. OPEN: bind the GUID to a handle. A refused open has none.
    transport.send(build_open_request(entry.guid))
    op = _recv("OPEN")
    if op.record_type != DIAG_SERV_OPEN or op.handle is None:
        raise PullError(f"open refused (record_type={op.record_type}, handle={op.handle}): "
                        "the modem does not hold this file")
    handle = op.handle

    # 3. READ x N, advancing by the bytes actually returned.
    offset = 0
    while size == 0 or offset < size:
        want = chunk if size == 0 else min(chunk, size - offset)
        tries = read_retries
        while True:
            transport.send(build_read_request(handle=handle, offset=offset, length=want))
            rd = _recv_read(offset, tries)
            if rd is not None:
                break
            tries -= 1
            result.read_retries += 1
            on_progress(offset, size or None,
                        f"READ at {offset} timed out; retry {read_retries - tries}/{read_retries}")
        got = len(rd.payload)
        if got == 0:
            if offset == 0:
                raise NothingServed(
                    f"the modem announces {result.guid_file} (size {size}) but serves "
                    "0 bytes of it: this firmware does not carry the file",
                    guid=result.guid_file, size=size)
            raise PullError(f"READ at offset 0x{offset:x} returned zero bytes; stalled")
        offset += got
        result.chunks += 1
        on_progress(offset, size or None, f"{offset}/{size or '?'} B")
        if size == 0 and not rd.more_data:
            break  # size unknown: stop when the modem clears the more-data flag

    # 4. CLOSE: release the handle.
    transport.send(build_close_request(handle))
    _recv("CLOSE")

    result.data = reasm.contiguous_bytes()
    result.bytes_held = reasm.bytes_held()
    result.complete = reasm.complete
    result.record_types = counts
    return result


def pull_all(channel, out_dir, *, chunk: int = DEFAULT_CHUNK,
             timeout: float = DEFAULT_TIMEOUT_S,
             read_retries: int = DEFAULT_READ_RETRIES,
             on_progress: Progress = _no_progress) -> list[Pulled]:
    """Pull every announced file into ``out_dir`` as ``<file-layout guid>.qdb``.

    A file is written only when :attr:`PullResult.verified_complete` holds; any
    other outcome is reported in :attr:`Pulled.error` and the next file is
    tried. Raises :class:`NoFileServer` when FILE_LIST gets no answer.
    """
    transport = _as_transport(channel)
    listing = list_files(transport, timeout=timeout)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if not listing.files:
        on_progress(0, None, "the modem announces no files")
    pulled: list[Pulled] = []
    for f in listing.files:
        item = Pulled(file=f)
        try:
            res = pull_file(transport, chunk=chunk, timeout=timeout, guid=f.guid,
                            read_retries=read_retries, on_progress=on_progress)
        except PullError as exc:
            item.error = str(exc)
            on_progress(0, f.size or None, f"✗ {f.guid_file}: {exc}")
            pulled.append(item)
            continue
        item.result = res
        if res.verified_complete:
            item.path = out / f"{res.guid_file}.qdb"
            item.path.write_bytes(res.data)
            on_progress(len(res.data), res.file_size, f"✓ {item.path.name}")
        else:
            item.error = (f"incomplete: held {len(res.data)} of {res.file_size} B; "
                          "not written")
            on_progress(len(res.data), res.file_size, f"✗ {f.guid_file}: {item.error}")
        pulled.append(item)
    return pulled


def check_against(result: PullResult, reference: bytes) -> tuple[bool, str]:
    """Compare a pull with a copy of the file held elsewhere.

    A partial pull is never "verified": its bytes do match the start of the
    reference, so completeness is checked first. The reference may be longer
    than the served file (some backup copies carry a trailing delta), so the
    comparison is over the served length, and the extra is reported.
    """
    got, want = len(result.data), result.file_size
    if not result.verified_complete:
        return False, (f"INCOMPLETE: pulled {got} of {want} bytes "
                       f"(complete={result.complete}); a partial pull is not verified")
    if result.data != reference[:got]:
        return False, "FAIL: the pulled bytes differ from the reference"
    extra = len(reference) - got
    note = f" ({extra} trailing byte(s) in the reference beyond the served file)" if extra > 0 else ""
    return True, f"OK: {got} bytes match{note}"


# --------------------------------------------------------------------------- #
# CLI: python -m diagmunge.diagserv
# --------------------------------------------------------------------------- #
def _print_file_list(listing: FileList) -> None:
    print(f"files announced: {len(listing.files)}")
    print(f"guid_count field: {listing.guid_count}   "
          f"agrees with frame length: {listing.count_matches}")
    if listing.trailing_bytes:
        print(f"⚠️  {listing.trailing_bytes} trailing byte(s) after the last whole entry")
    for i, f in enumerate(listing.files):
        print(f"  [{i}] guid (wire): {f.guid_wire}")
        print(f"      guid (file): {f.guid_file}")
        print(f"      size       : {f.size}")
    if listing.serves_nothing:
        print("serves nothing: no announced file has any bytes")


def _print_offering(off: ModemOffering) -> None:
    if off.binding is not None:
        print(f"diag_id binding (version {off.binding.version}):")
        for e in off.binding.entries:
            tag = "  <- non-modem PD (pull target)" if _is_extra_pd(e.name) else ""
            print(f"  diag_id {e.diag_id} -> {e.name}{tag}")
    else:
        print("diag_id binding: UNREADABLE (port did not answer or refused 0x0222)")
    print(f"files announced by FILE_LIST: {len(off.file_entries)}")
    for i, e in enumerate(off.file_entries):
        print(f"  [{i}] {e.guid_str()}  size={e.file_size}")
    print(f"\nOFFERS MORE THAN MODEM-ONLY: {'YES' if off.offers_more else 'no'}")
    for r in off.reasons:
        print(f"  - {r}")


def _print_line(done: int, total: "int | None", line: str) -> None:
    print(line, flush=True)


def _parse_guid(text: str) -> bytes:
    raw = bytes.fromhex(text.replace("-", ""))
    if len(raw) != 16:
        raise ValueError(f"--guid must be 16 bytes, got {len(raw)}")
    return raw


def _open_client(args):
    from .transport import DiagClient
    if args.usb:
        parts = args.usb.split(":")
        vid, pid = int(parts[0], 16), int(parts[1], 16)
        serial = parts[2] if len(parts) > 2 else None
        client = DiagClient.from_libusb(vid, pid, serial=serial)
        client.guard = SERV_GUARD
        return client
    return DiagClient.from_serial(args.port, args.baud, open_retries=args.open_retries,
                                  guard=SERV_GUARD)


def main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m diagmunge.diagserv",
        description="List or download the files (the qdb) a modem serves over DIAG.")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--port", help="DIAG port (a tty or a PCIe DIAG device)")
    src.add_argument("--usb", metavar="VID:PID[:SERIAL]",
                     help="open DIAG over libusb instead of a tty (hex VID/PID)")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--open-retries", type=int, default=5,
                    help="retry a transient open error this many times (default 5)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--list-only", action="store_true",
                      help="send FILE_LIST and print what is served; open nothing")
    mode.add_argument("--enumerate", action="store_true",
                      help="also read the diag_id binding: does this modem serve "
                           "more than its one modem qdb?")
    mode.add_argument("--pull-all", action="store_true",
                      help="pull every announced file into --out (a directory)")
    ap.add_argument("--guid", help="wire-layout GUID of the file to pull (default: the first)")
    ap.add_argument("--out", type=Path, help="file (or, with --pull-all, directory) to write")
    ap.add_argument("--verify", type=Path, help="a copy of the file to compare the pull with")
    ap.add_argument("--chunk", type=int, default=DEFAULT_CHUNK)
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S,
                    help="seconds to wait for each response")
    ap.add_argument("--read-retries", type=int, default=DEFAULT_READ_RETRIES,
                    help="re-send a READ that times out this many times (0 = never)")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the request frames and exit; open nothing")
    args = ap.parse_args(None if argv is None else list(argv))

    if args.dry_run:
        guid = bytes(16)
        print("DIAG_SERV request frames (payload, before HDLC framing):")
        print(f"  FILE_LIST : {build_file_list_request().hex(' ')}")
        print(f"  OPEN      : {build_open_request(guid).hex(' ')}   (guid from FILE_LIST)")
        print(f"  READ      : {build_read_request(handle=1, offset=0, length=args.chunk).hex(' ')}")
        print(f"  CLOSE     : {build_close_request(1).hex(' ')}")
        print(f"  BINDING   : {build_diag_id_binding_request().hex(' ')}")
        return 0
    if not (args.port or args.usb):
        ap.error("--port or --usb is required (or use --dry-run)")
    if args.pull_all and not args.out:
        ap.error("--pull-all needs --out <directory>")
    try:
        want = _parse_guid(args.guid) if args.guid else None
    except ValueError as exc:
        ap.error(str(exc))

    try:
        client = _open_client(args)
    except PortBusyError as exc:
        print(f"diagserv: {exc}", file=sys.stderr)
        return 1
    try:
        if args.list_only:
            _print_file_list(list_files(client, timeout=args.timeout))
            return 0
        if args.enumerate:
            _print_offering(enumerate_offering(client, timeout=args.timeout))
            return 0
        if args.pull_all:
            items = pull_all(client, args.out, chunk=args.chunk, timeout=args.timeout,
                             read_retries=args.read_retries, on_progress=_print_line)
            return 0 if items and all(i.path for i in items) else 1
        result = pull_file(client, chunk=args.chunk, timeout=args.timeout, guid=want,
                           read_retries=args.read_retries)
    except PullError as exc:
        # A finding, not a crash: one line and a nonzero exit, so a sweep can branch.
        kind = type(exc).__name__
        print(f"diagserv: {kind}: {exc}", file=sys.stderr)
        return 3 if isinstance(exc, NothingServed) else 1
    finally:
        client.close()

    print(f"guid (wire): {result.guid_wire}")
    print(f"guid (file): {result.guid_file}")
    print(f"size={result.file_size} held={result.bytes_held} chunks={result.chunks} "
          f"complete={result.verified_complete} read_acks={result.read_acks} "
          f"retries={result.read_retries} records={result.record_types}")
    if args.out:
        if not result.verified_complete:
            print(f"not writing {args.out}: the pull is incomplete", file=sys.stderr)
            return 1
        args.out.write_bytes(result.data)
        print(f"wrote {len(result.data)} bytes -> {args.out}")
    if args.verify:
        ok, msg = check_against(result, args.verify.read_bytes())
        print(f"VERIFY {msg}", file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    return 0 if result.verified_complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
