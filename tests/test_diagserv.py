"""diagmunge.diagserv: list and pull the files a modem serves over DIAG_SERV.

Every test here goes through a real :class:`diagmunge.DiagClient`, with HDLC
framing, CRC and select()-driven reads, against a fake modem behind a pipe. So
the client adapter, the framing and the flow are tested together, with no
hardware. All GUIDs and file contents are fabricated.
"""
import errno
import os
import struct

import pytest

# The decode extra: diagserv reads responses with diaggrok's DIAG_SERV decoder.
pytest.importorskip("diaggrok.diag_serv_file")

from diagmunge import DiagClient  # noqa: E402
from diagmunge import diagserv  # noqa: E402
from diagmunge.diag_serv_cmd import (  # noqa: E402
    DIAG_SERV_CLOSE,
    DIAG_SERV_FILE_LIST,
    DIAG_SERV_OPEN,
    DIAG_SERV_READ,
    build_close_request,
    build_file_list_request,
    build_open_request,
    build_read_request,
    parse_serv_request,
)
from diagmunge.diagserv import (  # noqa: E402
    SERV_GUARD,
    NoFileServer,
    NothingServed,
    PullError,
    check_against,
    list_files,
    pull_all,
    pull_file,
)
from diagmunge.guard import DiagRequestRefused  # noqa: E402
from diagmunge.transport import _crc16  # noqa: E402

GUID_A = bytes(range(0x10, 0x20))
GUID_B = bytes(range(0x30, 0x40))


# --------------------------------------------------------------------------- #
# Response frames (modem -> host)
# --------------------------------------------------------------------------- #
def _file_list(entries) -> bytes:
    body = bytearray(18 + 20 * len(entries))
    body[0:4] = bytes([0x80, 0x12, 0x16, 0x08])
    struct.pack_into("<HH", body, 12, 1, DIAG_SERV_FILE_LIST)
    struct.pack_into(">H", body, 16, len(entries))
    for i, (guid, size) in enumerate(entries):
        body[18 + 20 * i:34 + 20 * i] = guid
        struct.pack_into("<I", body, 34 + 20 * i, size)
    return bytes(body)


def _open(guid, handle) -> bytes:
    body = bytearray(35)
    body[0:4] = bytes([0x80, 0x12, 0x16, 0x08])
    struct.pack_into("<HH", body, 12, 1, DIAG_SERV_OPEN)
    body[16:32] = guid
    body[32] = handle
    return bytes(body)


def _read(offset, payload, handle, more, delayed_rsp_id=0x10) -> bytes:
    body = bytearray(27)
    body[0:4] = bytes([0x80, 0x12, 0x16, 0x08])
    struct.pack_into("<H", body, 8, delayed_rsp_id)
    struct.pack_into("<HHH", body, 10, 0x8000 if more else 0, 1, DIAG_SERV_READ)
    struct.pack_into("<H", body, 16, handle)
    struct.pack_into("<I", body, 18, offset)
    struct.pack_into("<H", body, 22, len(payload))
    return bytes(body) + payload


def _close(handle) -> bytes:
    body = bytearray(19)
    body[0:4] = bytes([0x80, 0x12, 0x16, 0x08])
    struct.pack_into("<HH", body, 12, 1, DIAG_SERV_CLOSE)
    struct.pack_into("<H", body, 16, handle)
    return bytes(body)


def _frame(body: bytes) -> bytes:
    raw = body + struct.pack("<H", _crc16(body))
    return raw.replace(b"\x7d", b"\x7d\x5d").replace(b"\x7e", b"\x7d\x5e") + b"\x7e"


def _unframe(frame: bytes) -> bytes:
    raw = frame.replace(b"\x7d\x5e", b"\x7e").replace(b"\x7d\x5d", b"\x7d")
    assert raw[-2:] == struct.pack("<H", _crc16(raw[:-2])), "bad CRC from the client"
    return raw[:-2]


class FakeModemPort:
    """A DiagClient transport that plays a QShrink4 file server.

    ``files`` maps a wire GUID to its bytes; ``announce`` overrides the size a
    FILE_LIST announces; ``serve_empty`` GUIDs answer every READ with no bytes
    (the "names a file it does not carry" firmware). Each READ is answered with a
    delayed-response empty ack, then the data, with a log frame in between, as
    the real servers do. ``silent`` answers nothing. ``stall`` withholds the
    reply to the first READ at each listed offset.
    """

    def __init__(self, files=None, *, announce=None, serve_empty=(), silent=False,
                 stall=(), foreign=False, refuse=(), refuse_with=0x13, stale=b"",
                 refuse_read_from=None):
        # ``refuse``: record types (or "binding") answered with a DIAG error
        # reply ``refuse_with`` echoing the request, as a pre-QShrink4 modem
        # does (an MDM9200 answers FILE_LIST with ``13 80 12 16 08 …``).
        # ``stale``: bytes the echo carries ahead of the request.
        self.refuse = set(refuse)
        # Refuse every READ at or past this offset (a server that stops mid-file).
        self.refuse_read_from = refuse_read_from
        self.refuse_with = refuse_with
        self.stale = stale
        self.files = dict(files or {})
        self.announce = dict(announce or {})
        self.serve_empty = set(serve_empty)
        self.silent = silent
        self.stall = set(stall)
        self.foreign = foreign   # also send a 0x80 frame from another subsystem
        self.requests: list[bytes] = []
        self._r, self._w = os.pipe()
        os.set_blocking(self._r, False)
        self._buf = b""
        self._handles: dict[int, bytes] = {}

    def fileno(self):
        return self._r

    def read(self, n):
        try:
            return os.read(self._r, n)
        except BlockingIOError:
            return b""

    def close(self):
        for fd in (self._r, self._w):
            try:
                os.close(fd)
            except OSError:
                pass

    def _reply(self, body):
        os.write(self._w, _frame(body))

    def write(self, data):
        self._buf += data
        while b"\x7e" in self._buf:
            frame, self._buf = self._buf.split(b"\x7e", 1)
            if frame:
                self._handle(_unframe(frame))

    def _handle(self, req):
        self.requests.append(req)
        if self.silent:
            return
        if req[0] == 0x4B:
            if "binding" in self.refuse:
                self._reply(bytes([self.refuse_with]) + self.stale + req)
            return  # otherwise this server ignores the binding query
        r = parse_serv_request(req)
        if (r.record_type == DIAG_SERV_READ and self.refuse_read_from is not None
                and r.offset >= self.refuse_read_from):
            self._reply(bytes([0x14]) + req)
            return
        if r.record_type in self.refuse:
            self._reply(bytes([self.refuse_with]) + self.stale + req)
            return
        if r.record_type == DIAG_SERV_FILE_LIST:
            self._reply(_file_list([(g, self.announce.get(g, len(d)))
                                    for g, d in self.files.items()]))
        elif r.record_type == DIAG_SERV_OPEN:
            handle = 4 + len(self._handles)
            self._handles[handle] = r.guid
            self._reply(_open(r.guid, handle))
        elif r.record_type == DIAG_SERV_READ:
            if r.offset in self.stall:
                self.stall.discard(r.offset)
                return
            guid = self._handles[r.handle]
            if guid in self.serve_empty:
                self._reply(_read(r.offset, b"", r.handle, False, delayed_rsp_id=0))
                return
            data = self.files[guid]
            chunk = data[r.offset:r.offset + r.length]
            more = r.offset + len(chunk) < len(data)
            self._reply(_read(r.offset, b"", r.handle, more))          # the delayed ack
            self._reply(bytes([0x10, 0x00]) + b"\x01" * 12)            # a log frame
            if self.foreign:
                self._reply(bytes([0x80, 0x13, 0x16, 0x08]) + bytes(23))  # not DIAG_SERV
            self._reply(_read(r.offset, chunk, r.handle, more))        # the data
        elif r.record_type == DIAG_SERV_CLOSE:
            self._reply(_close(r.handle))


def _client(port, guard=SERV_GUARD):
    return DiagClient(port, guard=guard)


QDB_A = bytes((i * 7) & 0xFF for i in range(9_500))   # three READs at 4000
QDB_B = b"\x5a" * 4_000


# --------------------------------------------------------------------------- #
# list_files
# --------------------------------------------------------------------------- #
def test_list_files_reports_every_file_and_sends_one_request():
    port = FakeModemPort({GUID_A: QDB_A, GUID_B: QDB_B})
    listing = list_files(_client(port))
    assert [f.guid for f in listing.files] == [GUID_A, GUID_B]
    assert [f.size for f in listing.files] == [len(QDB_A), len(QDB_B)]
    assert listing.count_matches and not listing.serves_nothing
    assert listing.files[0].guid_wire == "10111213-1415-1617-1819-1a1b1c1d1e1f"
    assert port.requests == [build_file_list_request()]


def test_a_size_zero_announcement_serves_nothing():
    port = FakeModemPort({GUID_A: b""})
    listing = list_files(_client(port))
    assert [f.size for f in listing.files] == [0]
    assert listing.serves_nothing


def test_a_silent_port_is_no_file_server_not_an_empty_list():
    with pytest.raises(NoFileServer, match="no DIAG_SERV response to FILE_LIST"):
        list_files(_client(FakeModemPort(silent=True)), timeout=0.2)


# --------------------------------------------------------------------------- #
# A modem that REFUSES (DIAG error reply echoing the request)
# --------------------------------------------------------------------------- #
def _timed(fn):
    import time
    t0 = time.monotonic()
    try:
        fn()
    finally:
        _timed.elapsed = time.monotonic() - t0


@pytest.mark.parametrize("err", [0x13, 0x14, 0x15])
def test_a_refused_file_list_is_no_file_server_at_once_not_a_timeout(err):
    # The live MDM9200 answer was `13 80 12 16 08 01 00 00 00` within ms; the old
    # matcher dropped it as noise and reported the same sentence a dead port gets.
    port = FakeModemPort({GUID_A: QDB_A}, refuse={DIAG_SERV_FILE_LIST}, refuse_with=err)
    with pytest.raises(NoFileServer, match=f"refused.*0x{err:02x}"):
        _timed(lambda: list_files(_client(port), timeout=5.0))
    assert _timed.elapsed < 2.0, "waited for the timeout instead of reading the refusal"


def test_a_refusal_with_stale_bytes_ahead_is_not_no_file_server():
    # The modem parsed <stale><request>. That says nothing about a file
    # server; a clean retry may succeed, so it must not read as "none here".
    port = FakeModemPort({GUID_A: QDB_A}, refuse={DIAG_SERV_FILE_LIST}, stale=b"ati\r")
    with pytest.raises(PullError, match="stale") as ei:
        _timed(lambda: list_files(_client(port), timeout=5.0))
    assert not isinstance(ei.value, NoFileServer)
    assert _timed.elapsed < 2.0


def test_enumerate_on_a_refusing_modem_reads_both_refusals_at_once():
    port = FakeModemPort({GUID_A: QDB_A}, refuse={"binding", DIAG_SERV_FILE_LIST})
    with pytest.raises(NoFileServer, match="refused"):
        _timed(lambda: diagserv.enumerate_offering(_client(port), timeout=5.0))
    assert _timed.elapsed < 2.0, "a refused binding query still waited out its timeout"


def test_a_refused_binding_alone_is_an_unreadable_binding_not_an_error():
    port = FakeModemPort({GUID_A: QDB_A}, refuse={"binding"})
    offering = diagserv.enumerate_offering(_client(port), timeout=5.0)
    assert offering.binding is None
    assert [e.guid for e in offering.file_entries] == [GUID_A]


def test_a_refused_open_fails_at_once_and_names_open():
    port = FakeModemPort({GUID_A: QDB_A}, refuse={DIAG_SERV_OPEN})
    with pytest.raises(PullError, match="OPEN.*refused") as ei:
        _timed(lambda: pull_file(_client(port), timeout=5.0))
    assert not isinstance(ei.value, NoFileServer)
    assert _timed.elapsed < 2.0


def test_a_read_refused_at_offset_0_is_nothing_served_at_once_and_not_retried():
    # The BG95-M1 (MDM9205) announces one qdb GUID at size 0, OPENs it, then
    # answers READ at offset 0 with 0x14: the same finding as a 0-byte READ.
    port = FakeModemPort({GUID_A: QDB_A}, refuse={DIAG_SERV_READ}, refuse_with=0x14)
    with pytest.raises(NothingServed, match=r"READ.*refused.*0x14") as ei:
        _timed(lambda: pull_file(_client(port), timeout=5.0, read_retries=4))
    assert ei.value.guid == "13121110-1514-1716-1819-1a1b1c1d1e1f"
    assert ei.value.size == len(QDB_A)
    assert _timed.elapsed < 2.0
    assert sum(1 for r in port.requests
               if r[:2] == b"\x80\x12" and parse_serv_request(r).record_type == DIAG_SERV_READ) == 1


def test_a_read_refused_mid_file_is_a_pull_error_not_nothing_served():
    port = FakeModemPort({GUID_A: QDB_A}, refuse_read_from=4000)
    with pytest.raises(PullError, match=r"READ at offset 0xfa0 refused") as ei:
        _timed(lambda: pull_file(_client(port), timeout=5.0))
    assert not isinstance(ei.value, NothingServed)
    assert _timed.elapsed < 2.0


@pytest.mark.parametrize("body,want", [
    (bytes.fromhex("8012160801000000"), True),           # a reply
    (bytes.fromhex("138012160801000000"), True),         # bad cmd echoing FILE_LIST
    (bytes.fromhex("13617469 0d8012160801000000"), True),  # stale-prefixed echo
    (bytes.fromhex("138013160801000000"), False),        # another subsystem's echo
    (bytes.fromhex("134b1222020000"), False),            # the binding query's echo
    (bytes.fromhex("1000") + bytes(12), False),          # a log frame
])
def test_is_diag_serv_reply(body, want):
    assert diagserv.is_diag_serv_reply(body) is want


@pytest.mark.parametrize("body,want", [
    (bytes.fromhex("4b12220200"), True),
    (bytes.fromhex("134b1222020000"), True),
    (bytes.fromhex("138012160801000000"), False),
])
def test_is_binding_reply(body, want):
    assert diagserv.is_binding_reply(body) is want


# --------------------------------------------------------------------------- #
# pull_file
# --------------------------------------------------------------------------- #
def test_pull_file_rebuilds_the_file_through_acks_and_log_frames():
    seen = []
    res = pull_file(_client(FakeModemPort({GUID_A: QDB_A})),
                    on_progress=lambda d, t, line: seen.append((d, t, line)))
    assert res.data == QDB_A
    assert res.verified_complete
    assert res.chunks == 3 and res.read_acks == 3
    assert res.record_types == {"FILE_LIST": 1, "OPEN": 1, "READ": 3, "CLOSE": 1}
    done = [d for d, _, _ in seen]
    assert done == sorted(done) and done[-1] == len(QDB_A)
    assert all(t == len(QDB_A) for _, t, _ in seen)
    assert all(isinstance(line, str) and line for _, _, line in seen)


def test_a_0x80_frame_from_another_subsystem_is_skipped():
    res = pull_file(_client(FakeModemPort({GUID_A: QDB_A}, foreign=True)))
    assert res.data == QDB_A and res.verified_complete


def test_pull_file_sends_exactly_the_protocol_requests():
    port = FakeModemPort({GUID_A: QDB_B})
    pull_file(_client(port))
    assert port.requests == [
        build_file_list_request(),
        build_open_request(GUID_A),
        build_read_request(handle=4, offset=0, length=4000),
        build_close_request(4),
    ]


def test_pull_file_picks_the_requested_guid():
    res = pull_file(_client(FakeModemPort({GUID_A: QDB_A, GUID_B: QDB_B})), guid=GUID_B)
    assert res.data == QDB_B and res.verified_complete


def test_an_unknown_guid_is_refused_not_swapped():
    with pytest.raises(PullError, match="not in the FILE_LIST"):
        pull_file(_client(FakeModemPort({GUID_A: QDB_A})), guid=GUID_B)


def test_a_read_that_stalls_once_is_retried():
    res = pull_file(_client(FakeModemPort({GUID_A: QDB_A}, stall={4000})),
                    timeout=0.2, read_retries=1)
    assert res.data == QDB_A and res.read_retries == 1


def test_a_read_that_stalls_with_no_retries_left_fails():
    with pytest.raises(PullError, match="no DIAG_SERV READ data at offset 0xfa0"):
        pull_file(_client(FakeModemPort({GUID_A: QDB_A}, stall={4000})),
                  timeout=0.2, read_retries=0)


def test_a_named_but_empty_file_is_nothing_served():
    port = FakeModemPort({GUID_A: b""}, serve_empty={GUID_A})
    with pytest.raises(NothingServed) as ei:
        pull_file(_client(port))
    assert ei.value.size == 0
    assert ei.value.guid == "13121110-1514-1716-1819-1a1b1c1d1e1f"
    assert isinstance(ei.value, PullError)


def test_announced_but_not_served_is_nothing_served_too():
    port = FakeModemPort({GUID_A: QDB_A}, serve_empty={GUID_A})
    with pytest.raises(NothingServed, match="serves 0 bytes") as ei:
        pull_file(_client(port))
    assert ei.value.size == len(QDB_A)


# --------------------------------------------------------------------------- #
# pull_all
# --------------------------------------------------------------------------- #
def test_pull_all_writes_complete_files_and_reports_the_rest(tmp_path):
    port = FakeModemPort({GUID_A: QDB_A, GUID_B: b""}, serve_empty={GUID_B})
    lines = []
    got = pull_all(_client(port), tmp_path / "qdb", on_progress=lambda d, t, l: lines.append(l))
    assert [g.file.guid for g in got] == [GUID_A, GUID_B]
    assert got[0].path == tmp_path / "qdb" / f"{got[0].file.guid_file}.qdb"
    assert got[0].path.read_bytes() == QDB_A
    assert got[1].path is None and "0 bytes" in got[1].error
    assert sorted(p.name for p in (tmp_path / "qdb").iterdir()) == [got[0].path.name]
    assert any(line.startswith("✓") for line in lines)
    assert any(line.startswith("✗") for line in lines)


def test_pull_all_on_a_silent_port_raises(tmp_path):
    with pytest.raises(NoFileServer):
        pull_all(_client(FakeModemPort(silent=True)), tmp_path, timeout=0.2)


def test_pull_all_does_not_write_an_incomplete_pull(tmp_path, monkeypatch):
    port = FakeModemPort({GUID_A: QDB_A})
    real = diagserv.pull_file

    def truncated(*a, **k):
        res = real(*a, **k)
        res.data = res.data[:4000]
        return res

    monkeypatch.setattr(diagserv, "pull_file", truncated)
    got = pull_all(_client(port), tmp_path)
    assert got[0].path is None and got[0].error.startswith("incomplete")
    assert list(tmp_path.iterdir()) == []


# --------------------------------------------------------------------------- #
# check_against
# --------------------------------------------------------------------------- #
def _done(data, size):
    return diagserv.PullResult(file_size=size, data=data, bytes_held=len(data),
                               complete=len(data) == size)


def test_a_partial_pull_is_never_verified_even_though_its_prefix_matches():
    ok, msg = check_against(_done(QDB_A[:4000], len(QDB_A)), QDB_A)
    assert not ok and msg.startswith("INCOMPLETE") and "4000 of 9500" in msg


def test_a_whole_pull_matches_a_longer_reference_and_says_so():
    ok, msg = check_against(_done(QDB_A, len(QDB_A)), QDB_A + b"tail")
    assert ok and "4 trailing byte(s)" in msg


def test_different_bytes_fail():
    ok, msg = check_against(_done(QDB_B, len(QDB_B)), QDB_A)
    assert not ok and msg.startswith("FAIL")


# --------------------------------------------------------------------------- #
# The guard
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("req", [
    build_file_list_request(),
    build_open_request(GUID_A),
    build_read_request(handle=1, offset=0, length=4000),
    build_close_request(1),
    bytes.fromhex("4b12220201"),       # the binding query
    b"\x00",                           # VERNO: allowed by the read-only rules
], ids=["file_list", "open", "read", "close", "binding", "verno"])
def test_the_serv_guard_allows_the_pull_requests(req):
    SERV_GUARD(req)


@pytest.mark.parametrize("req", [
    bytes.fromhex("8012170801000000"),     # DIAG_SERV, unknown command byte
    bytes.fromhex("80121608010009000000"),  # unknown record_type
    bytes.fromhex("8013160801000000"),     # 0x80 on another subsystem
    b"\x27" + bytes(130),                  # NV_WRITE
], ids=["cmd", "record_type", "subsystem", "nv_write"])
def test_the_serv_guard_refuses_everything_else(req):
    with pytest.raises(DiagRequestRefused):
        SERV_GUARD(req)


def test_a_refused_request_never_reaches_the_port():
    port = FakeModemPort({GUID_A: QDB_A})
    client = _client(port)
    with pytest.raises(DiagRequestRefused):
        client.send(0x27, bytes(130))
    assert port.requests == []


def test_the_plain_read_only_guard_refuses_a_pull():
    """Why SERV_GUARD exists: the generic read-only guard fails closed on 0x80."""
    port = FakeModemPort({GUID_A: QDB_A})
    with pytest.raises(DiagRequestRefused):
        list_files(_client(port, guard="read_only"))
    assert port.requests == []


# --------------------------------------------------------------------------- #
# DiagClient.from_serial(open_retries=)
# --------------------------------------------------------------------------- #
def _flaky_open(monkeypatch, failures, err=errno.EIO):
    calls = []

    def once(cls, port, baud):
        calls.append(port)
        if len(calls) <= failures:
            raise OSError(err, os.strerror(err))
        return DiagClient(FakeModemPort())

    monkeypatch.setattr(DiagClient, "_from_serial_once", classmethod(once))
    return calls


def test_from_serial_retries_a_transient_open_error(monkeypatch):
    calls = _flaky_open(monkeypatch, 2)
    client = DiagClient.from_serial("/dev/fake", open_retries=2, retry_backoff_s=0,
                                    guard=SERV_GUARD)
    assert len(calls) == 3 and client.guard is SERV_GUARD


def test_from_serial_gives_up_after_its_retries(monkeypatch):
    calls = _flaky_open(monkeypatch, 3, errno.ENOTCONN)
    with pytest.raises(OSError) as ei:
        DiagClient.from_serial("/dev/fake", open_retries=2, retry_backoff_s=0)
    assert ei.value.errno == errno.ENOTCONN and len(calls) == 3


def test_from_serial_does_not_retry_other_errors(monkeypatch):
    calls = _flaky_open(monkeypatch, 1, errno.ENOENT)
    with pytest.raises(OSError):
        DiagClient.from_serial("/dev/fake", open_retries=5, retry_backoff_s=0)
    assert len(calls) == 1


def test_from_serial_does_not_retry_by_default(monkeypatch):
    calls = _flaky_open(monkeypatch, 1)
    with pytest.raises(OSError):
        DiagClient.from_serial("/dev/fake", retry_backoff_s=0)
    assert len(calls) == 1


# --------------------------------------------------------------------------- #
# python -m diagmunge.diagserv
# --------------------------------------------------------------------------- #
def test_dry_run_prints_the_frames_and_opens_nothing(capsys, monkeypatch):
    monkeypatch.setattr(diagserv, "_open_client",
                        lambda a: pytest.fail("--dry-run must not open a port"))
    assert diagserv.main(["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "80 12 16 08 01 00 00 00" in out and "4b 12 22 02 01" in out


def test_cli_list_only(capsys, monkeypatch):
    port = FakeModemPort({GUID_A: QDB_A})
    monkeypatch.setattr(diagserv, "_open_client", lambda a: _client(port))
    assert diagserv.main(["--port", "/dev/fake", "--list-only"]) == 0
    out = capsys.readouterr().out
    assert "files announced: 1" in out and str(len(QDB_A)) in out


def test_cli_pull_writes_and_verifies(tmp_path, capsys, monkeypatch):
    ref = tmp_path / "ref.qdb"
    ref.write_bytes(QDB_A)
    out = tmp_path / "pulled.qdb"
    port = FakeModemPort({GUID_A: QDB_A})
    monkeypatch.setattr(diagserv, "_open_client", lambda a: _client(port))
    rc = diagserv.main(["--port", "/dev/fake", "--out", str(out), "--verify", str(ref)])
    assert rc == 0 and out.read_bytes() == QDB_A
    assert "VERIFY OK: 9500 bytes match" in capsys.readouterr().out


def test_cli_nothing_served_is_one_line_and_exit_3(capsys, monkeypatch):
    port = FakeModemPort({GUID_A: b""}, serve_empty={GUID_A})
    monkeypatch.setattr(diagserv, "_open_client", lambda a: _client(port))
    assert diagserv.main(["--port", "/dev/fake"]) == 3
    err = capsys.readouterr().err
    assert err.startswith("diagserv: NothingServed:") and "Traceback" not in err
