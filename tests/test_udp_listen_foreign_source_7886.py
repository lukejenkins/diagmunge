"""A second DGE1 *source* on a 0.0.0.0-bound udp-listen socket.

Two units attached to one host, each broadcasting its DGE1
stream to its own LAN subnet on :12809.
``diaggulp --transport udp-listen --port 12809`` (bound to 0.0.0.0) hears both.
The second unit's sequence numbers sat BEHIND the first unit's, so the forward-gap interleave detector
never fired: 3,576 of the second unit's datagrams were booked as "reordered" duplicates
and silently dropped, and ``suspect_interleaved`` read ``False``. A source whose
seqs ran AHEAD would instead have been delivered, splicing two modems' HDLC into
one DLF.

Sequence arithmetic cannot tell two sources apart; the source address can. The
transport latches the first source IP, drops (and counts) datagrams from any
other IP, and reports them. Two streams from ONE IP (the case the forward-gap
detector was written for) still reach the seq tracker unchanged.
"""
from __future__ import annotations

from diagmunge.transport import _UdpListenTransport

UNIT_B = ("192.0.2.1", 45899)
UNIT_A = ("198.51.100.1", 56555)


def _dge1(seq: int, payload: bytes, restart: bool = False) -> bytes:
    return (b"DGE1" + bytes([1, 1 if restart else 0]) + seq.to_bytes(4, "little")
            + len(payload).to_bytes(2, "little") + payload)


class _FakeSock:
    """recvfrom() replays (datagram, addr) pairs, then b'' (EOF)."""

    def __init__(self, items):
        self._items = list(items)

    def recvfrom(self, n):
        if self._items:
            return self._items.pop(0)
        return b"", ("0.0.0.0", 0)

    def recv(self, n):  # the old code path; must no longer be the only reader
        return self.recvfrom(n)[0]

    def fileno(self):
        return -1

    def close(self):
        pass


def _drain(t: _UdpListenTransport) -> list[bytes]:
    out = []
    while True:
        try:
            out.append(t.read(65536))
        except EOFError:
            return out


def _interleaved():
    """Unit B seq 2,264,667.. with the second unit's lower seqs between every datagram."""
    items = []
    for i in range(20):
        items.append((_dge1(2_264_667 + i, b"B%02d" % i), UNIT_B))
        items.append((_dge1(1_900_000 + i, b"A%02d" % i), UNIT_A))
    return items


def test_a_second_source_ip_never_reaches_the_stream():
    t = _UdpListenTransport(_FakeSock(_interleaved()))
    got = _drain(t)
    assert got == [b"B%02d" % i for i in range(20)]


def test_a_second_source_ip_is_reported_as_interleaved():
    t = _UdpListenTransport(_FakeSock(_interleaved()))
    _drain(t)
    r = t.gap_report()
    assert r["suspect_interleaved"] is True
    assert r["foreign_dropped"] == 20
    assert r["sources"] == ["192.0.2.1", "198.51.100.1"]
    # the kept stream's own accounting is clean: none of A's datagrams were
    # booked as reorders / duplicates of B's (the false-clean shape)
    assert r["received"] == 20
    assert r["duplicates_dropped"] == 0
    assert r["reordered"] == 0
    assert r["missing"] == 0


def test_one_source_ip_is_unchanged_and_clean():
    items = [(_dge1(100 + i, b"x%02d" % i), UNIT_B) for i in range(10)]
    t = _UdpListenTransport(_FakeSock(items))
    got = _drain(t)
    assert got == [b"x%02d" % i for i in range(10)]
    r = t.gap_report()
    assert r["suspect_interleaved"] is False
    assert r["foreign_dropped"] == 0
    assert r["sources"] == ["192.0.2.1"]


def test_a_new_source_port_from_the_same_ip_is_the_same_source():
    """A daemon restart re-binds its socket: same unit, new ephemeral port."""
    items = [(_dge1(100, b"a"), ("192.0.2.1", 40000)),
             (_dge1(0, b"b", restart=True), ("192.0.2.1", 40001)),
             (_dge1(1, b"c"), ("192.0.2.1", 40001))]
    t = _UdpListenTransport(_FakeSock(items))
    assert _drain(t) == [b"a", b"b", b"c"]
    r = t.gap_report()
    assert r["foreign_dropped"] == 0
    assert r["restarts"] == 1
    assert r["suspect_interleaved"] is False


def test_two_streams_from_one_ip_still_reach_the_seq_tracker():
    """The one-source, two-seq-baseline shape is not filtered
    by address; the forward-gap floor still flags it."""
    items = [(_dge1(155_196_914 + i, b"p"), UNIT_B) for i in range(3)]
    items += [(_dge1(641_632_047 + i, b"q"), UNIT_B) for i in range(3)]
    t = _UdpListenTransport(_FakeSock(items))
    assert len(_drain(t)) == 6
    r = t.gap_report()
    assert r["foreign_dropped"] == 0
    assert r["stream_switches"] == 1
    assert r["suspect_interleaved"] is True


def test_a_second_source_ahead_of_the_first_is_not_spliced_in():
    """The other direction: a foreign source whose seqs run AHEAD would be
    delivered by the seq tracker alone (a sub-floor forward gap), splicing
    two modems' HDLC into one capture."""
    items = []
    for i in range(10):
        items.append((_dge1(1000 + i, b"B%d" % i), UNIT_B))
        items.append((_dge1(5000 + i, b"A%d" % i), UNIT_A))
    t = _UdpListenTransport(_FakeSock(items))
    assert _drain(t) == [b"B%d" % i for i in range(10)]
    r = t.gap_report()
    assert r["missing"] == 0
    assert r["foreign_dropped"] == 10
