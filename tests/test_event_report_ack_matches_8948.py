"""The EVENT_REPORT_F reply is told apart from an event frame by length.

The 0x60 on/off command and the unsolicited event reports share one opcode. A
disarm on a port still streaming events took the next queued event as the
command's reply. The reply body is ``00 00`` (a zero u16 length); a report that
carries events is longer. The event bodies below are synthetic, shaped like a
report: u16 length of the event region, then one event item.
"""

from struct import pack

from diagmunge.transport import event_report_ack_matches


def _report_body(n_payload: int) -> bytes:
    item = pack("<H", 0x0123) + bytes(8) + bytes(n_payload)   # id, timestamp, payload
    return pack("<H", len(item)) + item


def test_the_reply_body_is_accepted():
    assert event_report_ack_matches(0x60, b"\x00\x00")


def test_a_short_reply_is_accepted():
    # A firmware that answers with only an echo byte, or nothing, still replied.
    assert event_report_ack_matches(0x60, b"\x00")
    assert event_report_ack_matches(0x60, b"")


def test_an_event_report_is_drained_not_bound():
    assert not event_report_ack_matches(0x60, _report_body(0))
    assert not event_report_ack_matches(0x60, _report_body(120))


def test_a_three_byte_body_is_a_report_not_a_reply():
    assert not event_report_ack_matches(0x60, b"\x01\x00\xAA")


def test_another_opcode_never_matches():
    assert not event_report_ack_matches(0x73, b"\x00\x00")
    assert not event_report_ack_matches(0x13, b"\x00\x00")
