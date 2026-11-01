"""The SDX72 runtime-mask reply has a 3-byte header, not 7.

Every fixture below is a verbatim reply from a live Foxconn T99W640 X01
(SDX72, ``FDE2.F0.0.0.1.2.TO.001``, USB-only DIAG ``ttyUSB21``).

The sub_cmd 3 (GET_RT_MASK) reply there is ``03 <status u16 = 1>`` followed
by one u32 per SSID. It does not echo ss_id_first / ss_id_last, unlike the
EG25-G and EP06-A replies (``03 <first> <last> <status>``). Parsing it with
the 7-byte header dropped the range's first SSID, made every single-SSID range
(``8000..8000``, ``10300..10300``) read as UNREADABLE, and made the exit
restore write a one-SSID-shifted table that left each range's LAST SSID armed.
The SET_RT_MASK (sub_cmd 4) and GET_BUILD_MASK (sub_cmd 2) replies on the same
part keep the 7-byte header.
"""

from struct import pack, unpack_from

from diagmunge import f3mask as fm

#: sub_cmd 1 reply: 29 ranges, 787 SSIDs.
X01_RANGES_REPLY = bytes.fromhex(
    "0101001d00000000008e00f401fa01e803ef03d007d807b80bc60ba00faa0f9411e811"
    "f81108128813ad137c158d157017c21764197919581b5b1bbc1bc71b201c211c401f40"
    "1f34215421282330231c253125d827e2270b280f283c283c286e288928a028b0280429"
    "092968297c29312a542a312b472b00c063c0"
)
#: sub_cmd 3 for 500..506, all zero (31 B = 3 + 4 x 7).
X01_R500_ZERO = bytes.fromhex("0301" + "00" * 29)
#: sub_cmd 3 for 500..506 after SET_RT_MASK 500..506 = 0x11..0x17.
X01_R500_11_17 = bytes.fromhex(
    "030100110000001200000013000000140000001500000016000000"
    "17000000"
)
#: sub_cmd 3 for the single-SSID range 8000..8000.
X01_R8000_ZERO = bytes.fromhex("03010000000000")
X01_R8000_1F = bytes.fromhex("0301001f000000")
#: sub_cmd 2 (build mask) for 8000..8000 keeps the 7-byte header.
X01_R8000_BUILD = bytes.fromhex("02401f401f010000000000")


def test_the_short_rt_reply_parses_all_seven_entries_in_ssid_order():
    p = fm.parse_ext_msg_mask_table_reply(X01_R500_11_17, ss_id_first=500)
    assert p is not None
    sub, first, last, status, masks = p
    assert (sub, first, last, status) == (3, 500, 506, 1)
    assert masks == [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17]


def test_a_single_ssid_range_is_readable_not_unreadable():
    p = fm.parse_ext_msg_mask_table_reply(X01_R8000_1F, ss_id_first=8000)
    assert p is not None and p[4] == [0x1F]
    p0 = fm.parse_ext_msg_mask_table_reply(X01_R8000_ZERO, ss_id_first=8000)
    assert p0 is not None and p0[4] == [0]


def test_the_short_form_also_reads_for_range_zero():
    """Range 0 is where the two headers are closest: long echoes first=0."""
    body = bytes.fromhex("0301") + b"\x00" + pack("<I", 0x0A) + b"\x00" * 4 * 142
    p = fm.parse_ext_msg_mask_table_reply(body, ss_id_first=0)
    assert p is not None and len(p[4]) == 143 and p[4][0] == 0x0A


def test_the_long_form_still_wins_when_it_echoes_the_requested_first():
    ep06a = bytes.fromhex("03f401fa010100") + pack("<I", 0x1F) + b"\x00" * 24
    p = fm.parse_ext_msg_mask_table_reply(ep06a, ss_id_first=500)
    assert p is not None and p[1:3] == (500, 506) and p[4] == [0x1F] + [0] * 6


def test_a_request_at_first_1_reads_as_the_long_form():
    """``[1:3] == 1`` is both a long-form echo of 1 and the short-form status."""
    body = bytes.fromhex("030100050001 00".replace(" ", "")) + pack("<I", 0x1F) * 5
    p = fm.parse_ext_msg_mask_table_reply(body, ss_id_first=1)
    assert p is not None and p[1:3] == (1, 5) and p[4] == [0x1F] * 5


def test_the_build_mask_reply_on_the_same_part_stays_long_form():
    p = fm.parse_ext_msg_mask_table_reply(X01_R8000_BUILD, ss_id_first=8000)
    assert p is not None and p[0] == 2 and p[1:3] == (8000, 8000) and p[4] == [0]


def test_without_the_requested_first_the_parser_is_unchanged():
    """Callers that do not pass ss_id_first get the old 7-byte reading."""
    p = fm.parse_ext_msg_mask_table_reply(X01_R500_11_17)
    assert p is not None and p[4][0] == 0x12


class _X01:
    """Stateful 0x7D responder shaped like the measured X01 (SDX72)."""

    def __init__(self):
        self.ranges = fm._parse_ext_msg_ss_ranges(X01_RANGES_REPLY)
        self.mask = {s: 0 for f, l in self.ranges for s in range(f, l + 1)}

    def _range_of(self, ss):
        return next((f, l) for f, l in self.ranges if f <= ss <= l)

    def _send_recv(self, opcode, payload, timeout=5.0):
        sub = payload[0]
        if sub == 1:
            return 0x7D, X01_RANGES_REPLY
        if sub == 3:
            f, l = self._range_of(unpack_from("<H", payload, 1)[0])
            return 0x7D, b"\x03\x01\x00" + b"".join(
                pack("<I", self.mask[s]) for s in range(f, l + 1))
        if sub == 4:
            f, l = unpack_from("<HH", payload, 1)
            for i, s in enumerate(range(f, l + 1)):
                self.mask[s] = unpack_from("<I", payload, 7 + 4 * i)[0]
            return 0x7D, payload[:5] + b"\x01\x00" + payload[7:]
        if sub == 5:
            v = fm.ext_msg_set_all_stored_mask(unpack_from("<I", payload, 3)[0])
            for s in self.mask:
                self.mask[s] = v
            return 0x7D, b"\x05\x01\x00" + payload[3:7]
        raise AssertionError(f"unexpected sub_cmd {sub}")


def test_the_snapshot_is_complete_and_matches_the_modem():
    m = _X01()
    m.mask[506] = 0x1F
    m.mask[8000] = 0x08
    snap = fm.read_ext_msg_rt_mask_snapshot(m)
    assert snap is not None and snap.complete and snap.unreadable() == 0
    got = {s: v for f, l, masks in snap.ranges for s, v in zip(range(f, l + 1), masks)}
    assert got == m.mask


def test_restore_after_an_all_levels_arm_is_verified_and_does_not_drift(capsys):
    """The reproduction: three arm/restore cycles from a zero boot table."""
    m = _X01()
    for _ in range(3):
        snap = fm.read_ext_msg_rt_mask_snapshot(m)
        m._send_recv(0x7D, fm.build_ext_msg_config_set_all_rt_masks_request(
            fm.EXT_MSG_ALL_LEVELS))
        assert fm.restore_ext_msg_rt_mask(m, snap) is True
        assert set(m.mask.values()) == {0}
    assert "VERIFIED" in capsys.readouterr().err


def test_a_non_uniform_table_is_restored_entry_for_entry():
    m = _X01()
    m.mask.update({500: 0x11, 506: 0x17, 8000: 0x1F, 142: 0x02})
    want = dict(m.mask)
    snap = fm.read_ext_msg_rt_mask_snapshot(m)
    m._send_recv(0x7D, fm.build_ext_msg_config_set_all_rt_masks_request(
        fm.EXT_MSG_ALL_LEVELS))
    assert fm.restore_ext_msg_rt_mask(m, snap) is True
    assert m.mask == want
