# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""find_libusb_device: pick ONE unit when several share a VID:PID.

Three Inseego SDX55 units on one host all enumerate as 05c6:90b6. A bare
usb.core.find returned whichever the bus listed first, so DIAG opened on an
arbitrary unit with nothing saying which.
"""
import pytest

from diagmunge import find_libusb_device


class _Dev:
    def __init__(self, serial):
        self._s = serial

    @property
    def serial_number(self):
        if isinstance(self._s, Exception):
            raise self._s
        return self._s


def _finder(*devs):
    def find(find_all=False, idVendor=None, idProduct=None):
        assert find_all is True and (idVendor, idProduct) == (0x05C6, 0x90B6)
        return iter(devs)
    return find


UNITS = (_Dev("1234abcd"), _Dev("5678ef01"), _Dev("9abc0def"))


def test_serial_picks_that_unit_not_the_first():
    assert find_libusb_device(0x05C6, 0x90B6, "5678ef01", _find=_finder(*UNITS)) is UNITS[1]


def test_ambiguous_match_without_serial_is_refused_and_lists_serials():
    with pytest.raises(RuntimeError) as e:
        find_libusb_device(0x05C6, 0x90B6, _find=_finder(*UNITS))
    msg = str(e.value)
    assert "3 devices" in msg and "1234abcd" in msg and "9abc0def" in msg


def test_a_single_match_needs_no_serial():
    assert find_libusb_device(0x05C6, 0x90B6, _find=_finder(UNITS[0])) is UNITS[0]


def test_unknown_serial_names_what_is_present():
    with pytest.raises(RuntimeError, match=r"'deadbeef'.*present: 1234abcd"):
        find_libusb_device(0x05C6, 0x90B6, "deadbeef", _find=_finder(*UNITS))


def test_nothing_enumerated_is_not_found():
    with pytest.raises(RuntimeError, match="not found"):
        find_libusb_device(0x05C6, 0x90B6, _find=_finder())


def test_an_unreadable_serial_does_not_crash_the_match():
    bad = _Dev(ValueError("langid"))
    assert find_libusb_device(0x05C6, 0x90B6, "9abc0def", _find=_finder(bad, UNITS[2])) is UNITS[2]


def test_from_libusb_hands_its_serial_to_the_finder(monkeypatch):
    pytest.importorskip("usb")
    import diagmunge.transport as tr
    seen = {}

    class _Stop(Exception):
        pass

    def fake_find(vid, pid, serial=None, *, path=None):
        seen.update(vid=vid, pid=pid, serial=serial)
        raise _Stop

    monkeypatch.setattr(tr, "find_libusb_device", fake_find)
    with pytest.raises(_Stop):
        tr.DiagClient.from_libusb(0x05C6, 0x90B6, serial="5678ef01")
    assert seen == dict(vid=0x05C6, pid=0x90B6, serial="5678ef01")
