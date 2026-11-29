# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""find_libusb_device: pick ONE unit by USB port path when serials collide.

Two Alcatel MW41TM hotspots on one host both enumerate as 1bbb:0196 AND both
report iSerial "1234567890ABCDE" (a factory placeholder). Selecting by serial
then silently opened DIAG on whichever unit the bus listed first: the same
wrong-unit failure that selecting by a distinct serial removed. A USB port path
("1-1.2", the sysfs name) is the only handle that tells such units apart.
"""
import pytest

from diagmunge import find_libusb_device


class _Dev:
    def __init__(self, serial, bus, ports):
        self.serial_number = serial
        self.bus = bus
        self.port_numbers = ports


def _finder(*devs):
    def find(find_all=False, idVendor=None, idProduct=None):
        assert find_all is True
        return iter(devs)
    return find


SAME = "1234567890ABCDE"
FEB = _Dev(SAME, 1, (1, 2))
SEP = _Dev(SAME, 1, (1, 4, 4))
OTHER = _Dev("SYNTH0001", 1, (7,))


def test_path_picks_that_unit_even_when_listed_second():
    got = find_libusb_device(0x1BBB, 0x0196, path="1-1.4.4",
                             _find=_finder(FEB, SEP, OTHER))
    assert got is SEP


def test_duplicate_serial_is_refused_not_first_wins():
    with pytest.raises(RuntimeError) as e:
        find_libusb_device(0x1BBB, 0x0196, SAME, _find=_finder(FEB, SEP))
    msg = str(e.value)
    assert "share serial" in msg and "1-1.2" in msg and "1-1.4.4" in msg


def test_path_and_serial_must_agree():
    with pytest.raises(RuntimeError, match="1-1.2"):
        find_libusb_device(0x1BBB, 0x0196, "SYNTH0001", path="1-1.2",
                           _find=_finder(FEB, OTHER))


def test_unknown_path_names_the_paths_present():
    with pytest.raises(RuntimeError, match=r"'2-3'.*present: 1-1\.2, 1-1\.4\.4"):
        find_libusb_device(0x1BBB, 0x0196, path="2-3", _find=_finder(FEB, SEP))


def test_ambiguous_message_lists_paths_too():
    with pytest.raises(RuntimeError, match=r"1-1\.2.*--usb-path"):
        find_libusb_device(0x1BBB, 0x0196, _find=_finder(FEB, SEP))


def test_from_libusb_hands_its_path_to_the_finder(monkeypatch):
    pytest.importorskip("usb")
    import diagmunge.transport as tr
    seen = {}

    class _Stop(Exception):
        pass

    def fake_find(vid, pid, serial=None, *, path=None):
        seen.update(serial=serial, path=path)
        raise _Stop

    monkeypatch.setattr(tr, "find_libusb_device", fake_find)
    with pytest.raises(_Stop):
        tr.DiagClient.from_libusb(0x1BBB, 0x0196, path="1-1.2")
    assert seen == dict(serial=None, path="1-1.2")
