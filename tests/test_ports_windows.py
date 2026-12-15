# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""Windows modem discovery from COM-port metadata.

Runs on any OS: the port list is built from pyserial's own ``ListPortInfo``,
filled in the way ``serial.tools.list_ports_windows`` fills it.
"""
from __future__ import annotations

import pytest

pytest.importorskip("serial")
from serial.tools.list_ports_common import ListPortInfo  # noqa: E402

from diagmunge import ports  # noqa: E402


def com(device, vid, pid, location=None, serial=None, desc="", mfr=None):
    info = ListPortInfo(device, skip_link_detection=True)
    info.vid, info.pid = vid, pid
    info.location, info.serial_number = location, serial
    info.description = f"{desc} ({device})" if desc else device
    info.manufacturer = mfr
    return info


def eg25(hub="1-4", start=3):
    return [com(f"COM{start + i}", 0x2C7C, 0x0125, f"{hub}:x.{i}", "c1a2b3c4",
                f"Quectel USB Port {i}", "Quectel") for i in range(4)]


def test_one_modem_per_device_with_interface_numbers():
    [m] = ports.scan_windows(eg25())
    assert m.key == "usb:1-4" and m.bus == "USB"
    assert m.vendor == "Quectel" and m.vid_pid == "2c7c:0125"
    assert m.product == "Quectel USB Port 0"
    assert [(p.node, p.interface, p.kind, p.role) for p in m.ports] == [
        ("COM3", "00", "tty", "?"), ("COM4", "01", "tty", "?"),
        ("COM5", "02", "tty", "?"), ("COM6", "03", "tty", "?")]


def test_two_identical_modems_on_different_hubs_stay_apart():
    mods = ports.scan_windows(eg25("1-4", 3) + eg25("1-6", 10))
    assert [m.key for m in mods] == ["usb:1-4", "usb:1-6"]
    assert [len(m.ports) for m in mods] == [4, 4]


def test_placeholder_serials_do_not_merge_modems_on_different_hubs():
    a = [com("COM7", 0x1199, 0x9071, "1-2:x.2", "0123456789ABCDEF")]
    b = [com("COM9", 0x1199, 0x9071, "1-3:x.2", "0123456789ABCDEF")]
    mods = ports.scan_windows(a + b)
    assert [m.key for m in mods] == ["usb:1-2", "usb:1-3"]
    assert mods[0].vendor == "Sierra Wireless"


def test_non_modem_usb_serial_and_non_usb_ports_are_skipped():
    ftdi = com("COM1", 0x0403, 0x6001, "1-1", "A50285BI", "USB Serial Port")
    builtin = com("COM2", None, None)
    assert ports.scan_windows([ftdi, builtin] + eg25())[0].key == "usb:1-4"
    assert len(ports.scan_windows([ftdi, builtin])) == 0


def test_reference_vid_uses_the_manufacturer_string():
    [m] = ports.scan_windows([com("COM8", 0x05C6, 0x9091, "2-1:x.0", None,
                                  "HS-USB Diagnostics 9091", "Chipset Maker Inc.")])
    assert m.vendor == "Chipset Maker Inc."
    assert m.product == "HS-USB Diagnostics 9091"


def test_no_location_groups_by_serial_and_leaves_the_interface_blank():
    a = com("COM4", 0x2C7C, 0x0125, None, "c1a2b3c4")
    b = com("COM5", 0x2C7C, 0x0125, None, "c1a2b3c4")
    [m] = ports.scan_windows([a, b])
    assert m.key == "usb:2c7c:0125:c1a2b3c4"
    assert [p.interface for p in m.ports] == ["", ""]


def test_find_modems_on_windows_reads_com_ports(monkeypatch):
    monkeypatch.setattr(ports.sys, "platform", "win32")
    monkeypatch.setattr(ports, "_win_comports", lambda: eg25())
    assert [m.key for m in ports.find_modems()] == ["usb:1-4"]


def test_a_sysfs_root_is_still_read_as_linux_on_windows(monkeypatch, tmp_path):
    monkeypatch.setattr(ports.sys, "platform", "win32")
    monkeypatch.setattr(ports, "_win_comports", lambda: pytest.fail("COM ports read"))
    assert ports.find_modems(tmp_path) == []
