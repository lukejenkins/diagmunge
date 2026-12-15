"""diagmunge.ports: discovery from a fake sysfs tree, port open/close, the probe.

No hardware. Discovery reads a sysfs tree built in tmp_path. The open and probe
tests use pty pairs, with a thread on the master side playing the modem. The
close tests use a fake port, because a pty cannot model a USB tty whose OUT
endpoint is never read.
"""
from __future__ import annotations

import errno
import os
import pty
import struct
import threading
import time

import pytest
from pathlib import Path

serial = pytest.importorskip("serial")
from serial import serialposix  # noqa: E402

from diagmunge import ports  # noqa: E402
from diagmunge.transport import DiagClient  # noqa: E402


# ── discovery ────────────────────────────────────────────────────────────────

def _w(p, text):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text + "\n")


def _usb_device(root, name, vid, pid, product, serial_no, intfs):
    dev = root / "bus/usb/devices" / name
    _w(dev / "idVendor", vid)
    _w(dev / "idProduct", pid)
    _w(dev / "product", product)
    _w(dev / "serial", serial_no)
    drivers = root / "bus/usb/drivers"
    for num, cls, drv, children in intfs:
        intf = dev / f"{name}:1.{int(num, 16)}"
        _w(intf / "bInterfaceNumber", num)
        for f, v in zip(("bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"),
                        cls.split("/")):
            _w(intf / f, v)
        if drv:
            (drivers / drv).mkdir(parents=True, exist_ok=True)
            os.symlink(drivers / drv, intf / "driver")
        for c in children:
            if c.startswith(("cdc-wdm", "hiddev")):     # both live under usbmisc
                (intf / "usbmisc" / c).mkdir(parents=True)
            else:
                (intf / c).mkdir()


def _pcie_modem(root, bdf, vid, did, wwan_ports):
    dev = root / "devices/pci0000:00/0000:00:1c.0" / bdf
    _w(root / "bus/pci/devices" / bdf / "vendor", f"0x{vid}")
    _w(root / "bus/pci/devices" / bdf / "device", f"0x{did}")
    cls = root / "class/wwan"
    cls.mkdir(parents=True, exist_ok=True)
    base = dev / "mhi0/wwan/wwan0"
    base.mkdir(parents=True)
    os.symlink(base, cls / "wwan0")                     # the wwanN device itself
    for name, typ in wwan_ports:
        _w(base / name / "type", typ)
        os.symlink(base / name, cls / name)


@pytest.fixture
def sysfs(tmp_path):
    root = tmp_path / "sys"
    _usb_device(root, "1-1", "2c7c", "0125", "EXAMPLE MODEM", "0123456789ABCDEF", [
        ("00", "ff/ff/30", "option", ["ttyUSB0"]),
        ("02", "ff/00/00", "option", ["ttyUSB1"]),
        ("04", "ff/ff/ff", "qmi_wwan", ["cdc-wdm0"]),
        ("05", "ff/42/01", "", []),
    ])
    _usb_device(root, "1-2", "046d", "c52b", "A MOUSE", "X", [
        ("00", "03/01/02", "usbhid", []),
    ])
    _usb_device(root, "1-3", "abcd", "0001", "UNKNOWN MAKER MODEM", "S1", [
        ("00", "02/02/01", "cdc_acm", ["ttyACM0"]),
    ])
    _pcie_modem(root, "0000:03:00.0", "105b", "e0ab",
                [("wwan0at0", "AT"), ("wwan0qcdm0", "QCDM"), ("wwan0mbim0", "MBIM")])
    return root


def test_usb_modem_ports_and_first_guess_roles(sysfs):
    mods = {m.key: m for m in ports.find_modems(sysfs)}
    m = mods["usb:1-1"]
    assert (m.bus, m.vendor, m.vid_pid, m.product) == ("USB", "Quectel", "2c7c:0125",
                                                       "EXAMPLE MODEM")
    got = [(p.kind, p.node, p.interface, p.driver, p.role) for p in m.ports]
    assert got == [
        ("tty", "/dev/ttyUSB0", "00", "option", "DIAG"),
        ("tty", "/dev/ttyUSB1", "02", "option", "?"),
        ("cdc-wdm", "/dev/cdc-wdm0", "04", "qmi_wwan", "QMI"),
        ("adb", None, "05", "", "ADB"),
    ]


def test_non_modem_devices_are_skipped_and_modem_drivers_count(sysfs):
    keys = [m.key for m in ports.find_modems(sysfs)]
    assert "usb:1-2" not in keys                                 # the mouse
    assert "usb:1-3" in keys                                     # unknown vendor, cdc_acm


def test_pcie_modem_from_class_wwan(sysfs):
    m = next(m for m in ports.find_modems(sysfs) if m.bus == "PCIe")
    assert (m.key, m.vendor, m.vid_pid) == ("pci:0000:03:00.0", "Foxconn", "105b:e0ab")
    assert [(p.node, p.role) for p in m.ports] == [
        ("/dev/wwan0at0", "AT"), ("/dev/wwan0mbim0", "MBIM"), ("/dev/wwan0qcdm0", "DIAG")]


def _uci_modem(root, bdf, vid, did, chans, cls_name="mhi_uci_q"):
    """A PCIe modem on an out-of-tree MHI driver: no /sys/class/wwan, one class
    entry per channel, named mhi_<CHANNEL>, under the PCI function."""
    dev = root / "devices/pci0000:00/0000:00:1c.0" / bdf
    _w(root / "bus/pci/devices" / bdf / "vendor", f"0x{vid}")
    _w(root / "bus/pci/devices" / bdf / "device", f"0x{did}")
    cls = root / "class" / cls_name
    cls.mkdir(parents=True, exist_ok=True)
    for chan in chans:
        node = dev / f"{did}_00.01.00_{chan}" / cls_name / f"mhi_{chan}"
        node.mkdir(parents=True)
        os.symlink(node, cls / f"mhi_{chan}")


def test_pcie_modem_on_an_out_of_tree_mhi_driver(tmp_path):
    root = tmp_path / "sys"
    _uci_modem(root, "0000:01:00.0", "17cb", "0308",
               ["ADB", "DIAG", "DUN", "LOOPBACK", "QMI0"])
    mods = ports.find_modems(root)
    assert [m.key for m in mods] == ["pci:0000:01:00.0"]
    m = mods[0]
    assert (m.bus, m.vid_pid) == ("PCIe", "17cb:0308")
    assert [(p.kind, p.node, p.role) for p in m.ports] == [
        ("mhi", "/dev/mhi_ADB", "ADB"), ("mhi", "/dev/mhi_DIAG", "DIAG"),
        ("mhi", "/dev/mhi_DUN", "AT"), ("mhi", "/dev/mhi_QMI0", "QMI")]
    assert m.role("DIAG").node == "/dev/mhi_DIAG"


def test_uci_ports_join_the_wwan_modem_on_the_same_pci_function(sysfs):
    _uci_modem(sysfs, "0000:03:00.0", "105b", "e0ab", ["DIAG"], cls_name="mhi_uci")
    pcie = [m for m in ports.find_modems(sysfs) if m.bus == "PCIe"]
    assert [m.key for m in pcie] == ["pci:0000:03:00.0"]
    assert ("/dev/mhi_DIAG", "DIAG") in [(p.node, p.role) for p in pcie[0].ports]


@pytest.fixture(autouse=True)
def _no_host_status_file(monkeypatch, tmp_path_factory):
    """Keep every test off this host's real qcseriald status file."""
    monkeypatch.setattr(ports, "QCSERIALD_STATUS_FILE",
                        tmp_path_factory.mktemp("nostatus") / "qcseriald.status")
    monkeypatch.setattr(ports, "QCSERIALD_USER_STATUS_FILE",
                        tmp_path_factory.mktemp("nouserstatus") / "qcseriald.status")
    monkeypatch.delenv("QCSERIALD_RUN_DIR", raising=False)


def _bridge_dir(d, names, target):
    d.mkdir(parents=True, exist_ok=True)
    for n in names:
        os.symlink(target, d / f"tty.qcserial-{n}")


def test_macos_bridge_ports_become_one_modem(tmp_path):
    tty = tmp_path / "ttys004"
    tty.write_text("")
    _bridge_dir(tmp_path / "dev", ["diag", "at0", "at1", "nmea"], tty)
    mods = ports.scan_bridge([tmp_path / "dev"])
    assert [m.key for m in mods] == ["bridge:qcserial"]
    m = mods[0]
    assert [(p.kind, p.node, p.role) for p in m.ports] == [
        ("tty", str(tmp_path / "dev/tty.qcserial-diag"), "DIAG"),
        ("tty", str(tmp_path / "dev/tty.qcserial-nmea"), "NMEA"),
        ("tty", str(tmp_path / "dev/tty.qcserial-at0"), "AT"),
        ("tty", str(tmp_path / "dev/tty.qcserial-at1"), "AT")]
    assert m.name                         # shown before identify() names the model


def test_macos_bridge_dangling_nodes_are_a_stopped_daemon(tmp_path):
    _bridge_dir(tmp_path / "dev", ["diag", "at0"], tmp_path / "gone")
    assert ports.scan_bridge([tmp_path / "dev"]) == []


def test_macos_bridge_first_directory_wins_per_port(tmp_path):
    tty = tmp_path / "ttys001"
    tty.write_text("")
    _bridge_dir(tmp_path / "dev", ["diag"], tty)
    _bridge_dir(tmp_path / "home/dev", ["diag", "at0"], tty)
    nodes = [p.node for p in ports.scan_bridge([tmp_path / "dev", tmp_path / "home/dev"])[0].ports]
    assert nodes == [str(tmp_path / "dev/tty.qcserial-diag"),
                     str(tmp_path / "home/dev/tty.qcserial-at0")]


def test_macos_bridge_qmi_socket():
    import shutil
    import socket
    import tempfile
    # macOS caps an AF_UNIX path at 104 bytes and pytest's tmp_path under
    # /private/var/folders/... is longer: bind in a short directory instead.
    d = Path(tempfile.mkdtemp(prefix="qs", dir="/tmp"))
    s = socket.socket(socket.AF_UNIX)
    try:
        s.bind(str(d / "tty.qcserial-qmi.sock"))
        m = ports.scan_bridge([d])[0]
    finally:
        s.close()
        shutil.rmtree(d, ignore_errors=True)
    assert [(p.kind, p.role) for p in m.ports] == [("socket", "QMI")]


def test_find_modems_on_macos_reads_the_bridge(tmp_path, monkeypatch):
    tty = tmp_path / "ttys009"
    tty.write_text("")
    _bridge_dir(tmp_path / "dev", ["diag"], tty)
    monkeypatch.setattr(ports.sys, "platform", "darwin")
    monkeypatch.setattr(ports, "BRIDGE_DIRS", (tmp_path / "dev",))
    assert [m.key for m in ports.find_modems()] == ["bridge:qcserial"]


def test_empty_tree_finds_nothing(tmp_path):
    assert ports.find_modems(tmp_path) == []


def test_modem_names():
    m = ports.Modem(key="usb:1", bus="USB", vendor="SIMCom", product="",
                    model="SIMCOM_SIM8202G-M2")
    assert m.short_model == "SIM8202G-M2" and m.name == "SIMCom SIM8202G-M2"
    assert ports.Modem(key="k", bus="USB", vendor="Telit", product="x").name == "Telit"


@pytest.mark.parametrize("s,want", [
    ("0123456789ABCDEF", True), ("000000", True), ("FFFF", True), ("aaaaaa", True),
    ("", True), ("ab", True), ("a1b2c3d4", False),
])
def test_placeholder_serial(s, want):
    assert ports.placeholder_serial(s) is want


# ── opening a port that refuses DTR/RTS ──────────────────────────────────────

@pytest.fixture
def pty_pair():
    master, slave = pty.openpty()
    node = os.ttyname(slave)
    yield master, node
    os.close(slave)
    os.close(master)


def _refuse(err):
    def update(self):
        raise OSError(err, os.strerror(err))
    return update


def test_open_port_survives_dtr_rts_epipe(monkeypatch, pty_pair):
    _, node = pty_pair
    monkeypatch.setattr(serialposix.Serial, "_update_dtr_state", _refuse(errno.EPIPE))
    monkeypatch.setattr(serialposix.Serial, "_update_rts_state", _refuse(errno.EPIPE))
    ser = ports.open_port(node)
    try:
        assert ser.is_open
        ser.write(b"x")
    finally:
        ser.close()


def test_open_port_still_raises_other_line_errors(monkeypatch, pty_pair):
    _, node = pty_pair
    monkeypatch.setattr(serialposix.Serial, "_update_dtr_state", _refuse(errno.EIO))
    with pytest.raises((serial.SerialException, OSError)):
        ports.open_port(node)


# ── the probe, against a pty playing the modem ───────────────────────────────

def _modem_thread(master, reply, stop):
    """Read requests from the master side; answer each with reply(request_bytes)."""
    def run():
        buf = b""
        while not stop.is_set():
            try:
                chunk = os.read(master, 4096)
            except OSError:
                return
            buf += chunk
            out = reply(buf)
            if out is not None:
                buf = b""
                os.write(master, out)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def _verno_reply(req):
    if req.endswith(b"\x7e") and req[:1] == b"\x00":
        body = b"Jan 01 202612:00:00Jan 01 202612:00:00EXAMPLE\x00"
        return DiagClient(None)._hdlc_encapsulate(b"\x00" + body)
    return None


def test_probe_finds_diag_through_diagclient(pty_pair):
    master, node = pty_pair
    stop = threading.Event()
    _modem_thread(master, _verno_reply, stop)
    try:
        p = ports.probe_port(ports.Port("tty", node, "00", "ff/ff/30", "option", "DIAG", "class"))
    finally:
        stop.set()
    assert (p.role, p.how) == ("DIAG", "probe")


def test_probe_checks_an_mhi_channel_named_diag(pty_pair):
    """An out-of-tree MHI node gets its role from the channel name; the probe
    still asks it, so a DIAG channel that does not answer is not shown as DIAG."""
    master, node = pty_pair
    stop = threading.Event()
    _modem_thread(master, _verno_reply, stop)
    try:
        p = ports.probe_port(ports.Port("mhi", node, "mhi_DIAG", "", "mhi_uci_q", "DIAG", "name"))
    finally:
        stop.set()
    assert (p.role, p.how) == ("DIAG", "probe")


def test_diag_request_returns_the_matching_reply(pty_pair):
    master, node = pty_pair
    stop = threading.Event()
    _modem_thread(master, _verno_reply, stop)
    ser = ports.open_port(node)
    try:
        op, body = ports.diag_request(ser, 0x00, timeout=2.0)
    finally:
        ports.close(ser)
        stop.set()
    assert op == 0x00 and body.endswith(b"EXAMPLE\x00")


def test_diag_request_refuses_a_write_before_sending(pty_pair):
    from diagmunge.guard import DiagRequestRefused
    _, node = pty_pair
    ser = ports.open_port(node)
    try:
        with pytest.raises(DiagRequestRefused):
            ports.diag_request(ser, 0x27, b"\x00\x00", timeout=0.2)     # NV_WRITE
    finally:
        ports.close(ser)


def test_probe_finds_at(pty_pair):
    master, node = pty_pair
    stop = threading.Event()
    _modem_thread(master, lambda req: b"\r\nOK\r\n" if req.endswith(b"AT\r") else None, stop)
    try:
        p = ports.probe_port(ports.Port("tty", node, "02", "ff/00/00", "option"))
    finally:
        stop.set()
    assert (p.role, p.how) == ("AT", "probe")


def test_probe_finds_nmea_by_listening(pty_pair):
    master, node = pty_pair
    stop = threading.Event()

    def stream():                       # an NMEA port talks once a second, unasked
        while not stop.is_set():
            try:
                os.write(master, b"$GPGGA,,,,,,0,,,,,,,,*66\r\n")
            except OSError:
                return
            time.sleep(0.2)
    threading.Thread(target=stream, daemon=True).start()
    try:
        p = ports.probe_port(ports.Port("tty", node, "03", "ff/00/00", "option"))
    finally:
        stop.set()
    assert (p.role, p.how) == ("NMEA", "probe")


def test_probe_leaves_non_serial_ports_alone():
    p = ports.Port("cdc-wdm", "/dev/cdc-wdm0", "04", "ff/ff/ff", "qmi_wwan", "QMI", "class")
    assert ports.probe_port(p).how == "class"


# ── closing a port that never took what we sent ──────────────────────────────

OFF = ports._CW_OFFSET


class FakeSer:
    def __init__(self, node="/dev/ttyFAKE0", pending=0, close_s=0.0):
        self.port, self._pending, self.close_s = node, pending, close_s
        self.closed = threading.Event()
        self.writes: list[bytes] = []
        self.timeout = 0.05

    @property
    def out_waiting(self):
        return self._pending

    def fileno(self):
        return 99

    def close(self):
        time.sleep(self.close_s)
        self.closed.set()

    def reset_input_buffer(self):
        pass

    def write(self, b):
        self.writes.append(b)
        self._pending += len(b)          # a port that never reads: it all stays queued

    def read(self, n):
        time.sleep(0.01)
        return b""


class FakeTTY:
    """TIOCGSERIAL/TIOCSSERIAL on one tty; records every write of closing_wait."""

    def __init__(self, closing_wait=3000, allowed=True):
        self.cw, self.allowed, self.sets = closing_wait, allowed, []

    def ioctl(self, fd, req, buf, *a):
        if req == ports.TIOCGSERIAL:
            struct.pack_into("=H", buf, OFF, self.cw)
            return 0
        if req == ports.TIOCSSERIAL:
            if not self.allowed:
                raise PermissionError(1, "Operation not permitted")
            self.cw = struct.unpack_from("=H", buf, OFF)[0]
            self.sets.append(self.cw)
            return 0
        raise AssertionError(req)


@pytest.fixture
def tty(monkeypatch):
    t = FakeTTY()
    monkeypatch.setattr(ports, "_ioctl", t.ioctl)
    monkeypatch.setattr(ports, "_reopen", lambda node: 98)
    monkeypatch.setattr(ports, "_close_fd", lambda fd: None)
    ports._CLOSING.clear()
    yield t
    ports._CLOSING.clear()


def test_nothing_pending_is_a_plain_close(tty):
    s = FakeSer(pending=0)
    assert ports.close(s) == "plain"
    assert s.closed.is_set() and tty.sets == []


def test_stuck_port_with_privilege_closes_now_and_restores(tty):
    s = FakeSer(pending=7)
    assert ports.close(s) == "nowait"
    assert s.closed.is_set()
    assert tty.sets == [ports.CLOSING_WAIT_NONE, 3000]


def test_port_already_none_is_never_written(tty):
    tty.cw = ports.CLOSING_WAIT_NONE
    assert ports.close(FakeSer(pending=7)) == "nowait"
    assert tty.sets == []


def test_restore_skipped_if_someone_changed_it_meanwhile(tty):
    s = FakeSer(pending=7)
    real_close = s.close

    def close_and_meddle():
        real_close()
        tty.cw = 500
    s.close = close_and_meddle
    assert ports.close(s) == "nowait"
    assert tty.sets == [ports.CLOSING_WAIT_NONE] and tty.cw == 500


def test_stuck_port_without_privilege_detaches_and_is_remembered(tty):
    tty.allowed = False
    s = FakeSer(node="/dev/ttyFAKE1", pending=7, close_s=0.6)
    t = time.monotonic()
    assert ports.close(s) == "detached"
    assert time.monotonic() - t < 0.3
    assert ports.closing("/dev/ttyFAKE1")
    with pytest.raises(serial.SerialException, match="still closing"):
        ports.open_port("/dev/ttyFAKE1")
    assert s.closed.wait(3)
    for _ in range(100):
        if not ports.closing("/dev/ttyFAKE1"):
            break
        time.sleep(0.01)
    assert not ports.closing("/dev/ttyFAKE1")


def _port(node, cls="ff/00/00"):
    return ports.Port(kind="tty", node=node, interface="03", usb_class=cls, role="?")


def test_probe_skips_a_port_still_closing(tty, monkeypatch):
    ports._CLOSING["/dev/ttyFAKE2"] = time.monotonic()
    monkeypatch.setattr(ports, "open_port", lambda *a, **k: pytest.fail("opened a closing port"))
    p = ports.probe_port(_port("/dev/ttyFAKE2"))
    assert p.role == "?" and "closing" in p.how


def test_probe_sends_nothing_more_to_a_port_that_did_not_take_the_first(tty, monkeypatch):
    s = FakeSer(node="/dev/ttyFAKE3")
    monkeypatch.setattr(ports, "open_port", lambda *a, **k: s)
    t = time.monotonic()
    p = ports.probe_port(_port("/dev/ttyFAKE3"))
    assert s.writes == [b"AT\r"]                          # no DIAG request after it
    assert p.role == "?" and "does not read" in p.how
    assert time.monotonic() - t < 3.0
    assert s.closed.is_set()


def test_identify_moves_to_the_next_at_port_when_the_first_is_silent(tty, monkeypatch):
    m = ports.Modem(key="usb:1-1", bus="USB", vendor="Telit", product="X", vid_pid="1bc7:1040")
    m.ports = [_port("/dev/ttyA"), _port("/dev/ttyB")]
    m.ports[0].role, m.ports[1].role = "AT", "AT2"
    opened = []

    def fake_open(node, *a, **k):
        opened.append(node)
        return node

    def fake_at(ser, cmd, timeout=3.0):
        if ser == "/dev/ttyA":
            return False, ["(no answer)"]
        return True, {"AT": [], "AT+CGMM": ["EXAMPLE-1"], "AT+CGMR": ["EX_1.00.000 1"],
                      "AT+CGSN": ["001010000000001"]}[cmd]
    monkeypatch.setattr(ports, "open_port", fake_open)
    monkeypatch.setattr(ports._at, "command", fake_at)
    monkeypatch.setattr(ports, "close", lambda s: "plain")
    ports.identify(m)
    assert opened == ["/dev/ttyA", "/dev/ttyB"]
    assert (m.model, m.firmware, m.imei) == ("EXAMPLE-1", "EX_1.00.000", "001010000000001")


def _silent_then_at(calls):
    def fake(p):
        calls.append(p.node)
        if p.node == "/dev/ttyA":
            p.how = "does not read what is sent"
        elif calls.count("/dev/ttyB") > 1:
            p.role, p.how = "AT", "probe"
        return p
    return fake


def _two_port_modem():
    m = ports.Modem(key="usb:1-1", bus="USB", vendor="Telit", product="X")
    m.ports = [_port("/dev/ttyA"), _port("/dev/ttyB")]
    return m


def test_silent_ports_are_probed_again_once_the_stuck_one_is_closed(tty, monkeypatch):
    calls, seen = [], []
    monkeypatch.setattr(ports, "probe_port", _silent_then_at(calls))
    m = ports.probe_modem(_two_port_modem(), on_progress=lambda d, t, line: seen.append((d, t)))
    assert m.ports[1].role == "AT"
    assert calls.count("/dev/ttyA") == 1
    assert sorted(seen) == [(1, 2), (2, 2)]


def test_no_second_try_while_the_stuck_port_is_still_closing(tty, monkeypatch):
    calls = []
    monkeypatch.setattr(ports, "probe_port", _silent_then_at(calls))
    ports._CLOSING["/dev/ttyA"] = time.monotonic()
    m = ports.probe_modem(_two_port_modem())
    assert calls.count("/dev/ttyB") == 1 and m.ports[1].role == "?"


def test_second_at_port_is_named_at2(monkeypatch):
    def fake(p):
        p.role = "AT"
        return p
    monkeypatch.setattr(ports, "probe_port", fake)
    m = ports.probe_modem(_two_port_modem())
    assert [p.role for p in m.ports] == ["AT", "AT2"]


def test_import_diagmunge_ports_needs_no_pyserial():
    import subprocess
    import sys
    code = ("import sys; sys.modules['serial'] = None; "
            "import diagmunge.ports, diagmunge.at; print('ok')")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert r.stdout.strip() == "ok", r.stderr


def test_reference_design_vid_is_a_modem_named_by_its_own_usb_manufacturer(tmp_path):
    root = tmp_path / "sys"
    _usb_device(root, "2-1", "05c6", "90db", "SDX REFERENCE", "S2", [
        ("00", "ff/ff/30", "", ["ttyUSB0"]),          # no driver bound yet
    ])
    _w(root / "bus/usb/devices/2-1/manufacturer", "EXAMPLE OEM")
    m = ports.find_modems(root)[0]
    assert (m.vendor, m.vid_pid) == ("EXAMPLE OEM", "05c6:90db")
    assert [p.role for p in m.ports] == ["DIAG"]


# ── live findings (Inseego M2100, Telit LM960A18) ─────────────────────────────

def test_a_hiddev_node_is_a_hid_port_not_a_cdc_wdm_control_node(tmp_path):
    """usbmisc holds both cdc-wdm (QMI/MBIM control) and hiddev nodes. An
    Inseego M2100's HID function (its USB mode-switch channel) was listed as a
    'cdc-wdm' port with role '?', so diagtui offered it the serial tries."""
    root = tmp_path / "sys"
    _usb_device(root, "2-2", "05c6", "90b6", "EXAMPLE HOTSPOT", "S3", [
        ("02", "ff/00/00", "option", ["ttyUSB9"]),
        ("05", "03/00/00", "usbhid", ["hiddev0"]),
        ("06", "ff/ff/ff", "qmi_wwan", ["cdc-wdm0"]),
    ])
    m = ports.find_modems(root)[0]
    got = [(p.kind, p.node, p.role) for p in m.ports]
    assert got == [("tty", "/dev/ttyUSB9", "?"), ("hid", "/dev/hiddev0", "HID"),
                   ("cdc-wdm", "/dev/cdc-wdm0", "QMI")]


def test_a_hid_port_is_never_probed(monkeypatch):
    monkeypatch.setattr(ports, "open_port", lambda *a, **k: pytest.fail("opened a HID node"))
    p = ports.Port(kind="hid", node="/dev/hiddev0", interface="05", usb_class="03/00/00",
                   driver="usbhid", role="HID", how="class")
    assert ports.probe_port(p).role == "HID"


def test_third_and_later_at_ports_are_numbered(monkeypatch):
    """A Telit LM960A18 has three AT ports (if04-if06); two were both 'AT2'."""
    def fake(p):
        p.role = "AT"
        return p
    monkeypatch.setattr(ports, "probe_port", fake)
    m = ports.Modem(key="usb:1-1", bus="USB", vendor="Telit", product="X")
    m.ports = [_port("/dev/ttyA"), _port("/dev/ttyB"), _port("/dev/ttyC"), _port("/dev/ttyD")]
    ports.probe_modem(m)
    assert [p.role for p in m.ports] == ["AT", "AT2", "AT3", "AT4"]
    assert m.roles == ["AT"]


def test_identify_tries_every_numbered_at_port(tty, monkeypatch):
    m = ports.Modem(key="usb:1-1", bus="USB", vendor="Telit", product="X")
    m.ports = [_port("/dev/ttyA"), _port("/dev/ttyC")]
    m.ports[0].role, m.ports[1].role = "AT", "AT3"
    opened = []
    monkeypatch.setattr(ports, "open_port", lambda node, *a, **k: (opened.append(node), node)[1])
    monkeypatch.setattr(ports, "close", lambda s: "plain")
    monkeypatch.setattr(ports._at, "command", lambda ser, cmd, timeout=3.0: (False, ["(no answer)"]))
    ports.identify(m)
    assert opened == ["/dev/ttyA", "/dev/ttyC"]


def test_identify_keeps_firmware_and_imei_sent_without_a_final_ok(tty, monkeypatch):
    """Inseego M2100: AT+CGMR / AT+CGSN send the value and never send OK."""
    m = ports.Modem(key="usb:2-2", bus="USB", vendor="Novatel Wireless", product="X")
    m.ports = [_port("/dev/ttyA")]
    m.ports[0].role = "AT"

    def fake_at(ser, cmd, timeout=3.0):
        return {"AT": (True, []), "AT+CGMM": (True, ["EXAMPLE-1"]),
                "AT+CGMR": (False, ["EX_1.00.000  SVN 1 [2022-01-01] (Release Build)"]),
                "AT+CGSN": (False, ["001010000000001"])}[cmd]
    monkeypatch.setattr(ports, "open_port", lambda node, *a, **k: node)
    monkeypatch.setattr(ports, "close", lambda s: "plain")
    monkeypatch.setattr(ports._at, "command", fake_at)
    ports.identify(m)
    assert (m.model, m.firmware, m.imei) == ("EXAMPLE-1", "EX_1.00.000", "001010000000001")


def test_identify_does_not_take_an_error_line_as_firmware(tty, monkeypatch):
    m = ports.Modem(key="usb:1-1", bus="USB", vendor="X", product="X")
    m.ports = [_port("/dev/ttyA")]
    m.ports[0].role = "AT"
    monkeypatch.setattr(ports, "open_port", lambda node, *a, **k: node)
    monkeypatch.setattr(ports, "close", lambda s: "plain")
    monkeypatch.setattr(ports._at, "command", lambda ser, cmd, timeout=3.0:
                        (True, []) if cmd == "AT" else (False, ["+CME ERROR: 4"]))
    ports.identify(m)
    assert (m.model, m.firmware, m.imei) == ("", "", "")


# ── identity and the full port list from qcseriald's status file ───────────

def _status(path, links, state="running", pid=None, device="1a8d:100d",
            serial="ABC123", location="0x03110000"):
    lines = [f"pid={pid if pid is not None else os.getpid()}", "written_ms=1",
             f"state={state}", f"bridges={len(links)}"]
    if device:
        lines.append(f"device={device} serial={serial} location={location}")
    for name, link in links.items():
        lines.append(f"port.{name}=healthy usb2pty=1 pty2usb=1 rx=0 tx=0 link={link}")
    path.write_text("\n".join(lines) + "\n")
    return path


def _nodes(d, names, tty):
    _bridge_dir(d, names, tty)
    return {n: str(d / f"tty.qcserial-{n}") for n in names}


def test_bridge_identity_comes_from_the_status_file(tmp_path):
    tty = tmp_path / "ttys004"
    tty.write_text("")
    links = _nodes(tmp_path / "dev", ["at0", "diag", "at1"], tty)
    st = _status(tmp_path / "qcseriald.status", links)
    m, = ports.scan_bridge([tmp_path / "dev"], status_file=st)
    assert m.key == "bridge:1a8d:100d:0x03110000"
    assert (m.vid_pid, m.serial, m.vendor) == ("1a8d:100d", "ABC123", "BandLuxe")
    # roles keep the fixed-name order (diag first), whatever order the file used
    assert [(p.interface, p.role) for p in m.ports] == [
        ("diag", "DIAG"), ("at0", "AT"), ("at1", "AT")]


def test_bridge_status_lists_ports_the_fixed_names_miss(tmp_path):
    tty = tmp_path / "ttys005"
    tty.write_text("")
    links = _nodes(tmp_path / "dev", ["diag", "at0", "at1", "at2", "port3"], tty)
    st = _status(tmp_path / "s", links, device="05c6:f622")
    m, = ports.scan_bridge([tmp_path / "dev"], status_file=st)
    assert [(p.interface, p.role) for p in m.ports] == [
        ("diag", "DIAG"), ("at0", "AT"), ("at1", "AT"), ("at2", "AT"), ("port3", "?")]
    assert m.vendor == ""                 # a reference-design VID has no maker name


def test_two_bridged_modems_get_different_keys(tmp_path):
    tty = tmp_path / "ttys006"
    tty.write_text("")
    links = _nodes(tmp_path / "dev", ["diag"], tty)
    a = ports.scan_bridge([tmp_path / "dev"],
                          status_file=_status(tmp_path / "a", links, location="0x01100000"))
    b = ports.scan_bridge([tmp_path / "dev"],
                          status_file=_status(tmp_path / "b", links, location="0x02200000"))
    assert a[0].key != b[0].key


@pytest.mark.parametrize("kw", [{"state": "stopped"}, {"pid": 2 ** 22 + 12345}])
def test_a_stale_status_file_falls_back_to_fixed_names(tmp_path, kw):
    tty = tmp_path / "ttys007"
    tty.write_text("")
    links = _nodes(tmp_path / "dev", ["diag", "at0"], tty)
    st = _status(tmp_path / "s", links, **kw)
    assert ports.read_bridge_status(st) is None
    m, = ports.scan_bridge([tmp_path / "dev"], status_file=st)
    assert (m.key, m.vid_pid, m.serial) == ("bridge:qcserial", "", "")
    assert [p.interface for p in m.ports] == ["diag", "at0"]


def test_status_file_whose_ports_are_gone_drops_its_identity(tmp_path):
    tty = tmp_path / "ttys008"
    tty.write_text("")
    _bridge_dir(tmp_path / "dev", ["diag"], tty)
    st = _status(tmp_path / "s", {"diag": str(tmp_path / "elsewhere/tty.qcserial-diag")})
    m, = ports.scan_bridge([tmp_path / "dev"], status_file=st)
    assert m.key == "bridge:qcserial" and m.vid_pid == ""


def test_missing_status_file_and_placeholder_serial(tmp_path):
    assert ports.read_bridge_status(tmp_path / "nope") is None
    tty = tmp_path / "ttys010"
    tty.write_text("")
    links = _nodes(tmp_path / "dev", ["diag"], tty)
    got = ports.read_bridge_status(_status(tmp_path / "s", links, serial="-"))
    assert got["serial"] == "" and got["ports"] == links


def test_fixed_names_include_at2_without_a_status_file(tmp_path):
    tty = tmp_path / "ttys011"
    tty.write_text("")
    _bridge_dir(tmp_path / "dev", ["diag", "at2"], tty)
    m, = ports.scan_bridge([tmp_path / "dev"], status_file=tmp_path / "absent")
    assert [p.interface for p in m.ports] == ["diag", "at2"]



# ── a daemon run without root keeps its status file per user ────────────────

def _status_6884(path, pid, vid_pid="2c7c:0125", link="/x/dev/tty.qcserial-at0"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"pid={pid}\nstate=running\nselector=*:* serial=-\nbridges=1\n"
                    f"device={vid_pid} serial=- location=0x01\n"
                    f"port.at0=healthy usb2pty=1 pty2usb=1 rx=1 tx=1 link={link}\n")


def _dead_pid_6884():
    import subprocess
    p = subprocess.Popen(["true"])
    p.wait()
    return p.pid


def test_a_user_run_daemon_is_found_without_the_root_status_file():
    _status_6884(ports.QCSERIALD_USER_STATUS_FILE, os.getpid())
    st = ports.read_bridge_status()
    assert st is not None and st["vid_pid"] == "2c7c:0125"
    assert ports.qcseriald_status_file() == ports.QCSERIALD_USER_STATUS_FILE


def test_the_live_instance_wins_over_a_dead_one_in_either_domain():
    _status_6884(ports.QCSERIALD_USER_STATUS_FILE, _dead_pid_6884(), vid_pid="2c7c:0125")
    _status_6884(ports.QCSERIALD_STATUS_FILE, os.getpid(), vid_pid="1a8d:100d")
    assert ports.read_bridge_status()["vid_pid"] == "1a8d:100d"
    assert ports.qcseriald_status_file() == ports.QCSERIALD_STATUS_FILE


def test_qcseriald_run_dir_is_looked_at_first(tmp_path, monkeypatch):
    run = tmp_path / "run"
    _status_6884(run / "qcseriald.status", os.getpid(), vid_pid="2c7c:0700")
    _status_6884(ports.QCSERIALD_STATUS_FILE, os.getpid(), vid_pid="1a8d:100d")
    monkeypatch.setenv("QCSERIALD_RUN_DIR", str(run))
    assert ports.read_bridge_status()["vid_pid"] == "2c7c:0700"
    assert ports.qcseriald_status_file() == run / "qcseriald.status"


def test_with_no_live_instance_the_status_path_is_the_root_one():
    """Unchanged answer for a host with no daemon: callers that print or open
    the path get the long-standing /var/run spelling, not a per-user guess."""
    assert ports.qcseriald_status_file() == ports.QCSERIALD_STATUS_FILE
    assert ports.read_bridge_status() is None


def test_an_explicit_path_is_still_read_alone(tmp_path):
    _status_6884(ports.QCSERIALD_USER_STATUS_FILE, os.getpid())
    assert ports.read_bridge_status(tmp_path / "absent.status") is None
