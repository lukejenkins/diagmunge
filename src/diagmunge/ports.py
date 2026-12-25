# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""Find a computer's cellular modems and work out what each of their ports is.

* :func:`find_modems` reads Linux sysfs (USB, and PCIe/MHI on the in-kernel
  or an out-of-tree MHI driver) and returns
  :class:`Modem` records with their :class:`Port` list. On macOS it finds the
  modem the qcseriald-darwin daemon has bridged; on Windows, USB modems from
  their COM ports (:func:`scan_windows`). It writes nothing. Other
  platforms get ``[]``.
* :func:`probe_port` / :func:`probe_modem` ask each serial port what it is
  (AT, DIAG or NMEA) with read-only requests: ``AT``, the DIAG version request
  (opcode 0x00, through :class:`diagmunge.DiagClient` with the read-only guard),
  and a second of listening for ``$G`` sentences.
* :func:`identify` fills in model, firmware and IMEI over the first AT port that
  answers.
* :func:`open_port` / :func:`close` open and close a modem's tty without the two
  traps below.

Two port behaviours this module handles:

1. **A port that refuses its modem-control lines.** Some DIAG interfaces stall the
   USB SET_CONTROL_LINE_STATE request that setting DTR/RTS sends, so the ioctl
   fails with EPIPE (seen on Quectel, Foxconn and others). pyserial ignores only
   EINVAL/ENOTTY there and fails the whole open. DIAG does not use DTR or RTS, so
   :func:`open_port` skips an EPIPE there.
2. **A port that never reads what is sent** (a GNSS port with GNSS off, say).
   Bytes written to it sit in an in-flight USB transfer, and ``close()`` then
   waits the tty's ``closing_wait``: 30 s on usb-serial. Flushing does not help.
   :func:`close` sets ``closing_wait`` to NONE for that one close and puts it back
   (needs CAP_SYS_ADMIN); without the privilege it closes on a thread, and
   :func:`open_port` refuses to reopen the port until that close is done, because
   Linux ``tty_open()`` waits for a tty in its final close.

pyserial is imported only when a port is opened (the ``serial`` extra).
"""
from __future__ import annotations

import os
import re
import stat
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from . import at as _at

__all__ = [
    "Port", "Modem", "MODEM_VENDORS", "REFERENCE_VIDS", "MODEM_DRIVERS", "WWAN_ROLES",
    "find_modems", "scan_usb", "scan_pcie", "scan_bridge", "scan_windows", "MHI_UCI_ROLES",
    "QCSERIALD_STATUS_FILE", "QCSERIALD_USER_STATUS_FILE", "qcseriald_status_file",
    "read_bridge_status",
    "BRIDGE_DIRS", "BRIDGE_PORTS",
    "open_port", "close", "closing", "stuck", "diag_request",
    "probe_port", "probe_modem", "identify", "is_at",
    "placeholder_serial", "clean_model",
]

SYS = Path("/sys")

#: USB vendor IDs of cellular-module makers, with the name shown for each.
MODEM_VENDORS = {
    "1199": "Sierra Wireless", "2c7c": "Quectel", "1bc7": "Telit",
    "2cb7": "Fibocom", "1e0e": "SIMCom", "12d1": "Huawei", "19d2": "ZTE",
    "1410": "Novatel", "0846": "Netgear", "0489": "Foxconn", "105b": "Foxconn",
    "413c": "Dell", "03f0": "HP", "1508": "Fibocom", "2dee": "MeiG",
    "1c9e": "Longcheer", "2020": "Wistron", "0e8d": "MediaTek",
    "1a8d": "BandLuxe",
}
#: Modem vendor IDs shown by the device's own USB manufacturer string: the
#: chipset vendor's reference designs, which many makers ship unchanged.
REFERENCE_VIDS = frozenset({"05c6", "05c7"})

#: Drivers that bind modem functions. A device with one of these is a modem even
#: from a vendor not listed above.
MODEM_DRIVERS = {"option", "qcserial", "qmi_wwan", "cdc_mbim", "sierra", "cdc_acm",
                 "mhi_wwan_ctrl", "mhi_net", "mhi-pci-generic"}

#: /sys/class/wwan port names → role (the kernel's WWAN framework names them).
WWAN_ROLES = {"AT": "AT", "QCDM": "DIAG", "NMEA": "NMEA", "MBIM": "MBIM", "QMI": "QMI",
              "FIREHOSE": "FIREHOSE", "XMMRPC": "?"}


@dataclass
class Port:
    """One function of a modem: a serial port, a control node or an ADB interface."""
    kind: str                 # tty | cdc-wdm | hid | adb | net | wwan | mhi
    node: str | None          # /dev/... (None for ADB)
    interface: str            # USB interface number ("00") or the wwan port name
    usb_class: str = ""       # "ff/ff/30"
    driver: str = ""
    role: str = "?"           # AT | AT2 | AT3… | DIAG | NMEA | QMI | MBIM | ADB | HID | ?
    how: str = ""             # how the role was decided ("probe", "class", "name")


@dataclass
class Modem:
    key: str                  # stable within a scan: "usb:2-1" or "pci:0000:03:00.0"
    bus: str                  # USB | PCIe
    vendor: str
    product: str
    vid_pid: str = ""
    serial: str = ""
    ports: list[Port] = field(default_factory=list)
    # filled in by identify()
    model: str = ""
    firmware: str = ""
    imei: str = ""

    def role(self, role: str) -> Port | None:
        return next((p for p in self.ports if p.role == role), None)

    @property
    def short_model(self) -> str:
        """The model the modem reports (AT+CGMM) without the vendor prefix."""
        return clean_model(self.vendor, self.model)

    @property
    def name(self) -> str:
        """Vendor + model. The USB product string is often marketing text or a
        reference-design name, so it is not used."""
        if self.model:
            return f"{self.vendor} {self.short_model}".strip()
        return self.vendor or self.product

    @property
    def roles(self) -> list[str]:
        order = ["AT", "DIAG", "NMEA", "QMI", "MBIM", "ADB"]
        have = {p.role for p in self.ports}
        return [r for r in order if r in have]


# ── discovery (Linux sysfs) ──────────────────────────────────────────────────

def _read(p: Path) -> str:
    try:
        return p.read_text().strip()
    except OSError:
        return ""


def _driver(p: Path) -> str:
    try:
        return os.path.basename(os.readlink(p / "driver"))
    except OSError:
        return ""


def _children(p: Path, sub: str) -> list[str]:
    try:
        return sorted(os.listdir(p / sub))
    except OSError:
        return []


def _class_role(cls: str, driver: str) -> tuple[str, str]:
    """A first guess from the USB interface class; serial ports are confirmed by probe."""
    if cls == "ff/42/01":
        return "ADB", "class"
    if driver == "cdc_mbim" or cls.startswith("02/0e"):
        return "MBIM", "class"
    if driver == "qmi_wwan":
        return "QMI", "class"
    if cls.endswith("/30") and cls.startswith("ff/"):
        return "DIAG", "class"
    return "?", ""


def _usb_interfaces(dev: Path) -> list[Port]:
    ports: list[Port] = []
    for intf in sorted(dev.glob(f"{dev.name}:*")):
        num = _read(intf / "bInterfaceNumber")
        cls = "/".join(_read(intf / f) for f in
                       ("bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"))
        drv = _driver(intf)
        role, how = _class_role(cls, drv)
        ttys = [t for t in os.listdir(intf) if t.startswith(("ttyUSB", "ttyACM"))] \
            if intf.is_dir() else []
        ttys += _children(intf, "tty")
        if role == "ADB":
            ports.append(Port("adb", None, num, cls, drv, "ADB", how))
            continue
        for t in sorted(set(ttys)):
            ports.append(Port("tty", f"/dev/{t}", num, cls, drv, role, how))
        for w in _children(intf, "usbmisc"):
            # usbmisc holds hiddev nodes too: a HID function is not a control port
            # (on an Inseego hotspot it is the USB mode-switch channel), so it is
            # listed as what it is and never sent serial probes.
            if w.startswith("hiddev"):
                ports.append(Port("hid", f"/dev/{w}", num, cls, drv, "HID", "class"))
            else:
                ports.append(Port("cdc-wdm", f"/dev/{w}", num, cls, drv, role, how))
    return ports


def scan_usb(sys_root: Path = SYS) -> list[Modem]:
    """USB modems: a known modem vendor, or any device bound to a modem driver."""
    out = []
    for dev in sorted((Path(sys_root) / "bus/usb/devices").glob("*")):
        vid = _read(dev / "idVendor")
        if not vid or ":" in dev.name:
            continue
        ports = _usb_interfaces(dev)
        drivers = {p.driver for p in ports}
        if vid not in MODEM_VENDORS and vid not in REFERENCE_VIDS \
                and not (drivers & MODEM_DRIVERS):
            continue
        if not ports:
            continue
        pid = _read(dev / "idProduct")
        vendor = MODEM_VENDORS.get(vid) or _read(dev / "manufacturer") or vid
        out.append(Modem(key=f"usb:{dev.name}", bus="USB", vendor=vendor,
                         product=_read(dev / "product"), vid_pid=f"{vid}:{pid}",
                         serial=_read(dev / "serial"), ports=ports))
    return out


def _pci_function(port: Path) -> str | None:
    """The PCI address (``0000:01:00.0``) a class entry hangs under, if any."""
    try:
        real = Path(os.path.realpath(port))
    except OSError:
        return None
    return next((p.name for p in real.parents if p.name.count(":") == 2
                 and "." in p.name), None)


def _pci_modem(sys_root: Path, by_dev: dict[str, Modem], pci: str) -> Modem:
    m = by_dev.get(pci)
    if m is None:
        pdev = sys_root / "bus/pci/devices" / pci
        vid = _read(pdev / "vendor").replace("0x", "")
        did = _read(pdev / "device").replace("0x", "")
        m = by_dev[pci] = Modem(key=f"pci:{pci}", bus="PCIe",
                                vendor=MODEM_VENDORS.get(vid, vid or "PCIe modem"),
                                product="", vid_pid=f"{vid}:{did}")
    return m


#: Channel name → role for the out-of-tree MHI drivers' character devices
#: (``/dev/mhi_DIAG`` and so on). DUN is the AT channel. Channels left out
#: (LOOPBACK, EFS, the BHI boot node) are not ports a user talks to.
MHI_UCI_ROLES = {"DIAG": "DIAG", "DUN": "AT", "AT": "AT", "MBIM": "MBIM",
                 "ADB": "ADB", "GNSS": "NMEA", "NMEA": "NMEA"}


def _uci_role(name: str) -> str | None:
    chan = name.split("_", 1)[1].upper() if "_" in name else name.upper()
    if re.fullmatch(r"QMI\d*", chan):
        return "QMI"
    return MHI_UCI_ROLES.get(chan)


def scan_pcie(sys_root: Path = SYS) -> list[Modem]:
    """PCIe (MHI) modems.

    The in-kernel driver exposes a modem's functions through /sys/class/wwan,
    each with a ``type`` file. Out-of-tree MHI drivers register their own class
    instead (``mhi_uci_q``, ``mhi_uci``), one ``mhi_<CHANNEL>`` entry per
    channel, with no ``type`` file. Both are read, and ports on the same PCI
    function are one modem.
    """
    sys_root = Path(sys_root)
    by_dev: dict[str, Modem] = {}
    for port in sorted((sys_root / "class/wwan").glob("*")):
        pci = _pci_function(port)
        if pci is None:
            continue
        m = _pci_modem(sys_root, by_dev, pci)
        role = WWAN_ROLES.get(_read(port / "type").upper())
        if role is None:          # the wwanN device itself, not a port
            continue
        m.ports.append(Port("wwan", f"/dev/{port.name}", port.name, "", "", role, "name"))
    for cls in sorted((sys_root / "class").glob("mhi_uci*")):
        for port in sorted(cls.glob("*")):
            role = _uci_role(port.name)
            pci = _pci_function(port) if role else None
            if pci is None:
                continue
            m = _pci_modem(sys_root, by_dev, pci)
            m.ports.append(Port("mhi", f"/dev/{port.name}", port.name, "", cls.name,
                                role, "name"))
    return [m for m in by_dev.values() if m.ports]


# ── discovery (macOS, through the qcseriald-darwin bridge) ───────────────────

#: Where the qcseriald-darwin user-space driver publishes its port nodes:
#: /dev, or ~/dev when SIP keeps it out of /dev.
BRIDGE_DIRS = (Path("/dev"), Path("~/dev").expanduser())
#: Its node names (``tty.qcserial-<name>``) → role, in the order shown. Used only
#: when the daemon's status file cannot be read; the file lists every port.
BRIDGE_PORTS = {"diag": "DIAG", "nmea": "NMEA", "at0": "AT", "at1": "AT", "at2": "AT"}
_BRIDGE_QMI = "tty.qcserial-qmi.sock"
#: The daemon's status file: state, the bound device and one line per port. Spell
#: the paths only here; callers import them. A daemon run as root writes the
#: first; one run as a user (USB access needs no root) writes the second;
#: ``$QCSERIALD_RUN_DIR`` moves either. Use :func:`qcseriald_status_file` to get
#: the one a live daemon is writing.
QCSERIALD_STATUS_FILE = Path("/var/run/qcseriald.status")
QCSERIALD_USER_STATUS_FILE = (Path("~/Library/Application Support/qcseriald").expanduser()
                              / "qcseriald.status")


def _is_socket(p: Path) -> bool:
    try:
        return stat.S_ISSOCK(os.stat(p).st_mode)
    except OSError:
        return False


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:          # alive, owned by root
        return True
    except OSError:
        return False
    return True


def _status_candidates() -> list[Path]:
    """Where a daemon may be writing its status file, most specific first."""
    out = []
    run = os.environ.get("QCSERIALD_RUN_DIR")
    if run:
        out.append(Path(run) / "qcseriald.status")
    out += [QCSERIALD_USER_STATUS_FILE, QCSERIALD_STATUS_FILE]
    return out


def qcseriald_status_file() -> Path:
    """The status file of the live qcseriald-darwin daemon on this host.

    Looks in ``$QCSERIALD_RUN_DIR``, then the per-user path, then
    :data:`QCSERIALD_STATUS_FILE`, and returns the first whose daemon is running
    (``state=running``, pid alive). With none live it returns
    :data:`QCSERIALD_STATUS_FILE`, the long-standing spelling.
    """
    for cand in _status_candidates():
        if _parse_bridge_status(cand) is not None:
            return cand
    return QCSERIALD_STATUS_FILE


def read_bridge_status(path=None) -> dict | None:
    """The running qcseriald-darwin daemon's status file, parsed, or None.

    With no ``path`` every place a daemon may write it is tried
    (:func:`qcseriald_status_file`), so a daemon run without root is found too.

    The file (``key=value`` lines) carries ``state=``, ``pid=``, ``device=<vid:pid>
    serial=<s|-> location=0x<hex>`` and one ``port.<name>=<health> … link=<node>``
    line per bridged port. Returns ``{"vid_pid", "serial", "location", "ports":
    {name: link}}``, or None when the file is absent or unreadable, the state is not
    ``running``, or its ``pid`` is dead (a crashed daemon leaves the file behind).
    """
    if path is not None:
        return _parse_bridge_status(Path(path))
    for cand in _status_candidates():
        st = _parse_bridge_status(cand)
        if st is not None:
            return st
    return None


def _parse_bridge_status(path: Path) -> dict | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    top: dict[str, str] = {}
    device: dict[str, str] = {}
    port_links: dict[str, str] = {}
    for line in text.splitlines():
        fields = dict(f.split("=", 1) for f in line.split() if "=" in f)
        if not fields:
            continue
        first = line.split("=", 1)[0]
        if first == "device":
            device = fields
        elif first.startswith("port."):
            name = first[len("port."):]
            if name and fields.get("link"):
                port_links[name] = fields["link"]
        else:
            top.update(fields)
    if top.get("state") != "running":
        return None
    pid = top.get("pid", "")
    if pid.isdigit() and not _pid_alive(int(pid)):
        return None
    try:
        location = int(device.get("location", "0"), 16)
    except ValueError:
        location = 0
    serial = device.get("serial", "")
    return {"vid_pid": device.get("device", "").lower(),
            "serial": "" if serial == "-" else serial,
            "location": location,
            "ports": port_links}


def _bridge_role(name: str) -> str:
    """The role of a bridged port, from the name the daemon gave it."""
    n = name.lower()
    if n == "diag":
        return "DIAG"
    if n == "nmea":
        return "NMEA"
    if n.startswith("qmi"):
        return "QMI"
    if re.fullmatch(r"at\d*", n):
        return "AT"
    return "?"                        # portN: the daemon could not classify it


def _bridge_order(name: str) -> tuple:
    known = list(BRIDGE_PORTS)
    return (known.index(name) if name in known else len(known), name)


def scan_bridge(dirs=None, status_file=None) -> list[Modem]:
    """The modem a running qcseriald-darwin daemon has bridged, if any.

    macOS has no kernel driver for these modems' serial functions. The daemon
    claims the USB device and publishes each function as a symlink to a pty
    (``tty.qcserial-diag`` → ``/dev/ttysNNN``) plus a unix socket for QMI. A
    node is used only if its target exists: a dangling link is left behind by a
    stopped daemon.

    The daemon's status file (:data:`QCSERIALD_STATUS_FILE`) names the device
    (vid:pid, serial, USB location) and every port it published, ``at2`` and
    ``portN`` included. When it is readable those are used, and the modem is
    keyed ``bridge:<vid:pid>:<location>``. Otherwise the fixed names in
    :data:`BRIDGE_PORTS` are looked up in ``dirs`` (first directory with the
    node wins) and the modem has no identity. Needs no privilege.
    """
    dirs = [Path(d) for d in (BRIDGE_DIRS if dirs is None else dirs)]
    status = read_bridge_status(status_file)
    found: list[Port] = []
    if status and status["ports"]:
        for name in sorted(status["ports"], key=_bridge_order):
            node = Path(status["ports"][name])
            role = _bridge_role(name)
            if role == "QMI" or node.name == _BRIDGE_QMI:
                continue                  # the socket is found below
            if node.exists():
                found.append(Port("tty", str(node), name, "", "qcseriald", role, "name"))
    if not found:
        if status and status["ports"]:
            status = None     # every port it lists is gone: its identity is stale too
        for name, role in BRIDGE_PORTS.items():
            node = next((d / f"tty.qcserial-{name}" for d in dirs
                         if (d / f"tty.qcserial-{name}").exists()), None)
            if node is not None:
                found.append(Port("tty", str(node), name, "", "qcseriald", role, "name"))
    sock = next((d / _BRIDGE_QMI for d in dirs if _is_socket(d / _BRIDGE_QMI)), None)
    if sock is not None:
        found.append(Port("socket", str(sock), "qmi", "", "qcseriald", "QMI", "name"))
    if not found:
        return []
    vid_pid = (status or {}).get("vid_pid", "")
    if vid_pid:
        key = f"bridge:{vid_pid}:0x{status['location']:08x}"
        vendor = MODEM_VENDORS.get(vid_pid.split(":")[0], "")
    else:
        key, vendor = "bridge:qcserial", ""
    return [Modem(key=key, bus="USB", vendor=vendor,
                  product="USB modem (qcseriald-darwin)", vid_pid=vid_pid,
                  serial=(status or {}).get("serial", ""), ports=found)]


# ── discovery (Windows, from COM-port metadata) ──────────────────────────────

#: pyserial's Windows ``location``: hub path, then ``:x.N`` for the USB
#: interface the port belongs to (from the ``MI_xx`` part of the hardware ID).
_WIN_LOCATION = re.compile(r"^(?P<hub>[^:]+)(?::x\.(?P<intf>\d+))?$")


def _win_comports():
    from serial.tools import list_ports
    return list_ports.comports()


def scan_windows(comports=None) -> list[Modem]:
    """USB modems on Windows, from the COM ports a vendor driver created.

    ``comports`` is a list of pyserial ``ListPortInfo`` (default: this host's,
    read from the Windows device tree, no privilege needed). Ports group into one
    :class:`Modem` per physical device: the same VID:PID on the same hub path.
    Many modems share a placeholder USB serial, so the serial alone is not used
    unless Windows gave no location. Only known modem vendors are kept (there is
    no driver name to go by). Roles start as ``?``; :func:`probe_modem` sets them.
    """
    if comports is None:
        comports = _win_comports()
    groups: dict[tuple, Modem] = {}
    for info in comports:
        if info.vid is None or info.pid is None:
            continue
        vid, pid = f"{info.vid:04x}", f"{info.pid:04x}"
        if vid not in MODEM_VENDORS and vid not in REFERENCE_VIDS:
            continue
        m = _WIN_LOCATION.match(info.location or "")
        hub = m.group("hub") if m else ""
        intf = f"{int(m.group('intf')):02d}" if m and m.group("intf") else ""
        group = (vid, pid, hub) if hub else (vid, pid, "serial", info.serial_number or "")
        modem = groups.get(group)
        if modem is None:
            key = f"usb:{hub}" if hub else f"usb:{vid}:{pid}:{info.serial_number or '?'}"
            product = re.sub(r"\s*\(COM\d+\)$", "", info.description or "")
            modem = Modem(key=key, bus="USB",
                          vendor=MODEM_VENDORS.get(vid) or info.manufacturer or vid,
                          product=product, vid_pid=f"{vid}:{pid}",
                          serial=info.serial_number or "")
            groups[group] = modem
        modem.ports.append(Port("tty", info.device, intf, "", "", "?", ""))
    out = list(groups.values())
    for modem in out:
        modem.ports.sort(key=lambda p: (p.interface == "", p.interface, p.node or ""))
    return sorted(out, key=lambda m: m.key)


def find_modems(sys_root: Path = SYS) -> list[Modem]:
    """Every modem on this computer. Reads sysfs, or the filesystem, only.

    Linux: the USB and PCIe buses from sysfs. macOS: the modem the
    qcseriald-darwin daemon has bridged (:func:`scan_bridge`). Windows: USB
    modems from their COM ports (:func:`scan_windows`). Other platforms
    return ``[]``. A ``sys_root`` other than ``/sys`` is read as a Linux sysfs
    tree on any platform (a test fixture, say).
    """
    if Path(sys_root) == SYS and not sys.platform.startswith("linux"):
        if sys.platform == "darwin":
            return scan_bridge()
        if sys.platform == "win32":
            return scan_windows()
        return []
    return scan_usb(sys_root) + scan_pcie(sys_root)


# ── USB identity text ────────────────────────────────────────────────────────

_PLACEHOLDER = re.compile(r"^(0123456789ABCDEF|1234567890ABCDEF|0+|F+|(.)\2+)$", re.I)


def placeholder_serial(serial: str | None) -> bool:
    """A USB serial number that is the same on every unit (factory placeholder)."""
    s = (serial or "").strip()
    return len(s) < 4 or bool(_PLACEHOLDER.match(s))


def clean_model(vendor: str, model: str) -> str:
    """``'SIMCOM_SIM8202G-M2'`` from vendor ``'SIMCom'`` → ``'SIM8202G-M2'``."""
    m = (model or "").strip()
    for prefix in (vendor, (vendor or "").split()[0] if vendor else ""):
        if prefix and m.lower().startswith(prefix.lower()):
            rest = m[len(prefix):].lstrip(" _-")
            if rest:
                return rest
    return m


# ── opening and closing a modem tty ──────────────────────────────────────────

_LINELESS = None


def _lineless_class():
    """``serial.Serial`` that skips an EPIPE from the DTR/RTS ioctl and refuses a port
    another program has locked (built on first use)."""
    global _LINELESS
    if _LINELESS is None:
        import serial
        from .transport import lock_port

        class LinelessSerial(serial.Serial):
            def _reconfigure_port(self, *args, **kwargs):
                if getattr(self, "fd", None) is not None:       # no fd on Windows
                    lock_port(self.fd, self._port, shared=True)
                super()._reconfigure_port(*args, **kwargs)

            def _update_dtr_state(self):
                try:
                    super()._update_dtr_state()
                except BrokenPipeError:
                    pass

            def _update_rts_state(self):
                try:
                    super()._update_rts_state()
                except BrokenPipeError:
                    pass
        _LINELESS = LinelessSerial
    return _LINELESS


def open_port(node: str, timeout: float = 0.2, baud: int = 115200):
    """Open a modem tty with pyserial. Raises ``serial.SerialException`` while a
    detached :func:`close` of the same node is still running, and
    :class:`~diagmunge.transport.PortBusyError` if another program has locked it."""
    import serial
    if closing(node):
        raise serial.SerialException(
            f"{node} is still closing (it did not read what was sent); try again in 30 s")
    return _lineless_class()(node, baud, timeout=timeout, write_timeout=2)


TIOCGSERIAL = 0x541E
TIOCSSERIAL = 0x541F
try:
    import termios as _termios
    TIOCGSERIAL = getattr(_termios, "TIOCGSERIAL", TIOCGSERIAL)
    TIOCSSERIAL = getattr(_termios, "TIOCSSERIAL", TIOCSSERIAL)
except ImportError:          # not a POSIX platform: close() falls back to a thread
    pass
CLOSING_WAIT_NONE = 65535                    # ASYNC_CLOSING_WAIT_NONE
# struct serial_struct: closing_wait follows type..baud_base, close_delay, io_type,
# reserved_char and hub6.
_CW_OFFSET = struct.calcsize("@iiIiiiiiHBBi")
_SERIAL_STRUCT = 128                         # >= sizeof(struct serial_struct)


def _ioctl(fd, req, buf, *args):
    import fcntl
    return fcntl.ioctl(fd, req, buf, *args)


_close_fd = os.close
_CLOSING: dict[str, float] = {}              # node -> when its detached close started
_CLOSING_LOCK = threading.Lock()


def _reopen(node: str) -> int:
    return os.open(node, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)


def closing(node: str | None) -> bool:
    """True while a close of ``node`` handed to a thread has not finished."""
    with _CLOSING_LOCK:
        return node in _CLOSING


def _closing_wait(fd: int) -> int:
    buf = bytearray(_SERIAL_STRUCT)
    _ioctl(fd, TIOCGSERIAL, buf, True)
    return struct.unpack_from("=H", buf, _CW_OFFSET)[0]


def _set_closing_wait(fd: int, value: int) -> None:
    buf = bytearray(_SERIAL_STRUCT)
    _ioctl(fd, TIOCGSERIAL, buf, True)
    struct.pack_into("=H", buf, _CW_OFFSET, value)
    _ioctl(fd, TIOCSSERIAL, buf)


def _port_errors() -> tuple:
    try:
        import serial
        return (OSError, ValueError, serial.SerialException)
    except ImportError:
        return (OSError, ValueError)


def _close_nowait(ser) -> bool:
    """Close at once by setting closing_wait to NONE, then restore it. False if not allowed."""
    try:
        fd = ser.fileno()
        old = _closing_wait(fd)
        if old != CLOSING_WAIT_NONE:     # already NONE: write nothing, so a restore
            _set_closing_wait(fd, CLOSING_WAIT_NONE)   # racing ours can't make it stick
    except _port_errors():
        return False                     # no CAP_SYS_ADMIN, or not a usb-serial tty
    ser.close()
    if old != CLOSING_WAIT_NONE:
        try:
            fd = _reopen(ser.port)
            try:
                if _closing_wait(fd) == CLOSING_WAIT_NONE:   # nobody changed it meanwhile
                    _set_closing_wait(fd, old)
            finally:
                _close_fd(fd)
        except OSError:
            pass
    return True


def close(ser) -> str:
    """Close ``ser`` without waiting out a stuck port. Returns plain | nowait | detached."""
    errors = _port_errors()
    try:
        pending = ser.out_waiting
    except errors:
        pending = 0
    if not pending:
        ser.close()
        return "plain"
    if _close_nowait(ser):
        return "nowait"
    node = ser.port
    with _CLOSING_LOCK:
        _CLOSING[node] = time.monotonic()

    def run() -> None:
        try:
            ser.close()
        except errors:
            pass
        finally:
            with _CLOSING_LOCK:
                _CLOSING.pop(node, None)
    threading.Thread(target=run, daemon=True, name=f"close {node}").start()
    return "detached"


def stuck(ser) -> bool:
    """True if bytes written to ``ser`` are still waiting: the port is not reading."""
    try:
        return ser.out_waiting > 0
    except _port_errors():
        return False


# ── DIAG on an open port ─────────────────────────────────────────────────────

class _OpenSerial:
    """DiagClient transport over a port the caller opened (and will close)."""

    def __init__(self, ser):
        self._ser = ser

    def fileno(self) -> int:
        return self._ser.fileno()

    def wait_readable(self, timeout: float) -> bool:
        from .transport import serial_wait_readable
        return serial_wait_readable(self._ser, timeout)

    def read(self, n: int) -> bytes:
        return self._ser.read(n)

    def write(self, data: bytes) -> None:
        self._ser.write(data)

    def close(self) -> None:          # the caller owns the port
        pass


def diag_request(ser, opcode: int, body: bytes = b"",
                 timeout: float = 2.0) -> tuple[int, bytes] | None:
    """One DIAG request on an open port, through :class:`diagmunge.DiagClient`.

    Read-only: the client's ``"read_only"`` guard refuses any write-class opcode
    before a byte is sent. Returns ``(opcode, body)`` for the matching reply,
    ``(DIAG_BAD_CMD_F, echo)`` when the modem refused the request (which still
    proves the port speaks DIAG), or ``None`` on timeout.
    """
    from .transport import DiagClient
    ser.reset_input_buffer()
    client = DiagClient(_OpenSerial(ser), guard="read_only")
    return client._send_recv(opcode, body, timeout=timeout)


# ── what is each port ────────────────────────────────────────────────────────

_DIAG_VERNO = 0x00


def probe_port(p: Port) -> Port:
    """Work out ``p.role`` (AT / DIAG / NMEA) with read-only requests. Returns ``p``.

    1. ``AT`` → ``OK``                     ⇒ AT
    2. DIAG version request (opcode 0x00)  ⇒ DIAG
    3. a second of listening sees ``$G…``  ⇒ NMEA

    Vendor-class ports (``ff/ff/xx``) and ports the USB class marked DIAG are asked
    DIAG first, because a DIAG port can take ~2 s to answer its first request. A
    port that is busy or silent stays ``?``. A port that does not read the first
    request is sent nothing more, and is closed without waiting out its
    ``closing_wait``. ``p.how`` says how the answer was reached.
    """
    if p.kind not in ("tty", "wwan", "mhi") or p.role not in ("?", "DIAG"):
        return p
    if closing(p.node):
        p.how = "still closing after an earlier check"
        return p
    errors = _port_errors()
    try:
        ser = open_port(p.node)
    except errors as exc:
        p.how = f"busy: {exc.__class__.__name__}"
        return p
    try:
        diag_first = p.role == "DIAG" or p.usb_class.startswith("ff/ff")
        if diag_first and diag_request(ser, _DIAG_VERNO, timeout=3.0):
            p.role, p.how = "DIAG", "probe"
            return p
        if p.role == "DIAG":
            p.role, p.how = "?", "looks like DIAG, did not answer"
        if not stuck(ser):
            ok, _ = _at.command(ser, "AT", timeout=1.0)
            if ok:
                p.role, p.how = "AT", "probe"
                return p
        if (not diag_first and not stuck(ser)
                and diag_request(ser, _DIAG_VERNO, timeout=2.0)):
            p.role, p.how = "DIAG", "probe"
            return p
        if stuck(ser):
            p.how = "does not read what is sent"
        ser.timeout = 1.2
        if b"$G" in ser.read(2048):
            p.role, p.how = "NMEA", "probe"
    except errors as exc:
        p.how = f"error: {exc.__class__.__name__}"
    finally:
        close(ser)
    return p


def probe_modem(m: Modem, on_progress=None) -> Modem:
    """Probe every port of ``m`` at once (one thread per port). Returns ``m``.

    ``on_progress(done, total, line)`` is called as each port is settled. A port
    that does not read what is sent can stall its siblings while its bytes are
    queued, so once it is closed the ports that came back silent are asked again.
    AT ports after the first are numbered ``AT2``, ``AT3``, ….
    """
    emit = on_progress or (lambda *a: None)
    done = [0]
    lock = threading.Lock()
    total = len(m.ports)

    def one(p: Port) -> None:
        probe_port(p)
        with lock:
            done[0] += 1
            emit(min(done[0], total), total, f"{p.node or p.interface}: {p.role}")

    with ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(one, m.ports))
    stuck_ports = [p for p in m.ports if p.how == "does not read what is sent"]
    if stuck_ports and not any(closing(p.node) for p in stuck_ports):
        silent = [p for p in m.ports if p.kind in ("tty", "wwan", "mhi") and p.role == "?"
                  and not p.how]
        with ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(probe_port, silent))
    n = 0
    for p in m.ports:
        if p.role == "AT":
            n += 1
            if n > 1:
                p.role = f"AT{n}"
    return m


def is_at(role: str) -> bool:
    """``AT``, ``AT2``, ``AT3``, …"""
    return bool(re.fullmatch(r"AT\d*", role or ""))


_IMEI = re.compile(r"\b(\d{15})\b")


def identify(m: Modem) -> Modem:
    """Model, firmware and IMEI over the first AT port that answers. Returns ``m``.

    Tries every AT port, not just the first: one AT port can stop answering while
    a sibling's detached close is still running, while another keeps answering.
    """
    for p in [p for p in m.ports if is_at(p.role)]:
        if _identify_over(m, p):
            break
    return m


def _identify_over(m: Modem, p: Port) -> bool:
    try:
        ser = open_port(p.node)
    except _port_errors():
        return False
    try:
        if not _at.command(ser, "AT", timeout=1.0)[0]:
            return False
        # answered(), not ok: some firmware sends the value and never a final OK
        ok, lines = _at.command(ser, "AT+CGMM")
        if _at.answered(ok, lines) and lines:
            m.model = re.sub(r"^\+?CGMM:\s*", "", lines[0], flags=re.I).strip()
        ok, lines = _at.command(ser, "AT+CGMR")
        if _at.answered(ok, lines) and lines:
            fw = re.sub(r"^\+?CGMR:\s*", "", lines[0], flags=re.I).strip()
            m.firmware = fw.split()[0] if fw else ""
        ok, lines = _at.command(ser, "AT+CGSN")
        hit = _IMEI.search(" ".join(lines)) if _at.answered(ok, lines) else None
        m.imei = hit.group(1) if hit else ""
        return True
    finally:
        close(ser)
