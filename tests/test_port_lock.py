"""A serial port another program has locked is refused, and left as it was.

Opening one anyway changes its line settings and takes its bytes, which stops
the program that owns it.
"""
import errno
import fcntl
import os
import termios

import pytest

pytest.importorskip("serial")
from serial import serialposix  # noqa: E402

from diagmunge import ports, transport  # noqa: E402
from diagmunge.transport import DiagClient, PortBusyError  # noqa: E402


@pytest.fixture
def port():
    """(master fd, slave path, slave fd). The slave runs at 460800, like a busy receiver."""
    master, slave = os.openpty()
    attrs = termios.tcgetattr(slave)
    attrs[3] &= ~(termios.ICANON | termios.ECHO)
    attrs[4] = attrs[5] = termios.B460800
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    yield master, os.ttyname(slave), slave
    os.close(master)
    os.close(slave)


OPENERS = {
    "from_serial": lambda node: DiagClient.from_serial(node),
    "open_port": lambda node: ports.open_port(node),
}


@pytest.mark.parametrize("opener", OPENERS.values(), ids=OPENERS)
def test_a_locked_port_is_refused_and_not_touched(port, opener):
    master, node, slave = port
    fcntl.flock(slave, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.write(master, b"$GNGGA")
    before = termios.tcgetattr(slave)
    with pytest.raises(PortBusyError) as err:
        opener(node)
    assert err.value.errno == errno.EBUSY
    assert node in str(err.value)
    assert termios.tcgetattr(slave) == before
    assert os.read(slave, 64) == b"$GNGGA"      # the owner's input was not flushed


@pytest.mark.parametrize("opener", OPENERS.values(), ids=OPENERS)
def test_the_port_opens_once_the_lock_is_gone(port, opener):
    _, node, slave = port
    fcntl.flock(slave, fcntl.LOCK_EX | fcntl.LOCK_NB)
    with pytest.raises(PortBusyError):
        opener(node)
    fcntl.flock(slave, fcntl.LOCK_UN)
    opener(node).close()


def test_a_refused_open_leaks_no_descriptor(port):
    _, node, slave = port
    fcntl.flock(slave, fcntl.LOCK_EX | fcntl.LOCK_NB)
    before = len(os.listdir("/dev/fd"))
    for opener in OPENERS.values():
        with pytest.raises(PortBusyError):
            opener(node)
    assert len(os.listdir("/dev/fd")) == before


def _not_a_tty(monkeypatch):
    """pyserial cannot configure a PCIe DIAG device, so the raw fallback opens it."""
    def refuse(self, force_update=False):
        raise serialposix.SerialException("Could not configure port: (25, 'ENOTTY')")
    monkeypatch.setattr(serialposix.Serial, "_reconfigure_port", refuse)


def test_the_raw_fallback_takes_the_lock_too(monkeypatch, port):
    _, node, slave = port
    _not_a_tty(monkeypatch)
    client = DiagClient.from_serial(node)
    try:
        assert isinstance(client._transport, transport._RawFdTransport)
        with pytest.raises(PortBusyError):
            DiagClient.from_serial(node)
        with pytest.raises(OSError):
            fcntl.flock(slave, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        client.close()
    fcntl.flock(slave, fcntl.LOCK_EX | fcntl.LOCK_NB)       # closing released it


def test_a_device_without_flock_still_opens(monkeypatch, port):
    _, node, _ = port
    _not_a_tty(monkeypatch)

    def unsupported(fd, op):
        raise OSError(errno.ENOLCK, "No locks available")
    monkeypatch.setattr(fcntl, "flock", unsupported)
    DiagClient.from_serial(node).close()


def test_a_lock_is_not_a_transient_error(port):
    """open_retries is for a channel that re-probes itself, not for someone else's port."""
    _, node, slave = port
    fcntl.flock(slave, fcntl.LOCK_EX | fcntl.LOCK_NB)
    with pytest.raises(PortBusyError):
        DiagClient.from_serial(node, open_retries=5, retry_backoff_s=60)


def test_a_probe_and_a_diag_client_exclude_each_other(port):
    _, node, _ = port
    client = DiagClient.from_serial(node)
    try:
        with pytest.raises(PortBusyError):
            ports.open_port(node)
    finally:
        client.close()
    ser = ports.open_port(node)
    try:
        with pytest.raises(PortBusyError):
            DiagClient.from_serial(node)
        ports.open_port(node).close()       # two probes of one port still work
    finally:
        ser.close()


def test_the_port_probe_reports_a_locked_port_as_busy(port):
    _, node, slave = port
    fcntl.flock(slave, fcntl.LOCK_EX | fcntl.LOCK_NB)
    p = ports.Port("tty", node, "00")
    ports.probe_port(p)
    assert p.role == "?" and p.how.startswith("busy")
