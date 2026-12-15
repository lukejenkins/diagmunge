# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""DIAG over a serial port that has no file descriptor (Windows COM ports).

pyserial on Windows has no ``fd``/``fileno()``, and ``select()`` there takes
sockets only. Every wait in :class:`diagmunge.DiagClient` goes through
:func:`diagmunge.wait_readable`, which polls ``in_waiting`` on such a port.
These tests run on any OS with a fake port, and fail if ``select()`` is called.
"""
from __future__ import annotations

import select
import threading
import time

import pytest

from diagmunge import DIAG_VERNO_F, DiagClient, serial_wait_readable, wait_readable
from diagmunge import ports
from diagmunge.transport import _SerialTransport


class NoFdSerial:
    """A pyserial-shaped port with no fd: bytes arrive when ``feed`` is called."""

    def __init__(self):
        self._buf = bytearray()
        self._lock = threading.Lock()
        self.written = bytearray()
        self.port = "COM9"

    def feed(self, data: bytes) -> None:
        with self._lock:
            self._buf += data

    @property
    def in_waiting(self) -> int:
        with self._lock:
            return len(self._buf)

    def read(self, n: int) -> bytes:          # timeout=0 semantics: what is there
        with self._lock:
            out, self._buf[:] = bytes(self._buf[:n]), self._buf[n:]
            return out

    def write(self, data: bytes) -> None:
        self.written += data

    def reset_input_buffer(self) -> None:
        with self._lock:
            self._buf.clear()

    def close(self) -> None:
        pass


@pytest.fixture
def no_select(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("select() called on a port with no fd")
    monkeypatch.setattr(select, "select", boom)


def reply(opcode: int, body: bytes = b"") -> bytes:
    """An HDLC-framed DIAG reply, built with the client's own encoder."""
    return DiagClient(_SerialTransport(NoFdSerial()))._hdlc_encapsulate(bytes([opcode]) + body)


def feed_later(ser: NoFdSerial, data: bytes, after: float) -> threading.Thread:
    t = threading.Thread(target=lambda: (time.sleep(after), ser.feed(data)), daemon=True)
    t.start()
    return t


def test_serial_wait_returns_when_bytes_arrive(no_select):
    ser = NoFdSerial()
    feed_later(ser, b"\x7e", 0.05)
    t0 = time.monotonic()
    assert serial_wait_readable(ser, 2.0) is True
    assert time.monotonic() - t0 < 1.0


def test_serial_wait_times_out_on_silence(no_select):
    t0 = time.monotonic()
    assert serial_wait_readable(NoFdSerial(), 0.1) is False
    assert 0.09 <= time.monotonic() - t0 < 0.5


def test_wait_readable_uses_the_transports_own_wait(no_select):
    ser = NoFdSerial()
    ser.feed(b"x")
    assert wait_readable(_SerialTransport(ser), 0) is True


def test_send_recv_gets_its_reply_without_select(no_select):
    ser = NoFdSerial()
    client = DiagClient(_SerialTransport(ser))
    feed_later(ser, reply(DIAG_VERNO_F, b"\x01\x02"), 0.05)
    got = client._send_recv(DIAG_VERNO_F, b"", timeout=2.0)
    assert got == (DIAG_VERNO_F, b"\x01\x02")
    assert ser.written.endswith(b"\x7e")          # the request went out


def test_send_recv_times_out_on_silence(no_select):
    client = DiagClient(_SerialTransport(NoFdSerial()))
    t0 = time.monotonic()
    assert client._send_recv(DIAG_VERNO_F, b"", timeout=0.2) is None
    assert time.monotonic() - t0 < 1.0


def test_recv_and_read_raw_without_select(no_select):
    ser = NoFdSerial()
    client = DiagClient(_SerialTransport(ser))
    ser.feed(reply(DIAG_VERNO_F, b"\x07"))
    assert client.recv(timeout=1.0) == (DIAG_VERNO_F, b"\x07")
    assert client.read_raw(timeout=0.05) == b""
    ser.feed(b"\x10\x20")
    assert client.read_raw(timeout=1.0) == b"\x10\x20"


def test_probe_side_diag_request_on_a_port_with_no_fd(no_select):
    ser = NoFdSerial()
    feed_later(ser, reply(DIAG_VERNO_F, b"\x05"), 0.05)
    assert ports.diag_request(ser, DIAG_VERNO_F, timeout=2.0) == (DIAG_VERNO_F, b"\x05")


def test_a_port_with_an_fd_still_uses_select(monkeypatch):
    import os
    r, w = os.pipe()
    try:
        calls = []
        real = select.select
        monkeypatch.setattr(select, "select", lambda *a: calls.append(a) or real(*a))

        class FdSerial(NoFdSerial):
            fd = r
        os.write(w, b"x")
        assert serial_wait_readable(FdSerial(), 1.0) is True
        assert calls and calls[0][0] == [r]
    finally:
        os.close(r)
        os.close(w)
