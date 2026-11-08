# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""capture_dlf_from_diag runs under the read-only guard after its SPC step.

The tool only sets log masks and reads. ``--spc`` is an explicit operator
request to send the SPC (0x41), which the guard denies, so the guard goes on right after
that optional step: the SPC is sent when asked for, and nothing after it can
send a write-class command.
"""
from __future__ import annotations

import pytest

from diagmunge import DiagClient
from diagmunge.guard import ReadOnlyGuard
from diagmunge.munge import capture_dlf_from_diag as cap


class _Rec:
    def __init__(self):
        self.writes: list[bytes] = []

    def write(self, data: bytes) -> None:
        self.writes.append(bytes(data))

    def read(self, timeout=None) -> bytes:
        return b""

    def close(self) -> None:
        pass


@pytest.fixture
def run(monkeypatch, tmp_path):
    box = {}

    def factory(*a, **k):
        c = DiagClient(_Rec())
        c.sent = []

        def send_then_time_out(op, payload, timeout=5.0, *, match=None):
            c.send(op, payload)                 # the guard, if set, runs here
            c.sent.append((op, c.guard is not None))
            return None

        c._send_recv = send_then_time_out
        box["c"] = c
        return c

    monkeypatch.setattr(DiagClient, "from_serial", staticmethod(factory))

    def go(*extra):
        monkeypatch.setattr("sys.argv", ["cap", "--diag-port", "/dev/null-diag",
                                         "--codes", "0xB0C0", "--duration", "0",
                                         "--output", str(tmp_path / "o.dlf"), *extra])
        # subscribe_logs times out on RETRIEVE_RANGES: a guarded request went out.
        with pytest.raises(RuntimeError, match="RETRIEVE_RANGES"):
            cap.main()
        return box["c"]
    return go


def test_the_capture_is_guarded(run):
    c = run()
    assert isinstance(c.guard, ReadOnlyGuard)
    assert c.sent == [(0x73, True)]


def test_an_explicit_spc_is_sent_before_the_guard_goes_on(run):
    c = run("--spc", "000000")
    assert c.sent[0] == (0x41, False)           # the operator asked for it
    assert c.sent[-1] == (0x73, True)           # everything after is guarded
    assert isinstance(c.guard, ReadOnlyGuard)
