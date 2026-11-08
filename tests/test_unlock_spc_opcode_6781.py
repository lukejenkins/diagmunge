# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""``unlock_spc()`` sends DIAG_SPC_F = 0x41, not DIAG_PASSWORD_F = 0x46.

The DIAG command set defines ``DIAG_SPC_F`` as 65 (0x41) and ``DIAG_PASSWORD_F``
as 70 (0x46). The live A/B on two EG25-G builds (01.003.01.003 and A0.301.A0.301, each
arm from a fresh boot) measured:

* 0x41 ``"000000"`` -> ``01``; 0x41 wrong code -> no reply. 0x41 checks the code.
* 0x46 -> ``01`` for ANY body (6 B, 8 B, arbitrary). 0x46 checks nothing, so a
  True return built on it carried no information.
* LOG_CONFIG works with no auth step at all on both builds, from t=0 after boot,
  so the reported gate the 0x46 choice was justified by does not
  reproduce.
"""
from __future__ import annotations

import diagmunge
from diagmunge import DiagClient
from diagmunge.transport import DIAG_PASSWORD_F, DIAG_SPC_F


class _Null:
    def write(self, data): pass
    def read(self, timeout=None): return b""
    def close(self): pass


def _client(reply):
    c = DiagClient(_Null())
    c.sent = []

    def fake(op, payload, timeout=5.0, *, match=None):
        c.sent.append((op, bytes(payload)))
        return reply
    c._send_recv = fake
    return c


def test_the_constants_match_diagcmd_h():
    assert DIAG_SPC_F == 65 == 0x41
    assert DIAG_PASSWORD_F == 70 == 0x46


def test_both_constants_are_exported_from_the_package():
    assert diagmunge.DIAG_SPC_F == 0x41
    assert diagmunge.DIAG_PASSWORD_F == 0x46
    assert "DIAG_PASSWORD_F" in diagmunge.__all__


def test_unlock_spc_sends_opcode_0x41_with_a_6_byte_ascii_body():
    c = _client((0x41, b"\x01"))
    c.unlock_spc("000000")
    assert c.sent == [(0x41, b"000000")]


def test_a_short_code_is_nul_padded_to_6_bytes():
    c = _client(None)
    c.unlock_spc("0000")
    assert c.sent == [(0x41, b"0000\x00\x00")]


def test_an_accepted_spc_returns_true():
    assert _client((0x41, b"\x01")).unlock_spc("000000") is True


def test_a_wrong_spc_is_answered_with_silence_and_returns_false():
    # Measured: 0x41 "123456" got no reply within 4 s on both EG25-G builds.
    assert _client(None).unlock_spc("123456") is False


def test_a_password_ack_is_not_an_spc_acceptance():
    # 0x46 answers 01 to anything. If a reply to some other opcode is
    # correlated to this request, it must not read as "SPC accepted".
    assert _client((0x46, b"\x01")).unlock_spc("000000") is False


def test_a_rejection_status_returns_false():
    assert _client((0x41, b"\x00")).unlock_spc("000000") is False
