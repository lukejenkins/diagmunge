"""diagmunge.at: replies that carry a value but no final result code.

Measured on an Inseego M2100 (fw 2.54.1.1 and 2.38): ``AT+CGMI`` / ``AT+CGMR`` /
``AT+CGSN`` send the value and then never send ``OK`` (10 s window), while
``AT+CGMM`` terminates normally. ``command()`` times out and reports failure, so
identity() used to show "(no answer)" for three commands the modem did answer.

Also: a modem that answers ``AT+ICCID`` with ``ICCID: <n>`` (no ``+``) left the
label inside the value (TCL IK41US).

Synthetic identities only: the IMEI is a made-up 15-digit test value.
"""
from __future__ import annotations

import pytest

from diagmunge import at

IMEI = "001010000000001"


class NoFinalPort:
    """Answers from a table. A reply listed in ``unterminated`` gets no final OK."""

    def __init__(self, answers: dict[str, str], unterminated=()):
        self.answers, self.unterminated = answers, set(unterminated)
        self.out = b""

    def reset_input_buffer(self):
        self.out = b""

    def write(self, b: bytes):
        cmd = b.decode().strip()
        reply = self.answers.get(cmd, "ERROR")
        tail = "" if cmd in self.unterminated or "ERROR" in reply else "\r\n\r\nOK"
        self.out = (cmd + "\r\n" + reply + tail + "\r\n").encode()

    def read(self, n: int) -> bytes:
        chunk, self.out = self.out[:n], self.out[n:]
        return chunk


@pytest.mark.parametrize("ok,lines,want", [
    (True, ["EXAMPLE-1"], True),
    (True, [], True),                                   # bare OK
    (False, ["EX_1.00.000  SVN 1"], True),              # value, no final line
    (False, ["(no answer)"], False),                     # silence
    (False, ["ERROR"], False),
    (False, ["+CME ERROR: 10"], False),
    (False, ["NOT IMPLEMENTED", "ERROR"], False),
])
def test_answered(ok, lines, want):
    assert at.answered(ok, lines) is want


def test_command_contract_is_unchanged_for_an_unterminated_reply():
    p = NoFinalPort({"AT+CGMR": "EX_1.00.000  SVN 1"}, unterminated={"AT+CGMR"})
    assert at.command(p, "AT+CGMR", timeout=0.05) == (False, ["EX_1.00.000  SVN 1"])


def test_identity_keeps_a_value_sent_without_a_final_ok():
    answers = {"AT+CGMI": "Example Corp.", "AT+CGMM": "EXAMPLE-1",
               "AT+CGMR": "EX_1.00.000  SVN 1 [2022-01-01] (Release Build)",
               "AT+CGSN": IMEI, "AT+CPIN?": "+CPIN: READY"}
    no_ok = {"AT+CGMI", "AT+CGMR", "AT+CGSN"}
    p = NoFinalPort(answers, unterminated=no_ok)
    got = at.identity(p, run=lambda ser, cmd: at.command(ser, cmd, timeout=0.05))
    rows = {r["label"]: r for r in got["rows"]}
    assert rows["Manufacturer"]["value"] == "Example Corp."
    assert rows["Firmware"]["value"].startswith("EX_1.00.000")
    assert rows["IMEI"]["value"] == IMEI
    for label in ("Manufacturer", "Firmware", "IMEI"):
        assert rows[label]["ok"] is True, label
        assert rows[label]["note"] == "no final OK", label
    assert "note" not in rows["Model"]                  # a normal reply carries no note
    assert got["raw"]["AT+CGMR"]["ok"] is False          # raw keeps what the modem did


def test_identity_still_reports_silence_and_errors_as_failures():
    p = NoFinalPort({"AT+CGMM": "EXAMPLE-1"})
    got = at.identity(p, run=lambda ser, cmd: at.command(ser, cmd, timeout=0.05))
    rows = {r["label"]: r for r in got["rows"]}
    assert rows["Firmware"]["ok"] is False and rows["Firmware"]["value"] == "ERROR"
    assert "note" not in rows["Firmware"]


@pytest.mark.parametrize("line,cmd,want", [
    ("ICCID: EXAMPLE-ICCID", "AT+ICCID", "EXAMPLE-ICCID"),
    ("+ICCID: EXAMPLE-ICCID", "AT+ICCID", "EXAMPLE-ICCID"),
    ("CCID: EXAMPLE-ICCID", "AT+CCID", "EXAMPLE-ICCID"),
    ("+CPIN: READY", "AT+CPIN?", "READY"),
    ("EXAMPLE-1", "AT+CGMM", "EXAMPLE-1"),
])
def test_strip_prefix_takes_the_name_with_or_without_plus(line, cmd, want):
    assert at.strip_prefix(line, cmd) == want
