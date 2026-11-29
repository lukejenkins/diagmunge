"""diagmunge.at: the AT client, identity() and the 27.007 readable text.

Synthetic identities only: the IMEI below is a made-up 15-digit test value.
"""
from __future__ import annotations

import pytest

from diagmunge import at


class FakePort:
    """Answers AT commands from a table; anything else gets ERROR."""

    def __init__(self, answers: dict[str, str], echo: bool = True):
        self.answers, self.echo = answers, echo
        self.out = b""
        self.sent: list[str] = []

    def reset_input_buffer(self):
        self.out = b""

    def write(self, b: bytes):
        cmd = b.decode().strip()
        self.sent.append(cmd)
        reply = self.answers.get(cmd, "ERROR")
        self.out = ((cmd + "\r\n") if self.echo else "").encode() + reply.encode() + b"\r\n"

    def read(self, n: int) -> bytes:
        chunk, self.out = self.out[:n], self.out[n:]
        return chunk


def test_command_drops_echo_and_final_ok():
    p = FakePort({"AT+CGMM": "EXAMPLE-1\r\n\r\nOK"})
    assert at.command(p, "AT+CGMM") == (True, ["EXAMPLE-1"])


def test_command_keeps_the_error_line_on_failure():
    p = FakePort({"AT+CIMI": "+CME ERROR: 10"})
    assert at.command(p, "AT+CIMI") == (False, ["+CME ERROR: 10"])


def test_command_with_no_reply_says_so():
    class Silent(FakePort):
        def write(self, b):
            self.sent.append(b.decode().strip())
    assert at.command(Silent({}), "AT", timeout=0.05) == (False, ["(no answer)"])


def test_strip_prefix():
    assert at.strip_prefix("+CPIN: READY", "AT+CPIN?") == "READY"
    assert at.strip_prefix("+COPS: 0,0,\"TEST\",7", "AT+COPS?") == '0,0,"TEST",7'
    assert at.strip_prefix("EXAMPLE-1", "AT+CGMM") == "EXAMPLE-1"


def test_identity_reads_every_row_falls_back_for_iccid_and_reports_progress():
    p = FakePort({
        "AT+CGMI": "EXAMPLE CORP\r\nOK", "AT+CGMM": "EXAMPLE-1\r\nOK",
        "AT+CGMR": "EX_1.00.000\r\nOK", "AT+CGSN": "001010000000001\r\nOK",
        "AT+CPIN?": "+CPIN: READY\r\nOK", "AT+CCID": "+CCID: EXAMPLE-ICCID\r\nOK",
        "AT+CEREG?": "+CEREG: 2,1\r\nOK", "AT+C5GREG?": "ERROR",
    })
    seen = []
    got = at.identity(p, on_progress=lambda d, t, line: seen.append((d, t, line)))
    rows = {r["label"]: r for r in got["rows"]}
    assert rows["Model"]["value"] == "EXAMPLE-1"
    assert rows["SIM"]["value"] == "READY"
    assert rows["ICCID"] == {"label": "ICCID", "cmd": "AT+CCID", "ok": True,
                             "value": "EXAMPLE-ICCID"}
    assert rows["5G registration"]["ok"] is False and rows["5G registration"]["value"] == "ERROR"
    assert got["raw"]["AT+CEREG?"] == {"ok": True, "lines": ["+CEREG: 2,1"]}
    n = len(at.IDENTITY_COMMANDS)
    assert [d for d, _, _ in seen] == list(range(1, n + 1)) and {t for _, t, _ in seen} == {n}
    assert seen[1][2] == "Model: EXAMPLE-1"


def test_identity_sends_only_reads():
    p = FakePort({})
    at.identity(p, vendor="Quectel")
    for cmd in p.sent:
        assert cmd.endswith("?") or "=" not in cmd or cmd.endswith('"servingcell"'), cmd


def test_identity_adds_vendor_commands_and_takes_a_custom_runner():
    calls = []
    at.identity(None, vendor="Telit", run=lambda ser, cmd: (calls.append(cmd), (True, []))[1])
    assert calls[-2:] == ["AT#SWPKGV", "AT#RFSTS"]


@pytest.mark.parametrize("cmd,value,want", [
    ("AT+CFUN?", "1", "on (full functionality)"),
    ("AT+COPS?", "2", "deregistered (AT+COPS=2), not registered"),
    ("AT+COPS?", '0,0,"TEST",7', "automatic: TEST, LTE"),
    ("AT+CEREG?", "0,0", "not registered, not searching"),
    ("AT+CEREG?", "2,1,\"1234\",\"ABCDE1\",7", "registered, home network, LTE"),
    ("AT+CSQ", "25,99", "-63 dBm"),
    ("AT+CSQ", "31,99", "-51 dBm or better"),
    ("AT+CSQ", "99,99", "no signal measured"),
    ("AT+CPIN?", "READY", "ready (no PIN needed)"),
    ("AT+CPSI?", "NO SERVICE,Online", "no service"),
    ("AT!GVER?", "NOT IMPLEMENTED", "not supported by this firmware"),
    ("AT+CGMM", "EXAMPLE-1", None),
    ("AT+CFUN?", "+CME ERROR: 3", None),
])
def test_raw_answers_read_as_words(cmd, value, want):
    assert at.explain(cmd, value) == want


LTE_ONLY_ROWS = [
    {"label": "LTE registration", "cmd": "AT+CEREG?", "ok": True, "value": "2,1"},
    {"label": "5G registration", "cmd": "AT+C5GREG?", "ok": False, "value": "ERROR"},
]


@pytest.mark.parametrize("cmd,lines", [
    ("AT!GVER?", ["NOT IMPLEMENTED"]),
    ("AT!GVER?", ["NOT IMPLEMENTED", "ERROR"]),
    ("AT!PRIID?", ["ERROR"]),
    ("AT+QGMR", ["+CME ERROR: 4"]),
    ("AT+QGMR", ["+CME ERROR: operation not supported"]),
])
def test_an_unknown_command_reads_as_not_supported(cmd, lines):
    assert at.explain_error(cmd, lines) == at.UNSUPPORTED


@pytest.mark.parametrize("lines", [
    ["+CME ERROR: SIM not inserted"], ["+CME ERROR: 10"], ["+CMS ERROR: 331"], ["(no answer)"],
])
def test_a_real_failure_keeps_the_modems_own_words(lines):
    assert at.explain_error("AT+CIMI", lines) is None


def test_no_5g_registration_says_lte_only_when_cereg_answered():
    assert at.explain_error("AT+C5GREG?", ["ERROR"], LTE_ONLY_ROWS) == \
        "no 5G on this modem (LTE-only)"
    assert at.explain_error("AT+C5GREG?", ["ERROR"]) == "no 5G on this modem"


def test_at_never_imports_pyserial():
    import ast
    import inspect
    tree = ast.parse(inspect.getsource(at))
    names = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert "serial" not in names
