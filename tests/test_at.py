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


# ── radio_cycle: the one function here that changes modem state ──────

class Radio:
    """A command runner with a radio in it: ``AT+CFUN?`` reads it, ``AT+CFUN=n`` sets it.

    ``refuse`` commands answer ERROR and change nothing, ``error_then_ok`` ones
    answer ERROR the first time only, ``ignore`` ones answer OK and change
    nothing, ``gone`` ones raise as a port that went away does.
    """

    def __init__(self, cfun="1", refuse=(), error_then_ok=(), ignore=(), gone=()):
        self.cfun, self.refuse, self.ignore, self.gone = cfun, refuse, ignore, gone
        self.once = list(error_then_ok)
        self.sent: list[str] = []
        self.timeouts: dict[str, float] = {}
        self.waits: list[tuple[float, str]] = []     # (seconds, the radio state then)

    def __call__(self, ser, cmd, timeout=3.0):
        self.sent.append(cmd)
        self.timeouts[cmd] = timeout
        if cmd in self.gone:
            raise OSError("port went away")
        if cmd == "AT+CFUN?":
            return (True, [f"+CFUN: {self.cfun}"]) if self.cfun else (False, ["(no answer)"])
        if cmd in self.once:
            self.once.remove(cmd)
            return False, ["ERROR"]
        if cmd in self.refuse:
            return False, ["ERROR"]
        if cmd not in self.ignore:
            self.cfun = cmd.split("=")[1]
        return True, []

    def sleep(self, s):
        self.waits.append((s, self.cfun))

    def cycle(self, **kw):
        return at.radio_cycle(None, run=self, sleep=self.sleep, **kw)


def test_radio_cycle_reads_turns_off_waits_and_puts_the_radio_back():
    r = Radio()
    res = r.cycle()
    assert r.sent == ["AT+CFUN?", "AT+CFUN=4", "AT+CFUN=1", "AT+CFUN?"]
    assert sum(s for s, _ in r.waits) == 10 and {c for _, c in r.waits} == {"4"}
    assert res["ok"] and res["found"] == res["after"] == "1" and res["fix"] == ""
    assert "back on" in res["message"]
    # every command and its reply, in order, for the caller to log
    assert res["steps"] == [
        {"cmd": "AT+CFUN?", "ok": True, "lines": ["+CFUN: 1"]},
        {"cmd": "AT+CFUN=4", "ok": True, "lines": []},
        {"cmd": "AT+CFUN=1", "ok": True, "lines": []},
        {"cmd": "AT+CFUN?", "ok": True, "lines": ["+CFUN: 1"]}]


def test_radio_cycle_gives_the_set_forms_longer_than_a_read_and_never_a_second_argument():
    r = Radio()
    r.cycle()
    assert r.timeouts["AT+CFUN=4"] == r.timeouts["AT+CFUN=1"] == at.RADIO_SET_TIMEOUT_S > 3.0
    assert not any("," in cmd for cmd in r.sent)      # AT+CFUN=1,1 reboots a whole device


def test_radio_cycle_over_a_port_with_the_default_command():
    p = FakePort({"AT+CFUN?": "+CFUN: 1\r\nOK", "AT+CFUN=4": "OK", "AT+CFUN=1": "OK"})
    res = at.radio_cycle(p, wait_s=3, sleep=lambda s: None)
    assert p.sent == ["AT+CFUN?", "AT+CFUN=4", "AT+CFUN=1", "AT+CFUN?"] and res["ok"]


def test_radio_cycle_waits_as_long_as_asked_and_says_how_long_is_left():
    r, seen = Radio(), []
    r.cycle(wait_s=2.5, on_progress=seen.append)
    assert sum(s for s, _ in r.waits) == 2.5
    assert all(isinstance(x, str) and x for x in seen)
    assert any("AT+CFUN=4" in x for x in seen) and any("AT+CFUN=1" in x for x in seen)
    assert sum("back on in" in x for x in seen) == len(r.waits)
    # a countdown: what is left, rounded up to a whole second
    assert [x.rsplit(" in ", 1)[1] for x in seen if "back on in" in x] == ["3 s", "2 s", "1 s"]


@pytest.mark.parametrize("cfun", ["4", "0", "7"])
def test_radio_cycle_changes_nothing_when_the_radio_is_not_on(cfun):
    r = Radio(cfun)
    res = r.cycle()
    assert r.sent == ["AT+CFUN?"] and r.waits == []
    assert not res["ok"] and res["found"] == cfun and res["fix"] == ""
    assert "nothing was changed" in res["message"] and f"+CFUN: {cfun}" in res["message"]


def test_radio_cycle_changes_nothing_when_the_modem_does_not_say_its_state():
    r = Radio("")
    res = r.cycle()
    assert r.sent == ["AT+CFUN?"] and r.waits == []
    assert not res["ok"] and res["found"] is None and "nothing was changed" in res["message"]


def test_radio_cycle_changes_nothing_when_the_modem_says_error_to_the_read():
    class NoRead(Radio):
        def __call__(self, ser, cmd, timeout=3.0):
            self.sent.append(cmd)
            return False, ["ERROR"]
    r = NoRead()
    res = r.cycle()
    assert r.sent == ["AT+CFUN?"] and r.waits == [] and res["found"] is None
    assert "answered AT+CFUN? with ERROR" in res["message"]
    assert "nothing was changed" in res["message"]


def test_a_line_the_modem_sends_by_itself_before_the_state_is_read_past():
    # Turning the radio off makes a modem report its registration, unasked.
    class Chatty(Radio):
        def __call__(self, ser, cmd, timeout=3.0):
            ok, lines = super().__call__(ser, cmd, timeout)
            return (ok, ["+CEREG: 0"] + lines) if cmd == "AT+CFUN?" else (ok, lines)
    r = Chatty()
    res = r.cycle()
    assert r.sent == ["AT+CFUN?", "AT+CFUN=4", "AT+CFUN=1", "AT+CFUN?"]
    assert res["ok"] and res["found"] == res["after"] == "1" and res["fix"] == ""


@pytest.mark.parametrize("wait_s", [None, "ten", -5, float("nan"), float("inf")])
def test_a_wait_that_is_not_a_time_is_refused_before_anything_is_sent(wait_s):
    r = Radio()
    with pytest.raises(ValueError, match="wait_s"):
        r.cycle(wait_s=wait_s)
    assert r.sent == [] and r.cfun == "1"


def test_a_wait_given_as_text_is_read_as_a_number():
    r = Radio()
    res = r.cycle(wait_s="2")
    assert sum(s for s, _ in r.waits) == 2 and res["ok"]
    assert "off for 2 s" in res["message"]


def test_a_refused_off_command_is_said_and_nothing_more_is_set():
    r = Radio(refuse=("AT+CFUN=4",))
    res = r.cycle()
    assert r.sent == ["AT+CFUN?", "AT+CFUN=4", "AT+CFUN?"]     # one read to be sure it is on
    assert r.waits == [] and not res["ok"] and res["after"] == "1" and res["fix"] == ""
    assert "not turned off" in res["message"] and "ERROR" in res["message"]


def test_an_off_command_that_said_error_but_took_effect_is_still_put_back():
    class Liar(Radio):
        def __call__(self, ser, cmd, timeout=3.0):
            ok, lines = super().__call__(ser, cmd, timeout)
            return (False, ["ERROR"]) if cmd == "AT+CFUN=4" else (ok, lines)
    r = Liar()
    res = r.cycle()
    assert r.sent == ["AT+CFUN?", "AT+CFUN=4", "AT+CFUN?", "AT+CFUN=1", "AT+CFUN?"]
    assert r.cfun == "1" and res["after"] == "1" and res["fix"] == "" and not res["ok"]


def test_the_radio_is_put_back_when_the_off_command_raises():
    class Once(Radio):
        def __call__(self, ser, cmd, timeout=3.0):
            if cmd == "AT+CFUN=4" and cmd not in self.sent:
                self.sent.append(cmd)
                self.cfun = "4"                # it reached the modem; the reply did not
                raise OSError("read failed")
            return super().__call__(ser, cmd, timeout)
    r = Once()
    res = r.cycle()                            # returned, not raised: the caller logs it
    assert r.sent == ["AT+CFUN?", "AT+CFUN=4", "AT+CFUN=1", "AT+CFUN?"]
    assert r.cfun == "1" and not res["ok"] and res["fix"] == ""
    assert "read failed" in res["message"]
    assert [s["cmd"] for s in res["steps"]] == r.sent
    assert res["steps"][1]["ok"] is False and "read failed" in res["steps"][1]["lines"][0]


def test_the_radio_is_put_back_when_the_wait_fails():
    r = Radio()

    def broken(s):
        raise RuntimeError("timer broke")
    res = at.radio_cycle(None, run=r, sleep=broken)
    assert r.sent == ["AT+CFUN?", "AT+CFUN=4", "AT+CFUN=1", "AT+CFUN?"]
    assert r.cfun == "1" and not res["ok"] and res["fix"] == ""
    assert "timer broke" in res["message"] and "back on" in res["message"]


def test_the_radio_is_put_back_when_the_wait_is_interrupted():
    r = Radio()

    def interrupted(s):
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        at.radio_cycle(None, run=r, sleep=interrupted)
    assert r.sent == ["AT+CFUN?", "AT+CFUN=4", "AT+CFUN=1", "AT+CFUN?"] and r.cfun == "1"


def test_the_radio_is_put_back_when_the_off_command_is_interrupted():
    class Once(Radio):
        def __call__(self, ser, cmd, timeout=3.0):
            if cmd == "AT+CFUN=4" and cmd not in self.sent:
                self.sent.append(cmd)
                self.cfun = "4"                # it reached the modem; then Ctrl-C
                raise KeyboardInterrupt
            return super().__call__(ser, cmd, timeout)
    r = Once()
    with pytest.raises(KeyboardInterrupt):
        r.cycle()
    assert r.sent[:2] == ["AT+CFUN?", "AT+CFUN=4"] and r.sent[-2:] == ["AT+CFUN=1", "AT+CFUN?"]
    assert r.cfun == "1" and r.waits == []


@pytest.mark.parametrize("only", ["", "back on in", "turning the radio back on"])
def test_a_progress_callback_that_raises_never_stops_the_put_back(only):
    r = Radio()

    def broken(line):
        if only in line:
            raise RuntimeError("the screen went away")
    res = r.cycle(on_progress=broken)
    assert r.sent == ["AT+CFUN?", "AT+CFUN=4", "AT+CFUN=1", "AT+CFUN?"]
    assert sum(s for s, _ in r.waits) == 10        # and it does not cut the wait short
    assert r.cfun == "1" and res["ok"] and res["fix"] == ""


def test_a_restore_that_says_error_once_is_tried_again():
    r = Radio(error_then_ok=("AT+CFUN=1",))
    res = r.cycle()
    assert r.sent == ["AT+CFUN?", "AT+CFUN=4", "AT+CFUN=1", "AT+CFUN?", "AT+CFUN=1", "AT+CFUN?"]
    assert r.cfun == "1" and res["ok"] and res["fix"] == ""


@pytest.mark.parametrize("how", ["refuse", "ignore", "gone"])
def test_a_failed_restore_says_so_with_the_command_to_type(how):
    r = Radio(**{how: ("AT+CFUN=1",)})
    res = r.cycle()                            # never raises: the caller must hear this
    assert r.sent.count("AT+CFUN=1") == 2 and r.cfun == "4"
    assert not res["ok"] and res["after"] == "4" and res["fix"] == "AT+CFUN=1"
    assert "not turned back on: type AT+CFUN=1 on the AT port" in res["message"]
    assert "the modem says +CFUN: 4" in res["message"]
    assert [s["cmd"] for s in res["steps"]] == r.sent


def test_a_port_that_goes_away_after_the_off_command_is_a_failed_restore():
    class Unplugged(Radio):
        def __call__(self, ser, cmd, timeout=3.0):
            if "AT+CFUN=4" in self.sent:
                self.sent.append(cmd)
                raise OSError("device disconnected")
            return super().__call__(ser, cmd, timeout)
    r = Unplugged()
    res = r.cycle()
    assert not res["ok"] and res["after"] is None and res["fix"] == "AT+CFUN=1"
    assert "type AT+CFUN=1" in res["message"]
    assert "the AT port failed: device disconnected" in res["message"]
    assert all("device disconnected" in s["lines"][0] for s in res["steps"][2:])


# The table is keyed on the model a modem reports (AT+CGMM), not on its maker:
# one maker's USB vendor ID covers a gateway this works on and battery hotspots
# that drop into a charge-only low-power state on any AT+CFUN set form.

def test_the_tested_table_holds_the_fx2000_only():
    assert list(at.RADIO_CYCLE_TESTED) == ["FX2000-3"]


@pytest.mark.parametrize("vendor,model", [
    ("Novatel", "FX2000-3"), ("Novatel Wireless", "FX2000-3"), ("", "FX2000-3"),
    ("Novatel", "fx2000-3"), ("Novatel", " FX2000 3 "), ("Novatel", "FX2000_3"),
    ("Inseego", "Inseego FX2000-3"), ("Novatel Wireless", "NOVATEL_WIRELESS_FX2000-3"),
])
def test_radio_cycle_is_offered_for_the_tested_model(vendor, model):
    assert at.radio_cycle_supported(vendor, model)


@pytest.mark.parametrize("vendor,model", [
    ("Novatel", "M2100"), ("Novatel", "M2000B"), ("Novatel", "MIFI8800L"),   # battery hotspots
    ("Netgear", "AC791L"),          # CFUN 4 then 1 can leave its stack parked
    ("Novatel", "FX3100"), ("Novatel", "FX2000-33"), ("Novatel", "XFX2000-3"),
    ("Novatel", "FX2000"),          # a USB product string, not what AT+CGMM answers
    ("Novatel", ""), ("FX2000-3", ""), ("", ""), ("Novatel", None),
    ("Sierra Wireless", "EM7455"), ("Quectel", "RM520N-GL"), ("Telit", "FN980"),
])
def test_radio_cycle_is_not_offered_for_anything_else(vendor, model):
    assert not at.radio_cycle_supported(vendor, model)
