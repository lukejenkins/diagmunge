# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""AT commands on a modem's serial port: send, read the reply, say what it means.

Written from 3GPP TS 27.007. Three parts, all importable without a front end:

* :func:`command` sends one AT command and returns ``(ok, lines)``.
* :func:`identity` reads maker, model, firmware, IMEI, SIM and registration with
  read-only commands, calling ``on_progress(done, total, line)`` as it goes.
* :func:`explain` / :func:`explain_error` turn a raw answer into words
  ("registered, home network, LTE"). Pure functions.

Nothing here imports pyserial. ``ser`` is anything with ``reset_input_buffer()``,
``write(bytes)`` and ``read(n)``: a ``serial.Serial``, or
:func:`diagmunge.ports.open_port`'s port, or a test double. Nothing here writes
modem state: every command in :data:`IDENTITY_COMMANDS` is a read.
"""
from __future__ import annotations

import re
import time

__all__ = [
    "FINAL", "UNSUPPORTED", "IDENTITY_COMMANDS", "VENDOR_COMMANDS", "ICCID_FALLBACK",
    "command", "answered", "strip_prefix", "identity", "explain", "explain_error",
]

#: Lines that end an AT reply.
FINAL = ("OK", "ERROR", "+CME ERROR", "+CMS ERROR", "NO CARRIER")


def command(ser, cmd: str, timeout: float = 3.0) -> tuple[bool, list[str]]:
    """Send one AT command; return ``(ok, reply lines)``.

    The echo and the final ``OK`` are dropped. On failure the final line is kept,
    because ``+CME ERROR: 10`` says why. No reply at all gives
    ``(False, ["(no answer)"])``.
    """
    ser.reset_input_buffer()
    ser.write((cmd + "\r").encode())
    buf, end = b"", time.monotonic() + timeout
    while time.monotonic() < end:
        buf += ser.read(512)
        lines = [ln.strip() for ln in buf.decode(errors="replace").splitlines() if ln.strip()]
        if lines and any(lines[-1].startswith(f) for f in FINAL):
            ok = lines[-1] == "OK"
            body = [ln for ln in (lines[:-1] if ok else lines) if ln != cmd]
            return ok, body
    lines = [ln.strip() for ln in buf.decode(errors="replace").splitlines() if ln.strip()]
    return False, [ln for ln in lines if ln != cmd] or ["(no answer)"]


def answered(ok: bool, lines: list[str]) -> bool:
    """True when the modem answered: ``OK``, or a value with no final result code.

    Some firmware sends the value and never the final ``OK`` (an Inseego M2100
    does this for ``AT+CGMI`` / ``AT+CGMR`` / ``AT+CGSN``), so :func:`command`
    times out and returns ``(False, [value])``. That is an answer, not a failure.
    Silence (``["(no answer)"]``) and any ``ERROR`` line are not.
    """
    if ok:
        return True
    if not lines or lines == ["(no answer)"]:
        return False
    return not any(ln.startswith(FINAL[1:]) or "ERROR" in ln.upper() for ln in lines)


# ── identity ─────────────────────────────────────────────────────────────────

#: (label, command). Reads only: nothing here changes modem state.
IDENTITY_COMMANDS = [
    ("Manufacturer", "AT+CGMI"), ("Model", "AT+CGMM"), ("Firmware", "AT+CGMR"),
    ("IMEI", "AT+CGSN"), ("SIM", "AT+CPIN?"), ("IMSI", "AT+CIMI"),
    ("ICCID", "AT+ICCID"), ("Radio", "AT+CFUN?"), ("Operator", "AT+COPS?"),
    ("LTE registration", "AT+CEREG?"), ("5G registration", "AT+C5GREG?"),
    ("Signal", "AT+CSQ"),
]
#: Extra read-only commands per maker, keyed by the vendor name a front end shows.
VENDOR_COMMANDS = {
    "Sierra Wireless": [("Firmware detail", "AT!GVER?"), ("Carrier config (PRI)", "AT!PRIID?"),
                        ("Status", "AT!GSTATUS?")],
    "Quectel": [("Firmware detail", "AT+QGMR"), ("Serving cell", 'AT+QENG="servingcell"')],
    "Telit": [("Firmware package", "AT#SWPKGV"), ("RF status", "AT#RFSTS")],
    "SIMCom": [("Firmware detail", "AT+SIMCOMATI"), ("System info", "AT+CPSI?")],
    "Fibocom": [("Firmware package", "AT+GTPKGVER?")],
}
#: Tried in order when ``AT+ICCID`` is refused.
ICCID_FALLBACK = ["AT+QCCID", "AT+CCID", "AT+CICCID"]


def strip_prefix(line: str, cmd: str) -> str:
    """``'+CPIN: READY'`` → ``'READY'`` when the prefix echoes the command name."""
    name = re.sub(r"^AT\+?", "", cmd).rstrip("?").split("=")[0]
    # the "+" is optional: some firmware answers AT+ICCID with "ICCID: <n>"
    return re.sub(rf"^\s*\+?{re.escape(name)}:\s*", "", line, flags=re.I).strip()


def identity(ser, vendor: str = "", on_progress=None, run=None) -> dict:
    """Read the modem's identity, firmware, SIM and registration. Read-only.

    Returns ``{"rows": [...], "raw": {cmd: {"ok", "lines"}}}``. Each row is
    ``{"label", "cmd", "ok", "value"}``. ``value`` is the answer without its
    ``+CMD:`` prefix, or the modem's own error line when the command failed.
    A row whose value came without a final ``OK`` (see :func:`answered`) has
    ``ok`` True and ``"note": "no final OK"``; ``raw`` keeps the real ``ok``.
    ``on_progress(done, total, line)`` is called after each command, with
    ``line`` like ``"Model: EXAMPLE-1"``. ``run`` replaces :func:`command`
    (``run(ser, cmd) -> (ok, lines)``), for callers with their own AT path.
    """
    send = run or command
    emit = on_progress or (lambda *a: None)
    todo = IDENTITY_COMMANDS + VENDOR_COMMANDS.get(vendor, [])
    rows, raw = [], {}
    for i, (label, cmd) in enumerate(todo, 1):
        ok, lines = send(ser, cmd)
        if label == "ICCID" and not ok:
            for alt in ICCID_FALLBACK:
                ok, lines = send(ser, alt)
                if ok:
                    cmd = alt
                    break
        raw[cmd] = {"ok": ok, "lines": lines}
        note = None
        if not ok and answered(ok, lines):   # a value, but the modem never sent OK
            ok, note = True, "no final OK"
        if ok:
            value = " | ".join(strip_prefix(x, cmd) for x in lines)
        else:   # what the modem said ("+CME ERROR: SIM not inserted"), not a guess
            err = next((x for x in reversed(lines) if "ERROR" in x.upper()), "")
            value = err or "(no answer)"
        row = {"label": label, "cmd": cmd, "ok": ok, "value": value}
        if note:
            row["note"] = note
        rows.append(row)
        emit(i, len(todo), f"{label}: {value}")
    return {"rows": rows, "raw": raw}


# ── readable values (3GPP TS 27.007) ─────────────────────────────────────────

CFUN = {"0": "off (minimum functionality)", "1": "on (full functionality)",
        "4": "airplane mode (radio off)", "5": "factory test mode", "6": "reset pending",
        "7": "offline"}
REG_STAT = {"0": "not registered, not searching", "1": "registered, home network",
            "2": "not registered, searching", "3": "registration denied", "4": "unknown",
            "5": "registered, roaming", "6": "registered for SMS only, home",
            "7": "registered for SMS only, roaming", "8": "emergency services only",
            "11": "attached for emergency bearer only"}
COPS_MODE = {"0": "automatic", "1": "manual", "2": "deregistered (AT+COPS=2)",
             "3": "format only", "4": "manual, then automatic"}
ACT = {"0": "GSM", "2": "UMTS", "3": "EDGE", "4": "HSDPA", "5": "HSUPA", "6": "HSPA",
       "7": "LTE", "8": "EC-GSM-IoT", "9": "LTE-M / NB-IoT", "10": "LTE (5G core)",
       "11": "5G NR (SA)", "12": "5G NG-RAN", "13": "LTE + 5G NR (NSA)"}
CPIN = {"READY": "ready (no PIN needed)", "SIM PIN": "PIN needed", "SIM PUK": "PUK needed (locked)",
        "SIM PIN2": "PIN2 needed", "SIM PUK2": "PUK2 needed", "PH-SIM PIN": "phone-to-SIM lock"}

#: What a bare ERROR / NOT IMPLEMENTED means to a person reading the answer.
UNSUPPORTED = "not supported by this firmware"
#: +CME ERROR 4 is "operation not supported" (TS 27.007 section 9.2.1): the command
#: exists in the spec but not in this firmware. Every other +CME/+CMS error is a
#: real failure of a command the firmware has, and keeps the modem's own words.
_CME_UNSUPPORTED = re.compile(r"^\+CME ERROR:\s*(4|operation not supported)\s*$", re.I)


def _fields(v: str) -> list[str]:
    return [x.strip().strip('"') for x in v.split(",")]


def _unsupported(lines: list[str]) -> bool:
    ls = [x.strip() for x in lines if x and x.strip()]
    if not ls:
        return False
    if any(x.upper() == "NOT IMPLEMENTED" for x in ls):
        return True
    return ls[-1].upper() == "ERROR" or bool(_CME_UNSUPPORTED.match(ls[-1]))


def explain_error(cmd: str, lines: list[str], rows: list[dict] | None = None) -> str | None:
    """Why a command did not answer, in words, or None to keep the modem's own error.

    A bare ``ERROR``, ``NOT IMPLEMENTED`` or ``+CME ERROR: 4`` means the firmware has
    no such command: "not supported by this firmware". When the modem's other
    answers (``rows``, as :func:`identity` returns them) say more, say that
    instead: no ``AT+C5GREG?`` on a modem whose ``AT+CEREG?`` answers is "no 5G
    (LTE-only)". ``+CME ERROR: SIM not inserted`` and ``(no answer)`` are real
    failures: None.
    """
    if not _unsupported(lines or []):
        return None
    if cmd.upper() == "AT+C5GREG?":
        lte = any((r.get("cmd") or "").upper() == "AT+CEREG?" and r.get("ok")
                  for r in rows or [])
        return "no 5G on this modem" + (" (LTE-only)" if lte else "")
    return UNSUPPORTED


def explain(cmd: str, value: str) -> str | None:
    """The readable text for one answer (prefix already stripped), or None."""
    v = (value or "").strip()
    if v.upper() == "NOT IMPLEMENTED":      # some firmware says so and then OK
        return UNSUPPORTED
    if not v or "ERROR" in v.upper():
        return None
    c = cmd.upper()
    if c == "AT+CFUN?":
        return CFUN.get(_fields(v)[0])
    if c == "AT+CPIN?":
        return CPIN.get(v.upper())
    if c in ("AT+CEREG?", "AT+CREG?", "AT+CGREG?", "AT+C5GREG?"):
        f = _fields(v)
        stat = f[1] if len(f) > 1 else f[0]
        text = REG_STAT.get(stat)
        if text and len(f) > 4 and f[4] in ACT:
            text += f", {ACT[f[4]]}"
        return text
    if c == "AT+COPS?":
        f = _fields(v)
        mode = COPS_MODE.get(f[0], f"mode {f[0]}")
        if len(f) >= 3 and f[2]:
            act = f", {ACT[f[3]]}" if len(f) > 3 and f[3] in ACT else ""
            return f"{mode}: {f[2]}{act}"
        return f"{mode}, not registered"
    if c == "AT+CSQ":
        f = _fields(v)
        try:
            rssi = int(f[0])
        except ValueError:
            return None
        if rssi == 99:
            return "no signal measured"
        if 0 <= rssi <= 31:
            return f"{-113 + 2 * rssi} dBm" + (" or better" if rssi == 31 else "")
        return None
    if c == "AT+CPSI?":
        if v.upper().startswith("NO SERVICE"):
            return "no service"
    return None
