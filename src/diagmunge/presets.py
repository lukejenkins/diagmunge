"""Named DIAG log-code presets shared by the filtering consumers.

One source of truth for "which log codes does a GNSS consumer need", read by
the standalone peek-filter CLI (``--preset``) and, per the
consumer-filtering design, by diagbarf's ``--mask gnss`` (via a generated C
header) and diaggpsd's mask ownership.

``GNSS_BASIC`` is fixed: tier-1 NMEA / TPV needs only the ``0x1476``
PositionReport. ``GNSS_EXTENDED`` is defined by the design as *derived* from
diaggpsd's ``required_codes()`` with every tier-2 output enabled, not
hand-listed: a test holds the literal below equal to that function.
"""
from __future__ import annotations

from dataclasses import dataclass

GNSS_BASIC: tuple[int, ...] = (0x1476,)

#: Every GNSS log code diaggpsd consumes with all of its outputs enabled:
#: position (0x1476), the measurement reports behind SKY / RINEX (0x1477,
#: 0x1480, 0x1886, 0x14DE), the second-band SKY reports (0x1C5F BeiDou B2a,
#: 0x1C60 Galileo E5a), and the extra codes its JSON stream carries (0x1478
#: clock, 0x147B SV health, 0x14E1 SV poly). A test pins this equal to
#: ``diaggpsd.required_codes()`` with every output on. Not 0x14D8: that
#: is the thermal log LOG_TEMPERATURE_MONITOR_LOG, not a GNSS fix.
GNSS_EXTENDED: tuple[int, ...] = (
    0x1476, 0x1477, 0x1478, 0x147B, 0x1480, 0x14DE, 0x14E1, 0x1886,
    0x1C5F, 0x1C60,
)

#: CLI name -> log codes. A name absent here is not yet defined.
PRESETS: dict[str, tuple[int, ...]] = {
    "gnss-basic": GNSS_BASIC,
    "gnss-extended": GNSS_EXTENDED,
}


# ── capture presets ──────────────────────────────────────────────────────────
@dataclass(frozen=True)
class CapturePreset:
    """What a DIAG capture arms, as data. A capture tool maps it to its own
    options (diaggulp: ``capture_preset_argv`` / ``--capture-preset``), and a
    front end shows ``label`` and warns from ``f3``.

    ``log_codes`` is ``None`` for every log code the modem offers, ``()`` for no
    log packets at all, or the codes to arm. ``f3`` arms the F3 debug messages,
    ``qsh_trace`` / ``qsh_enable`` the QSH trace and its enable command. F3
    output is often ten times the size of the log packets, so a log-codes
    preset turns it off unless it says otherwise.
    """

    label: str
    log_codes: tuple[int, ...] | None = None
    f3: bool = True
    qsh_trace: bool = True
    qsh_enable: bool = True


#: Signalling: LTE RRC OTA (0xB0C0), NR5G RRC OTA (0xB821), LTE NAS EMM in/out
#: (0xB0EC/0xB0ED), LTE NAS ESM in/out (0xB0E2/0xB0E3), UMTS NAS OTA (0x713A),
#: and the LTE serving-cell measurement (0xB193), which keeps a camped capture
#: from looking stalled.
SIGNALLING: tuple[int, ...] = (0xB0C0, 0xB821, 0xB0EC, 0xB0ED, 0xB0E2, 0xB0E3,
                               0x713A, 0xB193)
#: GNSS: position, measurements, clock.
GNSS_CAPTURE: tuple[int, ...] = (0x1476, 0x1477, 0x1478, 0x1480, 0x1756, 0x1886, 0x1C8F)

#: Name -> capture preset, in the order a front end lists them.
CAPTURE_PRESETS: dict[str, CapturePreset] = {
    "everything": CapturePreset("Everything (all logs, debug messages, events)"),
    "signalling": CapturePreset("Signalling: LTE/NR RRC + NAS", SIGNALLING,
                                f3=False, qsh_trace=False, qsh_enable=False),
    "signalling_f3": CapturePreset("Signalling + debug messages (F3: often 10x the size)",
                                   SIGNALLING, qsh_trace=False, qsh_enable=False),
    "debug": CapturePreset("Debug messages only (F3 + QSH, no log packets)", log_codes=()),
    "gnss": CapturePreset("GNSS: position, measurements, clock", GNSS_CAPTURE,
                          qsh_trace=False),
}
