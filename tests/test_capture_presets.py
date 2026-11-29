"""diagmunge.presets.CAPTURE_PRESETS: what each named capture arms, as data."""
from diagmunge.presets import CAPTURE_PRESETS, SIGNALLING, CapturePreset


def test_the_presets_a_front_end_lists():
    assert list(CAPTURE_PRESETS) == ["everything", "signalling", "signalling_f3", "debug", "gnss"]
    assert all(isinstance(p, CapturePreset) and p.label for p in CAPTURE_PRESETS.values())


def test_everything_arms_all_logs_and_all_debug():
    p = CAPTURE_PRESETS["everything"]
    assert p.log_codes is None and p.f3 and p.qsh_trace and p.qsh_enable


def test_log_code_presets_turn_off_what_they_do_not_ask_for():
    # F3 is often ten times the size of the log packets: off unless asked for.
    sig = CAPTURE_PRESETS["signalling"]
    assert sig.log_codes == SIGNALLING
    assert not (sig.f3 or sig.qsh_trace or sig.qsh_enable)
    sig_f3 = CAPTURE_PRESETS["signalling_f3"]
    assert sig_f3.log_codes == SIGNALLING and sig_f3.f3 and not sig_f3.qsh_trace


def test_debug_arms_no_log_packets():
    p = CAPTURE_PRESETS["debug"]
    assert p.log_codes == () and p.f3


def test_signalling_holds_rrc_and_nas_both_rats():
    for code in (0xB0C0, 0xB821, 0xB0EC, 0xB0ED, 0xB0E2, 0xB0E3):
        assert code in SIGNALLING
