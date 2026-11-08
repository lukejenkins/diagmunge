"""One DGE1 gap is logged once per ingest, not once per stream-walking leg.

pcap_ingest walks one DGE1 stream in several legs (census, carves), each with a
fresh :class:`Dge1SeqTracker`; every tracker logged every gap, so a single
8-datagram gap printed 6x and a log-reader saw 48 lost. The WARNING is now
deduped per stream identity; repeats drop to DEBUG and the counters are intact.
"""
from __future__ import annotations

import logging

import pytest

from diagmunge import transport
from diagmunge.transport import Dge1SeqTracker

GAP_MSG = "DGE1 seq gap"


@pytest.fixture(autouse=True)
def _fresh_dedupe():
    transport._reset_gap_log_dedupe()
    yield
    transport._reset_gap_log_dedupe()


def _walk(seqs, restarts=()):
    t = Dge1SeqTracker()
    for s in seqs:
        t.track(s, s in restarts)
    return t


def _warnings(caplog, text=GAP_MSG):
    return [r for r in caplog.records
            if r.levelno == logging.WARNING and text in r.getMessage()]


# The issue's gap: expected 36401 got 36409 (8 lost).
STREAM = list(range(36390, 36401)) + list(range(36409, 36420))


def test_six_legs_over_one_stream_warn_once(caplog):
    caplog.set_level(logging.DEBUG, logger="diagmunge.transport")
    trackers = [_walk(STREAM) for _ in range(6)]
    warns = _warnings(caplog)
    assert len(warns) == 1, [r.getMessage() for r in warns]
    assert "expected 36401 got 36409 (8 lost; 8 total)" in warns[0].getMessage()
    debugs = [r for r in caplog.records
              if r.levelno == logging.DEBUG and GAP_MSG in r.getMessage()]
    assert len(debugs) == 5


def test_counters_are_untouched_by_the_dedupe():
    for t in (_walk(STREAM), _walk(STREAM)):
        assert t.gap_report()["missing"] == 8


def test_distinct_gaps_in_one_stream_each_warn_once(caplog):
    caplog.set_level(logging.WARNING, logger="diagmunge.transport")
    seqs = [1, 2, 5, 6, 10]
    _walk(seqs)
    _walk(seqs)
    assert len(_warnings(caplog)) == 2


def test_a_different_capture_with_the_same_gap_numbers_still_warns(caplog):
    caplog.set_level(logging.WARNING, logger="diagmunge.transport")
    _walk([1, 2, 5])
    _walk([0, 1, 2, 5])        # different first seq -> different stream
    assert len(_warnings(caplog)) == 2


def test_a_live_restart_that_repeats_the_numbers_still_warns(caplog):
    """diagbarf re-spawn re-baselines the seq: a new gap with the same numbers
    after the RESTART is real new loss and must warn."""
    caplog.set_level(logging.WARNING, logger="diagmunge.transport")
    t = Dge1SeqTracker()
    t.track(1, False); t.track(2, False); t.track(5, False)   # gap 3->5
    t.track(1, True);  t.track(2, False); t.track(5, False)   # RESTART, same gap again
    assert len(_warnings(caplog)) == 2
    assert t.gap_report()["missing"] == 4


def test_implausible_interleave_gap_is_also_deduped(caplog):
    caplog.set_level(logging.WARNING, logger="diagmunge.transport")
    far = 1 + Dge1SeqTracker._INTERLEAVE_GAP_FLOOR + 10
    _walk([1, far])
    _walk([1, far])
    assert len(_warnings(caplog, "implausible forward gap")) == 1


def test_dedupe_memory_is_bounded():
    for i in range(transport._GAP_LOG_SEEN_MAX + 50):
        transport._gap_log_level(("gap", 0, 0, i, i + 2))
    assert len(transport._GAP_LOG_SEEN) == transport._GAP_LOG_SEEN_MAX
