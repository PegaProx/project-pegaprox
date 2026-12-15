"""A test that stubs out time.sleep stubs it for the whole process: time is one module, and
`xhm.time` or `ha.time` is that same module. Under gevent, time.sleep is where a loop gives the
hub back. A background loop that an earlier test in the same worker left running (the
multi-SDN drift scanner, the schedule loops) then calls the stub, never yields again and spins
for good: the test waits on the hub, the hub never comes back, the run hangs without a failure
and without a timeout firing.

A stub has to yield, e.g. `lambda s: gevent.sleep(0)`.
"""
import pathlib
import re

TESTS = pathlib.Path(__file__).resolve().parent

_NO_YIELD = re.compile(
    r"setattr\(\s*(?:[\w.]+\.)?time\s*,\s*['\"]sleep['\"]\s*,\s*lambda[^:\n]*:\s*None\s*\)")

# MK Dec 2026 - the ones from before the rule were all turned into yielding stubs
_BEFORE = set()


def _offenders():
    me = pathlib.Path(__file__).name  # its own examples below are not stubs
    return {p.name for p in TESTS.glob('test_*.py')
            if p.name != me and _NO_YIELD.search(p.read_text(encoding='utf-8'))}


def test_no_new_test_stubs_time_sleep_with_a_stub_that_never_yields():
    assert _offenders() - _BEFORE == set()


def test_the_list_from_before_names_only_files_that_still_do_it():
    # a file fixed since goes off the list, so the list cannot hide a new one under an old name
    assert _BEFORE - _offenders() == set()


def test_the_pattern_sees_both_spellings_and_passes_a_yielding_stub():
    assert _NO_YIELD.search("monkeypatch.setattr(xhm.time, 'sleep', lambda s: None)")
    assert _NO_YIELD.search('monkeypatch.setattr(time, "sleep", lambda *a, **k: None)')
    assert not _NO_YIELD.search("monkeypatch.setattr(xhm.time, 'sleep', lambda s: gevent.sleep(0))")
