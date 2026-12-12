"""A test that stubs out time.sleep stubs it for the whole process: time is one module, and
`xhm.time` or `ha.time` is that same module. Under gevent, time.sleep is where a loop gives the
hub back. A background loop that an earlier test in the same worker left running (the
multi-SDN drift scanner, the schedule loops) then calls the stub, never yields again and spins
for good: the test waits on the hub, the hub never comes back, the run hangs without a failure
and without a timeout firing.

A stub has to yield, e.g. `lambda s: gevent.sleep(0)`. The files listed below did this before
the rule and have not hung so far; any other test file must not.
"""
import pathlib
import re

TESTS = pathlib.Path(__file__).resolve().parent

_NO_YIELD = re.compile(
    r"setattr\(\s*(?:[\w.]+\.)?time\s*,\s*['\"]sleep['\"]\s*,\s*lambda[^:\n]*:\s*None\s*\)")

# MK Dec 2026 - the ones from before the rule; shrink this list, never grow it
_BEFORE = {
    'test_a_root_login_with_a_banner_runs_without_sudo.py',
    'test_evacuation_stops_when_cancelled.py',
    'test_federation_write_gate.py',
    'test_ha_guarded_sends.py',
    'test_ha_migrate_settle_647.py',
    'test_ha_node_safety.py',
    'test_rolling_update_no_reboot_wait.py',
    'test_rolling_update_uses_its_reboot_timeout.py',
    'test_scan_findings_2026_10_05.py',
    'test_sec_low_migrations.py',
    'test_update_fails_when_reboot_was_not_sent.py',
    'test_v2p_drive_mirror_late_answer.py',
    'test_v2p_failed_run_drops_its_empty_target.py',
    'test_v2p_live_mirror_copy_catch_up.py',
    'test_v2p_winprep_offline.py',
    'test_xhm_failed_attach_keeps_source.py',
    'test_xhm_target_volumes_are_allocated_raw_on_every_storage.py',
    'test_xhm_xapi_calls_follow_the_pools_current_session.py',
}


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
