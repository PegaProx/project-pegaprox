"""A plugin's background tasks run once, however often it is reloaded or enabled.

unload_plugin dropped the module and nothing stopped what its start_background_tasks()
started, and the reload and enable routes started them again: after three reloads four copies
of the plugin's loop ran (four mails, four webhooks per event), a disabled plugin's loop ran
on until a restart, and an enable on a plugin that was loaded already started a second one.
Now a plugin stops its own loops through an optional stop_background_tasks(), called when it
is unloaded, and one without it is not started a second time while its first loops run.

MK Dec 2026
"""
import json
import sys
import types

import pytest

import pegaprox.api.plugins as plugins_mod

PROBE = '_pp_plugin_background_probe'

CODE = '''
import sys
probe = sys.modules[%r]

def register(app):
    pass

def start_background_tasks():
    probe.starts.append(1)
''' % PROBE

STOP = '''
def stop_background_tasks():
    probe.stops.append(1)
'''


@pytest.fixture
def plugin(api, seed, tmp_path, monkeypatch):
    folder = tmp_path / 'plugins'
    monkeypatch.setattr(plugins_mod, 'PLUGINS_DIR', str(folder))
    monkeypatch.setattr(plugins_mod, '_bg_running', set(), raising=False)
    probe = types.SimpleNamespace(starts=[], stops=[])
    monkeypatch.setitem(sys.modules, PROBE, probe)
    admin = api.as_user(seed.user('root', role='admin'))

    def make(pid, stoppable):
        (folder / pid).mkdir(parents=True)
        (folder / pid / 'manifest.json').write_text(json.dumps({'name': pid, 'author': 'PegaProx Team'}))
        (folder / pid / '__init__.py').write_text(CODE + (STOP if stoppable else ''))
        return pid

    def post(pid, what):
        r = admin.post(f'/api/plugins/{pid}/{what}', json={})
        assert r.status_code == 200, (what, r.status_code, r.get_data(as_text=True)[:200])
    made = []
    try:
        yield types.SimpleNamespace(make=lambda pid, stoppable: made.append(pid) or make(pid, stoppable),
                                    post=post, probe=probe)
    finally:
        for pid in made:
            plugins_mod._loaded_plugins.pop(pid, None)
            plugins_mod._plugin_routes.pop(pid, None)
            sys.modules.pop(f'plugins.{pid}', None)


def test_reloads_of_a_plugin_without_a_stop_hook_leave_one_loop(plugin):
    pid = plugin.make('pp_bg_plain', stoppable=False)
    plugin.post(pid, 'enable')
    for _ in range(3):
        plugin.post(pid, 'reload')
    plugin.post(pid, 'enable')
    assert len(plugin.probe.starts) == 1, f'{len(plugin.probe.starts)} copies of the loop started'
    # disabled: it cannot be stopped, and a new enable does not add a second one
    plugin.post(pid, 'disable')
    plugin.post(pid, 'enable')
    assert len(plugin.probe.starts) == 1


def test_a_plugin_with_a_stop_hook_is_stopped_before_it_starts_again(plugin):
    pid = plugin.make('pp_bg_stoppable', stoppable=True)
    plugin.post(pid, 'enable')
    plugin.post(pid, 'reload')
    plugin.post(pid, 'reload')
    assert (len(plugin.probe.starts), len(plugin.probe.stops)) == (3, 2)
    plugin.post(pid, 'disable')
    assert len(plugin.probe.stops) == 3
    plugin.post(pid, 'enable')
    assert (len(plugin.probe.starts), len(plugin.probe.stops)) == (4, 3)


# MK Dec 2026 - a start that raises leaves no mark that blocks the next try

FLAKY = '''
import sys
probe = sys.modules[%r]

def register(app):
    pass

def start_background_tasks():
    probe.starts.append(1)
    if len(probe.starts) == 1:
        raise RuntimeError('the mail server is not reachable yet')
''' % PROBE

FLAKY_STOP = '''
def stop_background_tasks():
    probe.stops.append(1)
    if getattr(probe, 'stop_fails', 0):
        probe.stop_fails -= 1
        raise RuntimeError('stop failed')
'''


def _make_flaky(plugin, pid, stoppable):
    plugin.make(pid, stoppable=False)
    folder = plugins_mod.PLUGINS_DIR
    with open(f'{folder}/{pid}/__init__.py', 'w') as fh:
        fh.write(FLAKY + (FLAKY_STOP if stoppable else ''))
    return pid


@pytest.fixture
def admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


@pytest.fixture(autouse=True)
def _fresh_start_errors(monkeypatch):
    monkeypatch.setattr(plugins_mod, '_bg_start_errors', {}, raising=False)


def test_a_failed_start_without_a_stop_hook_is_retried_by_a_reload(plugin, admin):
    pid = _make_flaky(plugin, 'pp_bg_flaky_plain', stoppable=False)
    r = admin.post(f'/api/plugins/{pid}/enable', json={})
    assert r.status_code == 200 and r.get_json()['success'] is True
    assert 'background tasks failed to start' in r.get_json().get('warning', '')
    assert pid not in plugins_mod._bg_running

    r = admin.post(f'/api/plugins/{pid}/reload', json={})
    assert r.status_code == 200 and 'warning' not in r.get_json(), r.get_json()
    assert len(plugin.probe.starts) == 2 and pid in plugins_mod._bg_running
    # running now: the guard against a second copy holds again
    plugin.post(pid, 'reload')
    assert len(plugin.probe.starts) == 2


def test_a_failed_start_with_a_stop_hook_is_cleaned_up_and_retried(plugin, admin):
    pid = _make_flaky(plugin, 'pp_bg_flaky_stoppable', stoppable=True)
    plugin.post(pid, 'enable')
    # whatever the start got going before it raised was stopped
    assert (len(plugin.probe.starts), len(plugin.probe.stops)) == (1, 1)
    plugin.post(pid, 'reload')
    assert (len(plugin.probe.starts), len(plugin.probe.stops)) == (2, 1)
    assert pid in plugins_mod._bg_running


def test_a_failed_cleanup_keeps_the_mark_until_a_stop_works(plugin, admin):
    pid = _make_flaky(plugin, 'pp_bg_flaky_stuck', stoppable=True)
    plugin.probe.stop_fails = 1
    plugin.post(pid, 'enable')
    assert pid in plugins_mod._bg_running
    # the reload stops it first (this time it works), then starts it again
    plugin.post(pid, 'reload')
    assert (len(plugin.probe.starts), len(plugin.probe.stops)) == (2, 2)
    assert pid in plugins_mod._bg_running
