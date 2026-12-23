"""External replication: a plan whose replication_provider is 'external' hands its
failover to a plugin's provider (#680). Native plans do not resolve one.

The failover of such a guest does not move it: its copy at the source is stopped and owed
its fence like an emergency one (#806), the failback releases that fence before the guest
starts at home and leaves the provider's copy on the DR site stopped and detached. A
provider is plugin code: every call is cut off, it is looked up again before each step,
and what it is handed or hands back is checked.
"""
import json

import gevent
import pytest

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence
from pegaprox.core import replication_providers as rp
from pegaprox.core.replication_providers import (
    bind_plugin,
    drop_plugin_providers,
    get_replication_provider,
    plan_is_external,
    provider_for_plan,
    register_replication_provider,
    unbind_plugin,
    unregister_replication_provider,
)

from _sr_two_sites import audit, done, pair, plan, row


@pytest.fixture(autouse=True)
def _registry_empty(monkeypatch):
    monkeypatch.setattr(rp, '_providers', {})
    monkeypatch.setattr(rp, '_plugin_providers', {})
    monkeypatch.setattr(rp, '_plugin_epoch', {})
    monkeypatch.setattr(rp, '_binding', {})


class _Provider:
    provider_id = 'pure'


# --- the registry ---------------------------------------------------------------------------

def test_native_plan_is_not_external():
    assert plan_is_external({}) is False
    assert plan_is_external({'replication_provider': ''}) is False
    assert plan_is_external({'replication_provider': 'native', 'provider_id': 'pure'}) is False
    assert plan_is_external({'replication_provider': 'external', 'provider_id': 'pure'}) is True


def test_external_plan_resolves_its_provider_and_a_native_plan_does_not():
    register_replication_provider(_Provider())
    try:
        assert provider_for_plan({'replication_provider': 'native', 'provider_id': 'pure'}) is None
        assert provider_for_plan({'replication_provider': 'external', 'provider_id': 'other'}) is None
        resolved = provider_for_plan({'replication_provider': 'external', 'provider_id': 'pure'})
        assert resolved is not None
        assert resolved.provider_id == 'pure'
        assert get_replication_provider('pure') is resolved
    finally:
        unregister_replication_provider('pure')
    assert get_replication_provider('pure') is None
    assert provider_for_plan({'replication_provider': 'external', 'provider_id': 'pure'}) is None


def test_unloading_a_plugin_drops_the_provider_it_registered():
    bind_plugin('pure_watchdog')
    try:
        register_replication_provider(_Provider())
    finally:
        unbind_plugin('pure_watchdog')
    assert get_replication_provider('pure') is not None
    drop_plugin_providers('pure_watchdog')
    assert get_replication_provider('pure') is None


def test_unloading_the_old_copy_keeps_the_provider_that_replaced_it():
    class Old:
        provider_id = 'pure'

    class New:
        provider_id = 'pure'

    first = bind_plugin('pure_watchdog')
    try:
        register_replication_provider(Old())
    finally:
        unbind_plugin('pure_watchdog')
    second = bind_plugin('pure_watchdog')
    try:
        fresh = register_replication_provider(New())
    finally:
        unbind_plugin('pure_watchdog')
    unregister_replication_provider('pure')
    assert get_replication_provider('pure') is fresh
    drop_plugin_providers('pure_watchdog', first)
    assert get_replication_provider('pure') is fresh
    drop_plugin_providers('pure_watchdog', second)
    assert get_replication_provider('pure') is None


def test_two_plugins_loading_at_once_each_own_their_own_provider():
    """P binds, Q binds, P's register() runs while Q is bound. The provider is P's all the
    same, and unloading Q leaves it."""
    class P:
        provider_id = 'p_array'

    class Q:
        provider_id = 'q_array'

    order = []

    def load(plugin_id, provider, wait):
        bind_plugin(plugin_id)
        try:
            gevent.sleep(wait)
            register_replication_provider(provider)
            order.append(plugin_id)
        finally:
            unbind_plugin(plugin_id)

    gevent.joinall([gevent.spawn(load, 'p', P(), 0.01), gevent.spawn(load, 'q', Q(), 0.05)])
    assert order == ['p', 'q']
    drop_plugin_providers('q')
    assert get_replication_provider('q_array') is None
    assert get_replication_provider('p_array') is not None, "unloading q took p's provider"
    drop_plugin_providers('p')
    assert get_replication_provider('p_array') is None


def test_a_provider_registered_when_the_plugin_is_imported_goes_with_its_unload(db, tmp_path, monkeypatch):
    """A plugin that registers its provider at module level, not in register()."""
    from pegaprox.api import plugins
    pdir = tmp_path / 'array_at_import'
    pdir.mkdir()
    (pdir / '__init__.py').write_text(
        "from pegaprox.core.replication_providers import register_replication_provider\n"
        "class P:\n"
        "    provider_id = 'at_import'\n"
        "register_replication_provider(P())\n"
        "def register(app):\n"
        "    pass\n")
    monkeypatch.setattr(plugins, 'PLUGINS_DIR', str(tmp_path))
    monkeypatch.setattr(plugins, '_loaded_plugins', {})
    monkeypatch.setattr(plugins, '_plugin_routes', {})
    ok, err = plugins.load_plugin(None, 'array_at_import')
    assert ok, err
    assert get_replication_provider('at_import') is not None
    plugins.unload_plugin('array_at_import')
    assert get_replication_provider('at_import') is None, 'the unloaded plugin left its provider behind'


def test_a_provider_call_that_hangs_is_cut_off():
    class Slow:
        provider_id = 'slow'

        def get_status(self, ref):
            gevent.sleep(5)
            return {'state': 'ok'}

        def promote(self, ctx, ref, mode):
            try:
                gevent.sleep(5)
            except Exception:
                return {}          # a plugin that swallows every Exception

    with pytest.raises(rp.ProviderTimeout):
        rp.call(Slow(), 'get_status', {}, timeout=0.05)
    with pytest.raises(rp.ProviderTimeout):
        rp.call(Slow(), 'promote', {}, {}, 'planned', timeout=0.05)
    with pytest.raises(rp.ProviderError):
        rp.call(Slow(), 'reprotect_or_failback', {}, {})


# --- the API's checks -------------------------------------------------------------------------

def test_setting_a_plan_back_to_native_clears_its_provider():
    import pegaprox.api.site_recovery as sr

    err, kind, provider_id = sr._resolved_provider(
        {'replication_provider': 'native'},
        {'replication_provider': 'external', 'provider_id': 'pure'})
    assert err is None
    assert kind == 'native'
    assert provider_id == ''

    err, kind, provider_id = sr._resolved_provider(
        {'replication_provider': 'external'},
        {'replication_provider': 'external', 'provider_id': 'pure'})
    assert err is None and kind == 'external' and provider_id == 'pure'

    err, _kind, _provider_id = sr._resolved_provider({'replication_provider': 'external'})
    assert err and 'provider_id' in err

    err, _kind, _provider_id = sr._resolved_provider(
        {'provider_id': 'pure'},
        {'replication_provider': 'native', 'provider_id': ''})
    assert err and 'external' in err


def test_a_provider_id_that_is_not_text_is_rejected():
    import pegaprox.api.site_recovery as sr

    err, _kind, _provider_id = sr._provider_choice('external', 123)
    assert err and 'string' in err
    err, kind, provider_id = sr._provider_choice('native', None)
    assert err is None and kind == 'native' and provider_id == ''


def test_a_provider_ref_with_a_credential_in_it_is_refused():
    import pegaprox.api.site_recovery as sr

    assert sr._provider_ref_text({'volume': 'pod1::vol107', 'config': {'sshkeys': 'ssh-ed25519 AAA'}})
    for bad in ({'config': {'cipassword': '$5$x'}}, {'array': [{'api_token': 't'}]}, {'Secret': 1}):
        with pytest.raises(ValueError, match='credential'):
            sr._provider_ref_text(bad)


def test_a_credential_is_refused_however_it_is_spelt_or_carried():
    """api-key and privateKey slipped past a list of snake_case names, and a value under a
    harmless name carried the password itself."""
    import pegaprox.api.site_recovery as sr

    for bad in ({'api-key': 'k'}, {'privateKey': 'k'}, {'X-Auth-Token': 't'}, {'authorization': 'x'},
                {'pwd': 'x'}, {'passphrase': 'x'}, {'access_key': 'x'}, {'credentials': {'user': 'u'}},
                {'smtp_pass': 'x'}, {'target': 'iscsi://admin:hunter2@10.0.0.5/iqn.x'},
                {'conn': 'Server=fa1;User Id=pegaprox;Password=hunter2'}, {'header': 'Bearer abc.def'},
                {'paths': ['https://u:p@array.example/api']}):
        with pytest.raises(ValueError, match='credential'):
            sr._provider_ref_text(bad)
    assert sr._provider_ref_text({'volume': 'pod1::vol107', 'passive_volume': 'v2', 'author': 'ops',
                                  'keyspace': 'k1', 'url': 'https://array.example:8443/api/2.x',
                                  'iqn': 'iqn.2010-06.com.example:array.1', 'note': 'password in the vault'})


# --- what a provider answers ----------------------------------------------------------------

def test_a_provider_error_is_one_readiness_issue():
    assert srw._readiness_issues({'error': 'pod is stretched'}) == [
        {'severity': 'error', 'msg': 'pod is stretched'}]
    assert srw._readiness_issues([{'severity': 'warning', 'msg': 'lag'}])[0]['msg'] == 'lag'


def test_a_readiness_answer_of_none_is_not_ready():
    """A provider that forgot its return said ready, and the heartbeat failed over on it."""
    for nothing in (None, False, 0, ''):
        assert srw._readiness_issues(nothing) == [{'severity': 'error', 'msg': srw._UNUSABLE}], nothing
    assert srw._readiness_issues([]) == [] and srw._readiness_issues(()) == []


def test_an_issue_without_a_known_severity_counts_as_an_error():
    """The readiness route reads i['severity'] and the heartbeat blocks on 'error' only:
    {'msg': 'not ready'} broke the one and slipped through the other."""
    assert srw._readiness_issues({'msg': 'not ready'}) == [{'severity': 'error', 'msg': 'not ready'}]
    assert srw._readiness_issues([{'msg': 'lag', 'severity': 'bad'}, {'msg': 'ok', 'severity': 'info'}]) == [
        {'severity': 'error', 'msg': 'lag'}, {'severity': 'info', 'msg': 'ok'}]


def test_a_test_handle_keeps_only_what_json_can_store():
    stored = srw._json_handle({'test_vmid': 90107, 'node': 'pve1', 'client': object()})
    assert stored == {'test_vmid': 90107, 'node': 'pve1'}
    assert srw._json_handle(None) is None


def test_the_status_of_a_plan_has_one_time_budget():
    """A slow array API makes the plan detail slow once, not once per guest."""
    asked = []

    class Slow:
        provider_id = 'pure'

        def get_status(self, ref):
            asked.append(ref['vmid'])
            gevent.sleep(0.2)
            return {'state': 'ok'}

    register_replication_provider(Slow())
    p = {'replication_provider': 'external', 'provider_id': 'pure', 'name': 'p'}
    vms = [{'id': f'r{i}', 'vmid': 100 + i} for i in range(6)]
    out = srw.provider_statuses(p, vms, budget=0.3)
    assert len(asked) <= 2, asked
    assert sum(1 for v in out.values() if 'not asked' in str(v.get('error'))) >= 4


def test_an_unknown_power_state_is_not_treated_as_stopped():
    class Response:
        status_code = 200

        def json(self):
            return {'data': [{'vmid': 107, 'node': 'pve1', 'status': 'unknown'}]}

    class Mgr:
        is_connected = True
        host = 'pve.example'
        api_port = 8006

        def _api_get(self, url, params=None):
            return Response()

    ok, err, was_running, _kind = srw._stop_guest_for_recovery(Mgr(), 107, 'qemu')
    assert ok is False and was_running is False
    assert 'unknown' in err


def test_a_shutdown_is_polled_on_the_guest_and_not_on_the_cluster_list(monkeypatch):
    """At 10k guests the list is megabytes; the poll asks every 2 s."""
    monkeypatch.setattr(srw.time, 'sleep', lambda s: gevent.sleep(0))
    asked = []

    class Response:
        status_code = 200

        def __init__(self, data):
            self.data = data

        def json(self):
            return {'data': self.data}

    class Mgr:
        is_connected = True
        host = 'pve.example'
        api_port = 8006

        def _api_get(self, url, params=None):
            # the guest is off from the fifth look on, whichever way it is asked
            asked.append(url.rsplit('/api2/json', 1)[1])
            status = 'running' if len(asked) < 5 else 'stopped'
            if url.endswith('/cluster/resources'):
                return Response([{'vmid': 107, 'node': 'pve1', 'type': 'lxc', 'status': status}])
            return Response({'status': status})

        def vm_action(self, node, vmid, vm_type, action, force=False):
            asked.append(f'{action} {vm_type}')

    ok, err, was_running, kind = srw._stop_guest_for_recovery(Mgr(), 107, 'qemu')
    assert (ok, was_running, kind) == (True, True, 'lxc'), err
    assert asked.count('/cluster/resources') == 1, asked
    assert asked.count('/nodes/pve1/lxc/107/status/current') == 3
    assert 'shutdown lxc' in asked, 'the shutdown went by the type the plan says, not the one PVE lists'


# --- the failover, on two sites ---------------------------------------------------------------

class Array:
    """A provider on the two in-memory sites: its copy on the DR site is made by
    ensure_target_vm from what it has of the guest."""
    provider_id = 'pure'

    def __init__(self, home, dr, at=None):
        self.home, self.dr, self.at = home, dr, at
        self.calls = []
        self.refuse = {}

    def _step(self, name):
        self.calls.append(name)
        return {'error': self.refuse[name]} if name in self.refuse else {}

    def get_status(self, ref):
        return {'state': 'replicating', 'rpo_seconds': 30}

    def readiness_check(self, ctx, vms):
        return []

    def prepare_failover(self, ctx, ref, mode):
        return self._step('prepare')

    def promote(self, ctx, ref, mode):
        return self._step('promote:' + mode)

    def reprotect_or_failback(self, ctx, ref):
        self.calls.append(f"recovery_vmid={ref.get('recovery_vmid')}")
        return self._step('reprotect')

    def ensure_target_vm(self, ctx, ref, mode):
        self.calls.append('ensure:' + mode)
        if 'ensure' in self.refuse:
            return {'error': self.refuse['ensure']}
        if mode == 'failback':
            return {'vmid': ref['vmid'], 'vm_type': 'qemu'}
        at = self.at or ref['vmid']
        if at not in self.dr.guests:
            g = self.dr.add(at, status='stopped', onboot=1, nics=0)
            g.config.update({k: v for k, v in self.home.guests[ref['vmid']].config.items() if k.startswith('net')})
        return {'vmid': at, 'vm_type': 'qemu'}


@pytest.fixture
def two(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    monkeypatch.setattr(srw.time, 'sleep', lambda s: gevent.sleep(0))
    arr = Array(a, b)
    register_replication_provider(arr)
    plan(db, [(100, 'qemu', '')])
    db.execute("UPDATE site_recovery_plans SET replication_provider = 'external', provider_id = 'pure'")
    return db, a, b, arr


def test_a_planned_failover_leaves_the_source_copy_owed_its_fence_and_the_loop_fences_it(two):
    db, a, b, arr = two
    g = a.add(100, status='running', onboot=1)
    srw.execute_failover('p1', 'planned')
    ev = done(db, 'planned')
    assert ev['status'] == 'completed', ev
    assert arr.calls == ['prepare', 'promote:planned', 'ensure:planned']
    r = row(db, 100)
    assert (r['failed_over'], r['failed_over_vmid'], r['fence_state'], r['target_started']) == \
           ('planned', 100, 'owed', 1)
    assert g.status == 'stopped' and b.guests[100].status == 'running'
    assert sr_fence.TAG_ACTIVE in b.guests[100].tags
    # the copy at the source is fenced by the loop, and nothing brings it back
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced'
    assert g.config['onboot'] == 0 and g.link_up() == [] and sr_fence.TAG_FENCED in g.tags
    a.boot()
    assert g.status == 'stopped', 'the copy at the source came back beside the one on the DR site'


def test_a_prepare_refusal_takes_the_mark_back_and_starts_the_source_again(two):
    db, a, b, arr = two
    g = a.add(100, status='running')
    arr.refuse['prepare'] = 'link down'
    srw.execute_failover('p1', 'planned')
    ev = done(db, 'planned')
    assert ev['details']['100']['error'] == 'link down'
    assert arr.calls == ['prepare']
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state']) == ('', '')
    assert g.status == 'running' and 100 not in b.guests


def test_a_source_that_does_not_start_again_is_said(two):
    db, a, b, arr = two
    a.add(100, status='running')
    arr.refuse['prepare'] = 'link down'
    a.refuse[('POST', '/qemu/100/status/start')] = (500, 'no free memory')
    srw.execute_failover('p1', 'planned')
    err = done(db, 'planned')['details']['100']['error']
    assert err.startswith('link down') and 'could not be started again' in err and 'no free memory' in err


def test_the_restart_goes_by_what_the_stop_saw(two, monkeypatch):
    """A first look at the source that fails must not make the rollback skip the restart
    of a guest the stop then found running and shut down."""
    db, a, b, arr = two
    g = a.add(100, status='running')
    arr.refuse['prepare'] = 'link down'
    real = srw._guest_observed
    looks = []

    def flaky(mgr, vmid, *at):
        looks.append(vmid)
        return ('unknown', None, None) if len(looks) == 1 and mgr is a else real(mgr, vmid, *at)

    monkeypatch.setattr(srw, '_guest_observed', flaky)
    srw.execute_failover('p1', 'planned')
    done(db, 'planned')
    assert g.status == 'running', 'the guest was left stopped after the refusal'


def test_a_provider_unloaded_during_the_run_is_not_called_again(two):
    db, a, b, arr = two
    g = a.add(100, status='running')

    def prepare(ctx, ref, mode):
        arr.calls.append('prepare')
        unregister_replication_provider('pure')
        return {}

    arr.prepare_failover = prepare
    srw.execute_failover('p1', 'planned')
    err = done(db, 'planned')['details']['100']['error']
    assert 'not loaded any more' in err
    assert arr.calls == ['prepare'], 'the unloaded provider was asked to promote'
    assert row(db, 100)['failed_over'] == '' and g.status == 'running'


def test_a_step_after_promote_keeps_the_mark_and_tells_an_admin(two):
    db, a, b, arr = two
    a.add(100, status='stopped')
    arr.refuse['ensure'] = 'pod is offline'
    srw.execute_failover('p1', 'emergency')
    ev = done(db, 'emergency')
    assert 'pod is offline' in ev['details']['100']['error']
    r = row(db, 100)
    assert r['failed_over'] == 'emergency' and r['fence_state'] in ('owed', 'fenced')
    assert any('pod is offline' in d for d in audit(db, 'site_recovery.external_incomplete'))


def test_a_promote_that_hangs_is_cut_off_and_the_guest_stays_failed_over(two, monkeypatch):
    db, a, b, arr = two
    a.add(100, status='stopped')
    monkeypatch.setattr(rp, 'STEP_TIMEOUT', 0.05)

    def promote(ctx, ref, mode):
        gevent.sleep(5)
        return {}

    arr.promote = promote
    srw.execute_failover('p1', 'emergency')
    ev = done(db, 'emergency', timeout=4)
    assert 'did not answer' in ev['details']['100']['error']
    assert row(db, 100)['failed_over'] == 'emergency'


def test_an_emergency_failover_fences_a_reachable_stopped_source_before_promote(two):
    db, a, b, arr = two
    g = a.add(100, status='stopped', onboot=1)
    fenced_at_promote = []

    def promote(ctx, ref, mode):
        fenced_at_promote.append((g.config.get('onboot'), sr_fence.TAG_FENCED in g.tags))
        arr.calls.append('promote:' + mode)
        return {}

    arr.promote = promote
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed'
    assert arr.calls == ['promote:emergency', 'ensure:emergency'], 'emergency asked for prepare'
    assert fenced_at_promote == [(0, True)], 'the source copy was not fenced before promote'
    assert row(db, 100)['fence_state'] == 'fenced'


def test_another_plans_guest_is_not_failed_over_by_an_external_plan(two):
    db, a, b, arr = two
    a.add(100, status='running')
    plan(db, [(100, 'qemu', '')], plan_id='p2', name='other plan')
    db.execute("UPDATE site_recovery_vms SET failed_over = 'planned', fence_state = 'gone' WHERE plan_id = 'p2'")
    srw.execute_failover('p1', 'planned')
    err = done(db, 'planned')['details']['100']['error']
    assert "'other plan' has this guest failed over" in err
    assert arr.calls == []


def test_a_failback_waits_for_the_source_copy_to_be_seen_fenced(two):
    db, a, b, arr = two
    a.add(100, status='running')
    srw.execute_failover('p1', 'planned')
    done(db, 'planned')
    arr.calls.clear()
    srw.execute_failover('p1', 'failback')
    err = done(db, 'failback')['details']['100']['error']
    assert 'fenced first' in err
    assert arr.calls == [] and b.guests[100].status == 'running'


def test_a_failback_releases_the_fence_at_home_and_leaves_the_dr_copy_detached(two):
    db, a, b, arr = two
    g = a.add(100, status='running', onboot=1)
    a.add_ha(100, state='started')
    srw.execute_failover('p1', 'planned')
    done(db, 'planned')
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced' and g.link_up() == []
    arr.calls.clear()
    srw.execute_failover('p1', 'failback')
    ev = done(db, 'failback')
    assert ev['status'] == 'completed', ev
    assert arr.calls == ['recovery_vmid=100', 'reprotect', 'ensure:failback']
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state'], r['source_restore']) == ('', '', '')
    # home: as it was before the fence, and running
    assert g.status == 'running' and g.config['onboot'] == 1 and g.link_up() == ['net0']
    assert sr_fence.TAG_FENCED not in g.tags and a.ha['vm:100']['state'] == 'started'
    # the provider's copy on the DR site: stopped, and nothing brings it back by itself
    dr = b.guests[100]
    assert dr.status == 'stopped' and dr.config['onboot'] == 0
    assert sr_fence.TAG_DETACHED in dr.tags and sr_fence.TAG_ACTIVE not in dr.tags
    b.boot()
    assert dr.status == 'stopped'
    assert any('is home' in d for d in audit(db, 'site_recovery.failback_guest'))


def test_the_failback_goes_by_the_vmid_the_provider_named(two):
    """The provider made the DR copy as 9100: that is the one the failback stops and asks
    about, not a guest 100 on the DR site that is somebody else's."""
    db, a, b, arr = two
    a.add(100, status='running')
    other = b.add(100, status='running')
    arr.at = 9100
    srw.execute_failover('p1', 'planned')
    assert done(db, 'planned')['status'] == 'completed'
    assert row(db, 100)['failed_over_vmid'] == 9100 and b.guests[9100].status == 'running'
    sr_fence.tick()
    srw.execute_failover('p1', 'failback')
    assert done(db, 'failback')['status'] == 'completed'
    assert 'recovery_vmid=9100' in arr.calls
    assert other.status == 'running', 'the failback stopped another guest on the DR site'
    assert b.guests[9100].status == 'stopped'


def _away_and_fenced(db, a, arr, **guest):
    g = a.add(100, status='running', onboot=1, **guest)
    srw.execute_failover('p1', 'planned')
    assert done(db, 'planned')['status'] == 'completed'
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced'
    arr.calls.clear()
    return g


def _dr_copy_as_container(b, arr):
    made = arr.ensure_target_vm

    def ensure(ctx, ref, mode):
        if mode == 'failback':
            return made(ctx, ref, mode)
        if ref['vmid'] not in b.guests:
            b.add(ref['vmid'], kind='lxc', status='stopped', onboot=1, nics=0)
        return {'vmid': ref['vmid'], 'vm_type': 'lxc'}

    arr.ensure_target_vm = ensure


def test_a_guest_the_provider_brings_home_under_another_vmid_stays_failed_over(two):
    """The plan row, the fence of the copy at home and the next failover go by 100: a
    failback that counted 200 as home left all three on the old copy."""
    db, a, b, arr = two
    g = _away_and_fenced(db, a, arr)
    a.add(200, status='stopped')
    made = arr.ensure_target_vm
    arr.ensure_target_vm = lambda ctx, ref, mode: {'vmid': 200} if mode == 'failback' else made(ctx, ref, mode)
    srw.execute_failover('p1', 'failback')
    err = done(db, 'failback')['details']['100']['error']
    assert 'not recorded home under another VMID' in err, err
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state']) == ('planned', 'fenced')
    assert g.status == 'stopped' and sr_fence.TAG_FENCED in g.tags and a.guests[200].status == 'stopped'


def test_a_dr_copy_that_cannot_be_detached_keeps_the_guest_failed_over(two):
    """Detaching it was best effort after the mark was gone: the copy kept onboot and its
    active tag with nothing left that held it."""
    db, a, b, arr = two
    g = _away_and_fenced(db, a, arr)
    b.refuse[('PUT', '/qemu/100/config')] = (500, 'config is locked (backup)')
    srw.execute_failover('p1', 'failback')
    err = done(db, 'failback')['details']['100']['error']
    assert 'could not be left detached' in err and 'locked' in err, err
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state']) == ('planned', 'fenced')
    assert g.status == 'stopped' and sr_fence.TAG_FENCED in g.tags, 'the copy at home was let go first'


def test_a_dr_copy_the_provider_made_as_a_container_is_stopped_and_detached_as_one(two):
    """The plan says qemu; the stop went to the qemu endpoint of a container and the failback
    gave up on a copy that kept running."""
    db, a, b, arr = two
    _dr_copy_as_container(b, arr)
    g = _away_and_fenced(db, a, arr)
    dr = b.guests[100]
    assert dr.kind == 'lxc' and dr.status == 'running'
    srw.execute_failover('p1', 'failback')
    ev = done(db, 'failback')
    assert ev['status'] == 'completed', ev
    assert dr.status == 'stopped' and dr.config['onboot'] == 0 and sr_fence.TAG_DETACHED in dr.tags
    assert g.status == 'running'


def test_a_planned_failover_cut_short_after_the_shutdown_starts_the_guest_again(two, monkeypatch):
    """The source was shut down before the mark went in: a restart there left it off, and
    nothing recorded that it ran."""
    db, a, b, arr = two
    g = a.add(100, status='running')

    class _Died(BaseException):
        pass

    real = srw._mark_guest

    def dies(vm, kind, *x, **k):
        if kind == 'planned':
            raise _Died()
        return real(vm, kind, *x, **k)

    monkeypatch.setattr(srw, '_mark_guest', dies)
    monkeypatch.setattr(srw.ha, 'is_active', lambda: True)
    with pytest.raises(_Died):
        srw.execute_failover('p1', 'planned')
    assert g.status == 'stopped' and row(db, 100)['sr_phase'] == 'failing_over'
    srw.recover_orphan_runs()
    sr_fence.tick()
    r = row(db, 100)
    assert g.status == 'running' and (r['failed_over'], r['sr_phase']) == ('', '')
    assert arr.calls == [] and audit(db, 'site_recovery.failover_undone')


@pytest.mark.parametrize('kind', ['qemu', 'lxc'])
def test_a_failback_cut_short_before_reprotect_starts_the_dr_copy_again(two, monkeypatch, kind):
    """The DR copy was shut down before reprotect was asked: a restart there left the guest
    off on both sites. A container copy of a qemu plan guest is started as what it is."""
    db, a, b, arr = two
    if kind == 'lxc':
        _dr_copy_as_container(b, arr)
    _away_and_fenced(db, a, arr)
    dr = b.guests[100]
    assert dr.kind == kind

    class _Died(BaseException):
        pass

    def lease(what):
        if what.startswith('reprotect'):
            raise _Died()
        return True

    monkeypatch.setattr(srw, '_holds_lease', lease)
    monkeypatch.setattr(srw.ha, 'is_active', lambda: True)
    with pytest.raises(_Died):
        srw.execute_failover('p1', 'failback')
    assert dr.status == 'stopped' and row(db, 100)['sr_phase'] == 'failing_back'
    srw.recover_orphan_runs()
    sr_fence.tick()
    r = row(db, 100)
    assert dr.status == 'running' and (r['failed_over'], r['sr_phase']) == ('planned', '')
    assert 'reprotect' not in arr.calls


def test_a_discard_deletes_no_source_copy_beside_a_dr_guest_its_provider_never_started(two):
    """An external failover marks the guest with its own VMID before the provider names the
    copy; promote failed, and a stranger's 100 on the DR site passed for that copy."""
    db, a, b, arr = two
    g = a.add(100, status='stopped')
    b.add(100, status='running', name='somebody-else')
    db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_vmid = 100, "
               "target_started = 0, fence_state = 'fenced'")
    srw.execute_discard('p1', [100], 'delete', 'root')
    ev = done(db, 'discard')
    assert 'never started a copy' in ev['details']['100']['error'], ev
    assert 100 in a.guests and g.status == 'stopped' and row(db, 100)['failed_over'] == 'emergency'


@pytest.mark.parametrize('edit', [
    "UPDATE site_recovery_plans SET provider_id = 'other'",
    "UPDATE site_recovery_vms SET provider_ref = '{\"volume\":\"pod2::vol9\"}'",
    "INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name, vm_type, boot_group, boot_delay) "
    "VALUES ('p1-101', 'p1', 101, 'guest101', 'qemu', 0, 0)",
])
def test_the_heartbeat_does_not_fail_over_a_plan_edited_while_its_provider_was_asked(two, monkeypatch, edit):
    """The provider's readiness covers the plan the pass read: an edit while it was asked
    made one provider's yes start another binding's failover."""
    db, a, b, arr = two
    a.add(100, status='stopped')
    db.execute("UPDATE site_recovery_plans SET auto_failover = 1, failover_timeout = 0")
    monkeypatch.setattr(srw, '_last_fail_times', {})
    monkeypatch.setattr(srw, '_cooldowns', {})
    asked = []

    def readiness(ctx, vms):
        if not asked:
            db.execute(edit)
        asked.append(len(vms))
        return []

    arr.readiness_check = readiness
    a.go_dark()
    srw._heartbeat_check()
    srw._heartbeat_check()
    assert asked, 'the provider was not asked'
    assert db.query_one("SELECT status FROM site_recovery_plans WHERE id = 'p1'")['status'] == 'ready'
    for _ in range(200):
        if not srw.run_alive('p1'):
            break
        gevent.sleep(0.02)
    assert not db.query("SELECT id FROM site_recovery_events WHERE event_type = 'emergency'")
    assert arr.calls == [] and row(db, 100)['failed_over'] == ''


# --- the test failover and its cleanup ----------------------------------------------------------

class _TestMgr:
    is_connected = True

    def __init__(self):
        self.started = []

    def vm_action(self, node, vmid, vm_type, action):
        self.started.append((vmid, vm_type))
        return {'success': True}


def _plan_ext(**kw):
    p = {'id': 'p', 'name': 'prod', 'source_cluster': 'a', 'target_cluster': 'b', 'network_mappings': {},
         'storage_mappings': {}, 'provider_id': 'pure', 'replication_provider': 'external'}
    p.update(kw)
    return p


def _vm():
    return {'id': 'row', 'vmid': 107, 'vm_type': 'qemu', 'vm_name': 'db', 'provider_ref': ''}


def test_a_test_guest_whose_isolation_failed_is_not_started_and_its_handle_is_kept(monkeypatch):
    class Provider:
        def test_prepare(self, ctx, ref):
            return {'test_vmid': 90107, 'node': 'pve1', 'vm_type': 'qemu', 'name': 'SR-TEST-db', 'vol': 'v1'}

    monkeypatch.setattr(srw, '_disconnect_test_nics', lambda *a, **k: {'ok': False, 'error': 'config unreadable'})
    mgr = _TestMgr()
    outcome, handle = srw._external_test_guest(Provider(), _plan_ext(test_disconnect_nics=True), mgr, _vm())
    assert outcome['success'] is False and 'isolation failed' in outcome['error']
    assert mgr.started == [] and handle['vol'] == 'v1'


def test_a_container_test_guest_says_it_is_on_the_live_network():
    """As on the native path: link_down has no counterpart for a container, the test CT
    starts and the result says so."""
    class Provider:
        def test_prepare(self, ctx, ref):
            return {'test_vmid': 90107, 'node': 'pve1', 'vm_type': 'lxc', 'name': 'SR-TEST-web'}

    mgr = _TestMgr()
    outcome, handle = srw._external_test_guest(Provider(), _plan_ext(test_disconnect_nics=True), mgr, _vm())
    assert outcome['success'] is True and mgr.started == [(90107, 'lxc')]
    assert 'live network' in outcome['warning']
    assert handle['test_vmid'] == 90107


def test_a_test_guest_without_its_name_is_not_started_and_its_handle_is_kept():
    """The cleanup deletes a test guest by its SR-TEST- name only: one started without it
    would run on, and its provider copy go from under it."""
    class Provider:
        def test_prepare(self, ctx, ref):
            return {'test_vmid': 90107, 'node': 'pve1', 'vm_type': 'qemu', 'vol': 'v1'}

    mgr = _TestMgr()
    outcome, handle = srw._external_test_guest(Provider(), _plan_ext(), mgr, _vm())
    assert outcome['success'] is False and 'SR-TEST-' in outcome['error']
    assert mgr.started == [] and handle['vol'] == 'v1' and outcome['test_vmid'] == 90107


@pytest.mark.parametrize('isolate', [True, False])
def test_a_test_vmid_that_is_no_number_fails_that_guest_only(isolate):
    class Provider:
        def test_prepare(self, ctx, ref):
            return {'test_vmid': 'vol-107', 'node': 'pve1', 'vm_type': 'qemu', 'name': 'SR-TEST-db'}

    mgr = _TestMgr()
    outcome, handle = srw._external_test_guest(Provider(), _plan_ext(test_disconnect_nics=isolate), mgr, _vm())
    assert outcome['success'] is False and 'did not return a test guest' in outcome['error']
    assert mgr.started == [] and handle['test_vmid'] == 'vol-107'


def test_what_a_test_made_is_on_its_event_before_the_next_guest(two):
    """A restart in the middle of a test took the provider handles it kept in memory, and
    with them the only record of the copies."""
    db, a, b, arr = two
    db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name, vm_type, boot_group, boot_delay) "
               "VALUES ('p1-101', 'p1', 101, 'guest101', 'qemu', 0, 0)")
    seen = []

    def test_prepare(ctx, ref):
        ev = db.query_one("SELECT details FROM site_recovery_events WHERE plan_id = 'p1' AND event_type = 'test'")
        seen.append(json.loads(ev['details'] or '{}').get('provider_handles'))
        b.add(90000 + ref['vmid'], status='stopped', name=f"SR-TEST-guest{ref['vmid']}")
        return {'test_vmid': 90000 + ref['vmid'], 'node': 'n1', 'name': f"SR-TEST-guest{ref['vmid']}",
                'vol': f"snap{ref['vmid']}"}

    arr.test_prepare = test_prepare
    srw.execute_test_failover('p1')
    done(db, 'test')
    assert seen[0] is None and seen[1] == [{'test_vmid': 90100, 'node': 'n1', 'name': 'SR-TEST-guest100',
                                            'vol': 'snap100'}], seen


def test_a_restart_keeps_what_a_test_made_for_its_cleanup(two, monkeypatch):
    db, a, b, arr = two
    monkeypatch.setattr(srw.ha, 'is_active', lambda: True)
    db.execute("INSERT INTO site_recovery_events (id, plan_id, event_type, status, started_at, details) "
               "VALUES ('e1', 'p1', 'test', 'running', '2026-12-20T10:00:00', ?)",
               (json.dumps({'test_vmids': [{'vmid': 90100, 'vm_type': 'qemu'}], 'provider_id': 'pure',
                            'provider_handles': [{'test_vmid': 90100, 'vol': 'snap100'}]}),))
    srw.recover_orphan_runs()
    left = _details(db, 'e1')
    assert left['reason'] == 'pegaprox_restart'
    assert left['provider_handles'] == [{'test_vmid': 90100, 'vol': 'snap100'}]
    assert left['test_vmids'] == [{'vmid': 90100, 'vm_type': 'qemu'}] and left['provider_id'] == 'pure'


def test_a_test_failover_passes_over_a_failed_over_guest(two):
    db, a, b, arr = two
    a.add(100, status='running')
    db.execute("UPDATE site_recovery_vms SET failed_over = 'planned', fence_state = 'owed'")
    prepared = []
    arr.test_prepare = lambda ctx, ref: prepared.append(ref['vmid']) or {'error': 'should not be asked'}
    srw.execute_test_failover('p1')
    ev = done(db, 'test')
    assert ev['details']['results']['100']['skipped'] is True
    assert prepared == [], 'a test copy of a guest that runs on the DR site was asked for'


def _test_event(db, ev_id, at, details):
    db.execute("INSERT INTO site_recovery_events (id, plan_id, event_type, status, started_at, details) "
               "VALUES (?, 'p1', 'test', 'completed', ?, ?)", (ev_id, at, json.dumps(details)))


def _details(db, ev_id):
    return json.loads(db.query_one('SELECT details FROM site_recovery_events WHERE id = ?', (ev_id,))['details'])


def test_a_provider_copy_waits_while_its_test_guest_is_still_there(two):
    db, a, b, arr = two
    cleaned = []
    arr.test_cleanup = lambda handle: cleaned.append(handle['test_vmid']) or {}
    b.add(90100, status='stopped', name='SR-TEST-guest100')
    b.add(90101, status='stopped', name='SR-TEST-guest101')

    def delete_vm(node, vmid, vm_type, purge=True):
        if vmid == 90100:
            return {'success': False, 'error': 'locked'}
        b.guests.pop(vmid)
        return {'success': True}

    b.delete_vm = delete_vm
    _test_event(db, 'e1', '2026-12-20T10:00:00', {
        'test_vmids': [{'vmid': 90100, 'vm_type': 'qemu'}, {'vmid': 90101, 'vm_type': 'qemu'}],
        'provider_id': 'pure', 'provider_handles': [{'test_vmid': 90100}, {'test_vmid': 90101}]})
    srw.cleanup_test('p1')
    assert cleaned == [90101], 'the copy under a test guest that is still there was released'
    left = _details(db, 'e1')
    assert left['provider_handles'] == [{'test_vmid': 90100}] and 90100 in b.guests


def test_a_test_guest_renamed_since_keeps_its_provider_copy(two):
    """Under another name it is not removed, so whether its copy is still under it cannot be
    told: neither goes, on this cleanup or the next."""
    db, a, b, arr = two
    cleaned = []
    arr.test_cleanup = lambda handle: cleaned.append(handle['test_vmid']) or {}
    b.add(90100, status='running', name='db-copy-kept')
    _test_event(db, 'e1', '2026-12-20T10:00:00', {
        'test_vmids': [{'vmid': 90100, 'vm_type': 'qemu'}], 'provider_id': 'pure',
        'provider_handles': [{'test_vmid': 90100}]})
    srw.cleanup_test('p1')
    srw.cleanup_test('p1')
    assert cleaned == [], 'the copy under a guest that runs on was released'
    left = _details(db, 'e1')
    assert left['provider_handles'] == [{'test_vmid': 90100}]
    assert left['test_vmids'] == [{'vmid': 90100, 'vm_type': 'qemu'}] and b.guests[90100].status == 'running'
    assert audit(db, 'site_recovery.test_cleanup_incomplete')


def test_an_old_copy_is_reached_behind_any_number_of_cleaned_tests(two):
    """Cleaned events kept provider_handles: [] and filled the window of 20 the older
    events were read in, so the copy of the 22nd test back was never asked for again."""
    db, a, b, arr = two
    cleaned = []
    arr.test_cleanup = lambda handle: cleaned.append(handle['vol']) or {}
    _test_event(db, 'e00', '2026-12-01T10:00:00', {
        'test_vmids': [], 'provider_id': 'pure', 'provider_handles': [{'vol': 'oldest'}]})
    for i in range(1, 23):
        _test_event(db, f'e{i:02d}', f'2026-12-{1 + i:02d}T10:00:00', {
            'test_vmids': [], 'provider_id': 'pure', 'provider_handles': []})
    srw.cleanup_test('p1')
    assert cleaned == ['oldest']
    assert 'provider_handles' not in _details(db, 'e00')
    assert audit(db, 'site_recovery.test_cleanup_complete')


def test_the_copies_of_an_earlier_test_are_cleaned_up_too(two):
    db, a, b, arr = two
    cleaned = []
    arr.test_cleanup = lambda handle: cleaned.append(handle['vol']) or {}
    _test_event(db, 'e1', '2026-12-20T10:00:00', {
        'test_vmids': [], 'provider_id': 'pure', 'provider_handles': [{'vol': 'first'}]})
    _test_event(db, 'e2', '2026-12-20T11:00:00', {
        'test_vmids': [], 'provider_id': 'pure', 'provider_handles': [{'vol': 'second'}]})
    srw.cleanup_test('p1')
    assert sorted(cleaned) == ['first', 'second']
    # nothing left, so neither is read by the next cleanup
    assert 'provider_handles' not in _details(db, 'e1') and 'provider_handles' not in _details(db, 'e2')


def test_test_copies_go_back_to_the_provider_that_made_them(two):
    db, a, b, arr = two
    asked = []
    arr.test_cleanup = lambda handle: asked.append(handle) or {}
    db.execute("UPDATE site_recovery_plans SET provider_id = 'other'")
    _test_event(db, 'e1', '2026-12-20T10:00:00', {
        'test_vmids': [], 'provider_id': 'pure', 'provider_handles': [{'vol': 'v'}]})
    srw.cleanup_test('p1')
    assert asked == [{'vol': 'v'}]
    unregister_replication_provider('pure')
    _test_event(db, 'e2', '2026-12-20T11:00:00', {
        'test_vmids': [], 'provider_id': 'pure', 'provider_handles': [{'vol': 'w'}]})
    srw.cleanup_test('p1')
    assert _details(db, 'e2')['provider_handles'] == [{'vol': 'w'}]
    assert audit(db, 'site_recovery.test_cleanup_incomplete')


# --- the routes -------------------------------------------------------------------------------

@pytest.fixture
def routes(api, seed, monkeypatch):
    a, b, clock = pair(monkeypatch)
    arr = Array(a, b)
    register_replication_provider(arr)
    db = seed.db
    plan(db, [(100, 'qemu', '')])
    db.execute("UPDATE site_recovery_plans SET replication_provider = 'external', provider_id = 'pure'")
    admin = api.as_user(seed.user('root', role='admin'))
    return db, a, b, arr, admin


def test_only_an_admin_writes_provider_ref(routes, api, seed):
    db, a, b, arr, admin = routes
    a.add(101, status='stopped')
    a.add(102, status='stopped')
    op = api.as_user(seed.user('drop', role='user',
                               permissions=['site_recovery.manage', 'site_recovery.view', 'vm.view']))
    ref = {'volume': 'pod1::vol101', 'config': {'args': '-device foo'}}
    r = op.post('/api/site-recovery/plans/p1/vms', json={'vmid': 101, 'provider_ref': ref})
    assert r.status_code == 403 and 'Only an admin sets provider_ref' in r.get_json()['error'], r.get_json()
    r = op.put('/api/site-recovery/plans/p1/vms/p1-100', json={'provider_ref': ref})
    assert r.status_code == 403 and 'Only an admin sets provider_ref' in r.get_json()['error'], r.get_json()
    assert row(db, 100)['provider_ref'] == ''
    # the same operator adds a guest without one, and an admin sets it
    assert op.post('/api/site-recovery/plans/p1/vms', json={'vmid': 102}).status_code == 201
    r = admin.put('/api/site-recovery/plans/p1/vms/p1-100', json={'provider_ref': {'volume': 'pod1::vol100'}})
    assert r.status_code == 200, r.get_json()
    assert 'vol100' in row(db, 100)['provider_ref']


def test_the_replication_of_a_plan_is_not_switched_while_a_guest_is_failed_over(routes):
    db, a, b, arr, admin = routes
    db.execute("UPDATE site_recovery_vms SET failed_over = 'planned', fence_state = 'owed'")
    r = admin.put('/api/site-recovery/plans/p1', json={'replication_provider': 'native'})
    assert r.status_code == 409 and 'failed over' in r.get_json()['error']
    r = admin.put('/api/site-recovery/plans/p1', json={'provider_id': 'other'})
    assert r.status_code == 409
    # a field of its own still goes
    assert admin.put('/api/site-recovery/plans/p1', json={'name': 'DR plan 2'}).status_code == 200
    db.execute("UPDATE site_recovery_vms SET failed_over = '', fence_state = ''")
    r = admin.put('/api/site-recovery/plans/p1', json={'replication_provider': 'native'})
    assert r.status_code == 200, r.get_json()
    assert any('replication native' in d for d in audit(db, 'site_recovery.plan_updated'))


def test_provider_ref_is_not_changed_while_its_guest_is_failed_over(routes):
    """The failback asks the provider about the reference: a new one there reached the
    reprotect of storage the old one was promoted by."""
    db, a, b, arr, admin = routes
    db.execute("UPDATE site_recovery_vms SET provider_ref = '{\"volume\":\"pod1::vol100\"}', "
               "failed_over = 'planned', fence_state = 'owed'")
    r = admin.put('/api/site-recovery/plans/p1/vms/p1-100', json={'provider_ref': {'volume': 'pod1::vol200'}})
    assert r.status_code == 409 and 'failed over' in r.get_json()['error'], r.get_json()
    assert 'vol100' in row(db, 100)['provider_ref']
    # the same reference and the guest's other fields still go
    r = admin.put('/api/site-recovery/plans/p1/vms/p1-100', json={'provider_ref': {'volume': 'pod1::vol100'},
                                                                  'notes': 'array fa1'})
    assert r.status_code == 200, r.get_json()
    db.execute("UPDATE site_recovery_vms SET failed_over = '', fence_state = ''")
    db.execute("UPDATE site_recovery_plans SET status = 'running'")
    r = admin.put('/api/site-recovery/plans/p1/vms/p1-100', json={'provider_ref': {'volume': 'pod1::vol200'}})
    assert r.status_code == 409, r.get_json()
    db.execute("UPDATE site_recovery_plans SET status = 'ready'")
    r = admin.put('/api/site-recovery/plans/p1/vms/p1-100', json={'provider_ref': {'volume': 'pod1::vol200'}})
    assert r.status_code == 200 and 'vol200' in row(db, 100)['provider_ref']


def test_a_run_admitted_after_the_check_keeps_the_provider_it_was_admitted_with(routes, monkeypatch):
    """The refusal read the plan before a run claimed it; the write went through behind
    the claim."""
    import pegaprox.api.site_recovery as sr

    db, a, b, arr, admin = routes
    real = sr._provider_switch_refusal

    def claimed_meanwhile(plan):
        refused = real(plan)
        db.execute("UPDATE site_recovery_plans SET status = 'running'")
        return refused

    monkeypatch.setattr(sr, '_provider_switch_refusal', claimed_meanwhile)
    r = admin.put('/api/site-recovery/plans/p1', json={'replication_provider': 'native'})
    assert r.status_code == 409, r.get_json()
    got = db.query_one("SELECT replication_provider, provider_id FROM site_recovery_plans WHERE id = 'p1'")
    assert (got['replication_provider'], got['provider_id']) == ('external', 'pure')


def test_an_external_failback_asks_for_vm_config_on_both_copies(routes, api, seed):
    """It deletes nothing: it undoes the fence at home and detaches the DR copy, config
    writes on each. vm.delete on the copies at home was all it asked."""
    db, a, b, arr, admin = routes
    a.add(100, status='stopped')
    b.add(100, status='running')
    db.execute("UPDATE site_recovery_vms SET failed_over = 'planned', fence_state = 'fenced', "
               "failed_over_vmid = 100, target_started = 1")
    base = ['site_recovery.failover', 'site_recovery.view', 'vm.view', 'vm.start', 'vm.stop', 'vm.delete']
    op = api.as_user(seed.user('drop', role='user', permissions=base, denied=['vm.config']))
    r = op.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan'})
    assert r.status_code == 403 and 'vm.config' in r.get_json()['error'], r.get_json()
    assert row(db, 100)['failed_over'] == 'planned' and srw.run_alive('p1') is None


def test_a_plan_whose_test_copies_are_not_cleaned_up_is_not_deleted_with_them(routes):
    """The handles are on its test events, which go with the plan: nothing could clean the
    copies up after."""
    db, a, b, arr, admin = routes
    _test_event(db, 'e1', '2026-12-20T10:00:00', {
        'test_vmids': [], 'provider_id': 'pure', 'provider_handles': [{'vol': 'v'}]})
    r = admin.delete('/api/site-recovery/plans/p1')
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_TEST_COPIES_LEFT', r.get_json()
    assert db.query_one("SELECT id FROM site_recovery_plans WHERE id = 'p1'")
    r = admin.delete('/api/site-recovery/plans/p1?force=1')
    assert r.status_code == 200, r.get_json()
    assert any('1 test copies' in d for d in audit(db, 'site_recovery.plan_deleted'))


def test_the_events_route_does_not_hand_out_provider_handles(routes):
    db, a, b, arr, admin = routes
    _test_event(db, 'e1', '2026-12-20T10:00:00', {
        'test_vmids': [], 'provider_id': 'pure', 'provider_handles': [{'vol': 'v', 'array': 'fa1'}]})
    r = admin.get('/api/site-recovery/plans/p1/events')
    assert r.status_code == 200
    details = r.get_json()[0]['details']
    assert details['provider_handles'] == 1 and 'fa1' not in r.get_data(as_text=True)


def test_an_external_failover_is_not_undone_behind_its_provider(routes):
    db, a, b, arr, admin = routes
    db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', fence_state = 'owed'")
    r = admin.post('/api/site-recovery/plans/p1/authority',
                   json={'vmids': [100], 'side': 'source', 'confirm': 'DR plan'})
    assert r.status_code == 409 and r.get_json().get('code') == 'SR_EXTERNAL_UNDO', r.get_json()
    assert row(db, 100)['failed_over'] == 'emergency'


def test_a_readiness_check_is_audited_with_what_the_provider_said(routes):
    db, a, b, arr, admin = routes
    a.add(100, status='running')
    arr.readiness_check = lambda ctx, vms: [{'msg': 'pod not in sync'}]
    r = admin.post('/api/site-recovery/plans/p1/readiness')
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body['status'] == 'failed'
    assert {'severity': 'error', 'msg': 'pod not in sync'} in body['issues']
    assert any("'DR plan': failed" in d for d in audit(db, 'site_recovery.readiness_check'))


def test_the_plan_detail_shows_what_the_provider_says_and_not_an_old_job(routes):
    db, a, b, arr, admin = routes
    db.execute("UPDATE site_recovery_vms SET replication_job_id = 'old-native-job'")
    r = admin.get('/api/site-recovery/plans/p1')
    assert r.status_code == 200, r.get_json()
    vm = r.get_json()['vms'][0]
    assert (vm['replication_status'], vm['rpo_seconds']) == ('replicating', 30)
    unregister_replication_provider('pure')
    vm = admin.get('/api/site-recovery/plans/p1').get_json()['vms'][0]
    assert vm['replication_status'] == 'unavailable' and 'not loaded' in vm['replication_error']


# --- the DR drill -----------------------------------------------------------------------------

@pytest.mark.parametrize('status,check,line', [
    ({'state': 'replicating', 'rpo_seconds': 120}, 'pass', 'last synced 2 min ago, fresh'),
    ({'state': 'replicating', 'rpo_seconds': 9000}, 'fail', '(>2× RPO)'),
    ({'state': 'replicating'}, 'warn', 'reports no sync age'),
    (None, 'warn', 'gave no status'),
])
def test_a_drill_asks_the_provider_how_fresh_its_copy_is(db, status, check, line):
    """A job link the plan kept from when it was native says nothing about it, and an
    unloaded provider is no pass."""
    import pegaprox.api.dr_drill as drill

    class Provider:
        provider_id = 'pure'

        def get_status(self, ref):
            return status

    if status is not None:
        register_replication_provider(Provider())
    db.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster, "
               "replication_provider, provider_id) VALUES ('p1', 'g1', 'Plan p1', 'cluster_1', 'cluster_2', "
               "'external', 'pure')")
    db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name, boot_group, replication_job_id) "
               "VALUES ('p1-100', 'p1', 100, 'vm100', 0, 'old-native-job')")
    db.execute("INSERT INTO dr_drills (id, plan_id, plan_name, started_at, status, started_by) "
               "VALUES ('d1', 'p1', 'Plan p1', datetime('now'), 'running', 'root')")
    drill._execute_drill('d1')
    got = db.query_one("SELECT status, detail FROM dr_drill_checks WHERE drill_id = 'd1' "
                       "AND name = 'freshness_per_vm'")
    assert got['status'] == check, got['detail']
    assert line in got['detail'] and 'not found' not in got['detail']
