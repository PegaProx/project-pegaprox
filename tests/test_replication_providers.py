"""External replication: a plan whose replication_provider is 'external' hands its
failover to a plugin's provider (#680). Native plans do not resolve one.

A provider is plugin code: it belongs to the load that registered it, and every call to it
is cut off.
"""
import gevent
import pytest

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


# --- the failover as the plan carries it -------------------------------------------------------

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


class _Mgr:
    is_connected = True


def _guest():
    return {
        'id': 'p', 'name': 'prod', 'source_cluster': 'a', 'target_cluster': 'b',
        'network_mappings': {}, 'storage_mappings': {}, 'provider_id': 'pure',
    }


def _vm():
    return {'id': 'row', 'vmid': 107, 'vm_type': 'qemu', 'vm_name': 'db', 'provider_ref': ''}


def test_a_prepare_error_does_not_promote_or_start(monkeypatch):
    from pegaprox.background import site_recovery as sr

    class Provider:
        def prepare_failover(self, ctx, ref, mode):
            return {'error': 'link down'}

        def promote(self, ctx, ref, mode):
            raise AssertionError('promote ran after prepare failed')

        def ensure_target_vm(self, ctx, ref, mode):
            raise AssertionError('ensure ran after prepare failed')

    started = []
    monkeypatch.setattr(sr, '_stop_guest_for_recovery', lambda *args, **kwargs: (True, ''))
    monkeypatch.setattr(sr, '_start_replicated_vm', lambda *args, **kwargs: started.append(args) or (True, ''))
    ok, err, moved, started_vmid = sr._external_failover_guest(
        Provider(), _guest(), 'planned', _Mgr(), _Mgr(), 'a', 'b', _vm(), {}, {})
    assert ok is False
    assert err == 'link down'
    assert moved is False
    assert started_vmid is None
    assert started == []


def test_emergency_promotes_without_prepare_and_failback_reprotects(monkeypatch):
    from pegaprox.background import site_recovery as sr

    calls = []

    class Provider:
        def prepare_failover(self, ctx, ref, mode):
            calls.append('prepare')

        def promote(self, ctx, ref, mode):
            calls.append('promote:' + mode)
            return {}

        def reprotect_or_failback(self, ctx, ref):
            calls.append('reprotect')
            return {}

        def ensure_target_vm(self, ctx, ref, mode):
            calls.append('ensure:' + mode)
            return {'vmid': 107, 'vm_type': 'qemu'}

    monkeypatch.setattr(sr, '_stop_guest_for_recovery', lambda *args, **kwargs: (True, ''))
    monkeypatch.setattr(sr, '_start_replicated_vm', lambda *args, **kwargs: (True, ''))
    ok, err, moved, started_vmid = sr._external_failover_guest(
        Provider(), _guest(), 'emergency', _Mgr(), _Mgr(), 'a', 'b', _vm(), {}, {})
    assert ok is True and err == ''
    assert moved is True and started_vmid == 107
    assert calls == ['promote:emergency', 'ensure:emergency']

    calls.clear()
    ok, err, moved, started_vmid = sr._external_failover_guest(
        Provider(), _guest(), 'failback', _Mgr(), _Mgr(), 'b', 'a', _vm(), {}, {})
    assert ok is True and err == ''
    assert moved is True and started_vmid == 107
    assert calls == ['reprotect', 'ensure:failback']


def test_a_missing_target_id_does_not_start_the_source_guest(monkeypatch):
    from pegaprox.background import site_recovery as sr

    class Provider:
        def promote(self, ctx, ref, mode):
            return {}

        def ensure_target_vm(self, ctx, ref, mode):
            return {}

    started = []
    monkeypatch.setattr(sr, '_start_replicated_vm', lambda *args, **kwargs: started.append(args) or (True, ''))
    ok, err, moved, started_vmid = sr._external_failover_guest(
        Provider(), _guest(), 'emergency', _Mgr(), _Mgr(), 'a', 'b', _vm(), {}, {})
    assert ok is False
    assert 'name the guest' in err
    assert moved is True
    assert started == []
    assert started_vmid is None


def test_an_unknown_power_state_is_not_treated_as_stopped():
    from pegaprox.background.site_recovery import _stop_guest_for_recovery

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

    ok, err = _stop_guest_for_recovery(Mgr(), 107, 'qemu')
    assert ok is False
    assert 'unknown' in err


def test_a_provider_error_is_one_readiness_issue():
    from pegaprox.background.site_recovery import _readiness_issues

    assert _readiness_issues({'error': 'pod is stretched'}) == [
        {'severity': 'error', 'msg': 'pod is stretched'}]
    assert _readiness_issues([{'severity': 'warning', 'msg': 'lag'}])[0]['msg'] == 'lag'


def test_a_test_guest_of_the_wrong_type_is_not_started(monkeypatch):
    from pegaprox.background import site_recovery as sr

    class Provider:
        def test_prepare(self, ctx, ref):
            return {'test_vmid': 90107, 'node': 'pve1', 'vm_type': 'lxc', 'name': 'SR-TEST-web'}

    started = []
    monkeypatch.setattr(sr, '_disconnect_test_nics', lambda *a, **k: {'ok': True})

    class Mgr:
        is_connected = True

        def vm_action(self, node, vmid, vm_type, action):
            started.append(vm_type)
            return {'success': True}

    plan = _guest()
    plan['test_disconnect_nics'] = True
    outcome, handle = sr._external_test_guest(Provider(), plan, Mgr(), _vm())
    assert outcome['success'] is True
    assert started == ['lxc']
    assert handle['test_vmid'] == 90107


def test_a_provider_id_that_is_not_text_is_rejected():
    import pegaprox.api.site_recovery as sr

    err, _kind, _provider_id = sr._provider_choice('external', 123)
    assert err and 'string' in err
    err, kind, provider_id = sr._provider_choice('native', None)
    assert err is None and kind == 'native' and provider_id == ''


def test_a_test_handle_keeps_only_what_json_can_store():
    from pegaprox.background.site_recovery import _json_handle

    stored = _json_handle({'test_vmid': 90107, 'node': 'pve1', 'client': object()})
    assert stored == {'test_vmid': 90107, 'node': 'pve1'}
    assert _json_handle(None) is None
