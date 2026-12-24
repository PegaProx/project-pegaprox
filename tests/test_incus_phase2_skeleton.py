"""The frame of Incus phase 2, before its parts are built: the mixins of the writes, images,
catalogue, snapshots, storage, networks, console, events and scheduled actions are bases of
IncusManager and none hides a name of another; the images step runs with the others; start
and stop call the events hooks a mixin defines and survive one that fails; the new
blueprints are registered; every write gets a Caller or is refused; and the terminal relay
refuses what it does not know (S6 built it).

MK Dec 2026 (#542)
"""
import dataclasses
import importlib
import json
import logging

import pytest

from _incus_fake import IncusFake
from _incus_env import trusted_identity
from pegaprox.core import incus as incus_mod
from pegaprox.core import incus_policy as pol
from pegaprox.core.incus import IncusCore, IncusManager
from pegaprox.models.tasks import PegaProxConfig
from pegaprox.utils import rbac

CID = 'inc0p2sk'

PHASE2_MIXINS = (
    ('pegaprox.core.incus_config', 'IncusConfigMixin'),
    ('pegaprox.core.incus_lifecycle', 'IncusLifecycleMixin'),
    ('pegaprox.core.incus_images', 'IncusImagesMixin'),
    ('pegaprox.core.incus_catalog', 'IncusCatalogMixin'),
    ('pegaprox.core.incus_snapshots', 'IncusSnapshotsMixin'),
    ('pegaprox.core.incus_storage', 'IncusStorageMixin'),
    ('pegaprox.core.incus_network', 'IncusNetworkMixin'),
    ('pegaprox.core.incus_console', 'IncusConsoleMixin'),
    ('pegaprox.core.incus_events', 'IncusEventsMixin'),
    ('pegaprox.core.incus_schedule', 'IncusScheduleMixin'),
)


@pytest.fixture
def fake():
    f = IncusFake().start()
    yield f
    f.stop()


def _mgr(fake, cls=IncusManager, **cfg):
    config = PegaProxConfig(dict({'name': 'lab', 'host': fake.host, 'api_port': fake.port,
                                  'user': 'pegaprox', 'cluster_type': 'incus'}, **cfg))
    return cls(CID, config, identity=trusted_identity(fake))


# -- the bases ---------------------------------------------------------------------------

def _shared_names(bases):
    """{name: [classes]} of the names more than one of `bases` defines itself."""
    seen = {}
    for base in bases:
        for name in vars(base):
            if not (name.startswith('__') and name.endswith('__')):
                seen.setdefault(name, []).append(base.__name__)
    return {n: where for n, where in seen.items() if len(where) > 1}


def test_every_phase2_mixin_is_a_base_of_the_manager():
    bases = IncusManager.__bases__
    for module, name in PHASE2_MIXINS:
        cls = getattr(importlib.import_module(module), name)
        assert cls in bases, name
    # the read path first, IncusCore last: what a mixin defines comes before the core
    assert bases[-1] is IncusCore
    assert [b.__name__ for b in bases[:4]] == ['IncusNodesMixin', 'IncusGuestsMixin', 'IncusTasksMixin',
                                               'IncusMetricsMixin']


def test_no_base_hides_a_name_of_another():
    """Builders fill the mixins side by side: one that defines a name another one has would
    win or lose by its place in the bases, silently."""
    assert _shared_names(IncusManager.__bases__) == {}

    # counterproof: a name planted twice is seen
    planted = type('IncusPlantedMixin', (), {'get_vm_config': lambda self: None})
    assert _shared_names(IncusManager.__bases__ + (planted,)) == {
        'get_vm_config': ['IncusGuestsMixin', 'IncusPlantedMixin']}


# -- the images step ---------------------------------------------------------------------

class _Steps(IncusManager):
    """Every refresh step notes its run, none asks the cluster."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.ran = []


for _step, _every in IncusManager.REFRESH_STEPS:
    setattr(_Steps, f'_refresh_{_step}', lambda self, client, _s=_step: self.ran.append(_s))


def test_the_images_step_runs_after_storage_and_before_the_operations_every_60_s(fake, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(incus_mod.time, 'monotonic', lambda: clock[0])
    mgr = _mgr(fake, cls=_Steps)
    assert mgr.connect(), mgr.connection_error
    try:
        assert mgr.refresh_cache(force=True)
        assert 'images' in mgr.ran, mgr.ran
        assert mgr.ran.index('storage') < mgr.ran.index('images') < mgr.ran.index('operations')
        assert mgr.step_interval('images') == 60
        mgr.ran.clear()
        clock[0] += 59
        assert mgr.refresh_cache() and 'images' not in mgr.ran
        mgr.ran.clear()
        clock[0] += 2
        assert mgr.refresh_cache() and 'images' in mgr.ran
        mgr.ran.clear()
        mgr.invalidate('images')
        assert mgr.refresh_cache() and mgr.ran == ['images']
    finally:
        mgr.stop()
    # its part of the cache is there from the start, empty; unread is told by _step_ok
    assert IncusCore._empty_cache()['images'] == []


class _NoImages(IncusManager):
    # MK Dec 2026 - incus_images has the step since phase 2: a manager without it skips it
    _refresh_images = None


def test_the_images_step_of_the_bare_manager_is_skipped_until_a_mixin_has_one(fake):
    mgr = _mgr(fake, cls=_NoImages)
    assert getattr(mgr, '_refresh_images') is None
    assert mgr.connect(), mgr.connection_error
    try:
        assert mgr.refresh_cache(force=True)
        assert 'images' not in mgr._step_ok and 'images' not in mgr._step_errors
    finally:
        mgr.stop()


# -- the events hooks --------------------------------------------------------------------

class _Hooked(IncusManager):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.hooks = []

    def _start_events(self):
        self.hooks.append(('start', self.running, self.thread is not None and self.thread.is_alive()))

    def _stop_events(self):
        self.hooks.append(('stop', self.stop_event.is_set(), self._client is not None))


def test_start_and_stop_call_the_events_hooks_a_mixin_defines(fake):
    mgr = _mgr(fake, cls=_Hooked)
    assert mgr.connect(), mgr.connection_error
    mgr.start()
    try:
        # after the loop runs
        assert mgr.hooks == [('start', True, True)]
        mgr.start()
        assert len(mgr.hooks) == 1, 'a second start of a running manager starts no second listener'
    finally:
        mgr.stop()
    # stopped with the stop event set, before the connection it was opened with is closed
    assert mgr.hooks[-1] == ('stop', True, True)
    assert mgr._client is None and not mgr.thread.is_alive()


def test_a_paused_manager_starts_no_listener(fake):
    mgr = _mgr(fake, cls=_Hooked, paused=True)
    mgr.start()
    assert mgr.hooks == [] and mgr.thread is None
    mgr.stop()
    assert [h[0] for h in mgr.hooks] == ['stop']


class _Failing(IncusManager):
    def _start_events(self):
        raise RuntimeError('no events ?secret=s3cr3t-value-x')

    def _stop_events(self):
        raise RuntimeError('no events either')


class _Lines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


def test_a_hook_that_fails_holds_up_neither_the_start_nor_the_stop(fake):
    mgr = _mgr(fake, cls=_Failing)
    lines = _Lines()
    mgr.logger.addHandler(lines)
    assert mgr.connect(), mgr.connection_error
    mgr.start()
    try:
        assert mgr.running and mgr.thread.is_alive()
    finally:
        mgr.stop()
    assert not mgr.running and mgr._client is None and not mgr.thread.is_alive()
    said = [line for line in lines.lines if 'failed' in line]
    assert any(line.startswith('_start_events failed: RuntimeError') for line in said), said
    assert any(line.startswith('_stop_events failed: RuntimeError') for line in said), said
    assert not any('s3cr3t' in line for line in lines.lines), 'the error is scrubbed'


def test_the_manager_with_its_events_hooks_starts_and_stops_as_before(fake):
    # MK Dec 2026 - S6: incus_events defines the hooks now (tests/test_incus_events_listener.py)
    mgr = _mgr(fake)
    assert callable(mgr._start_events) and callable(mgr._stop_events)
    assert mgr.connect(), mgr.connection_error
    mgr.start()
    mgr.stop()
    assert not mgr.running and mgr._client is None


# -- the blueprints ----------------------------------------------------------------------

def test_the_incus_blueprints_are_registered(api):
    from pegaprox.api import incus_catalog_api, incus_infra_api
    assert api.app.blueprints.get('incus_infra') is incus_infra_api.bp
    assert api.app.blueprints.get('incus_catalog') is incus_catalog_api.bp


# -- the caller of a write ---------------------------------------------------------------

def test_the_caller_of_a_write_by_kind(seed):
    seed.tenant('t-other', clusters=['pve1other'])
    admin = seed.user('p2adm', role='admin')
    assert pol.caller_of(admin, CID) == pol.Caller(pol.ADMIN, 'p2adm', CID, 'default')
    plain = seed.user('p2plain', role='user')
    assert pol.caller_of(plain, CID).kind == pol.USER

    # an API token acts with its own role, not its owner's
    assert pol.caller_of(dict(admin, effective_role='user'), CID).kind != pol.ADMIN
    # an admin a tenant override lowers where they live is no admin
    capped = seed.user('p2capped', role='admin', tenant_permissions={'default': {'role': 'viewer'}})
    assert pol.caller_of(capped, CID).kind != pol.ADMIN

    # confined: a VM ACL row in this cluster, or a tenant that does not own it
    seed.vm_acl(CID, 100, ['p2acl'])
    rbac.invalidate_vm_acls_cache()
    acl = seed.user('p2acl', role='user')
    assert pol.caller_of(acl, CID).kind == pol.CONFINED
    assert pol.caller_of(acl, 'inc0other').kind == pol.USER, 'the row is of the other cluster'
    outsider = seed.user('p2out', role='user', tenant_id='t-other')
    assert pol.caller_of(outsider, CID).kind == pol.CONFINED

    # portal first, whatever else holds
    portal = seed.user('p2portal', role='user', portal_only=True)
    assert pol.caller_of(portal, CID).kind == pol.PORTAL
    seed.vm_acl(CID, 101, ['p2portal'])
    rbac.invalidate_vm_acls_cache()
    assert pol.caller_of(portal, CID).kind == pol.PORTAL

    # no account, no cluster: no caller
    for user, cid in ((None, CID), ({}, CID), ({'role': 'admin'}, CID), (admin, ''), (admin, None)):
        assert pol.caller_of(user, cid) is None, (user, cid)


def test_a_caller_cannot_be_changed_after_it_was_made():
    caller = pol.Caller(pol.USER, 'u', CID)
    with pytest.raises(dataclasses.FrozenInstanceError):
        caller.kind = pol.ADMIN


def test_a_write_without_a_caller_is_refused_with_a_403():
    for kind in (pol.ADMIN, pol.USER, pol.CONFINED):
        caller = pol.Caller(kind, 'u', CID)
        assert pol.caller_refusal(caller) is None, kind
        assert pol.caller_refusal(caller, CID) is None, kind
    refused = (None, 'admin', {'kind': 'admin'}, pol.Caller(pol.PORTAL, 'u', CID), pol.Caller('root', 'u', CID))
    for caller in refused:
        why = pol.caller_refusal(caller)
        assert isinstance(why, pol.Refusal) and why.http == 403, caller
        assert why.result() == {'success': False, 'error': 'Permission denied', 'code': 'INCUS_NO_CALLER',
                                'http_status': 403}
    # one made for another cluster
    assert pol.caller_refusal(pol.Caller(pol.ADMIN, 'u', 'inc0other'), CID).code == pol.NO_CALLER


# -- the terminal relay ------------------------------------------------------------------

class _Socket:
    def __init__(self):
        self.sent, self.closed = [], None

    def send(self, data):
        self.sent.append(data)

    def close(self, reason=None, message=None):
        self.closed = (reason, message)


def test_the_terminal_relay_refuses_a_mode_it_does_not_know(api):
    # MK Dec 2026 - S6: the relay is built (tests/test_incus_console_relay.py and the files beside it)
    from pegaprox.api import incus_console_api
    ws = _Socket()
    with api.app.test_request_context('/?mode=vga'):
        incus_console_api.relay(ws, None, auth={}, user={'username': 'u'}, by_session=False, cluster_id=CID,
                                node='incus1', vm_type='lxc', vmid=100)
    assert [json.loads(s) for s in ws.sent] == [{'status': 'error', 'message': 'Unknown terminal mode'}]
    assert ws.closed and ws.closed[0] == 1008
