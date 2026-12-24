"""A rollback puts the config, the devices and the profiles of the snapshot back (Incus
restore). For a caller who is no admin, each change that makes to the guest as it is now is
checked as a write of it would be: a snapshot that still holds a volume another guest uses
now, an admin-only key an admin removed since, or another profile list is refused with the
policy's own code, and nothing is sent. An admin rolls back to any of them; a snapshot that
only differs in what the caller may set rolls back for them as before.

On the protocol fake. MK Dec 2026 (#542, phase 2)
"""
import pytest

from pegaprox.core import incus_policy as pol
from test_incus_devices_write import ADMIN, CONFINED, USER, _vmid, fake, mgr  # noqa: F401


def _snapshot(fake, name, devices=None, config=None, profiles=None):
    snap = fake.add_snapshot('web1', name)
    if devices:
        snap['devices'].update(devices)
    if config:
        snap['config'].update(config)
    if profiles is not None:
        snap['profiles'] = list(profiles)
    return snap


def _puts(fake):
    return [c for c in fake.calls if c.method == 'PUT' and c.path == '/1.0/instances/web1']


THEIRS = {'theirs': {'type': 'disk', 'pool': 'local', 'source': 'shared', 'path': '/srv'}}


@pytest.mark.parametrize('caller', [USER, CONFINED])
def test_a_snapshot_with_a_volume_another_guest_uses_is_refused(mgr, fake, caller):
    vmid = _vmid(mgr, 'web1')
    _snapshot(fake, 'old', devices=THEIRS)
    fake.clear_calls()
    got = mgr.rollback_snapshot('incus1', vmid, 'lxc', 'old', caller=caller)
    assert (got['success'], got['http_status'], got['code']) == (False, 403, pol.FOREIGN_VOLUME), got
    assert _puts(fake) == []
    assert 'theirs' not in fake.instance('web1')['devices']


@pytest.mark.parametrize('what,code', [
    ({'config': {'security.nesting': 'true'}}, pol.KEY_REFUSED),
    ({'config': {'raw.lxc': 'lxc.apparmor.profile=unconfined'}}, pol.KEY_REFUSED),
    ({'profiles': ['default', 'gpu']}, pol.ADMIN_ONLY),
    ({'devices': {'host': {'type': 'disk', 'source': '/srv/secret', 'path': '/mnt'}}}, pol.DEVICE_REFUSED),
])
def test_what_the_caller_may_not_set_is_not_put_back(mgr, fake, what, code):
    vmid = _vmid(mgr, 'web1')
    _snapshot(fake, 'old', **what)
    fake.clear_calls()
    got = mgr.rollback_snapshot('incus1', vmid, 'lxc', 'old', caller=USER)
    assert (got['success'], got['code']) == (False, code), got
    assert 'puts back what you may not set' in got['error']
    assert _puts(fake) == []


def test_an_admin_rolls_back_to_any_of_them(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    _snapshot(fake, 'old', devices=THEIRS, config={'security.nesting': 'true'})
    got = mgr.rollback_snapshot('incus1', vmid, 'lxc', 'old', caller=ADMIN)
    assert got['success'], got
    assert len(_puts(fake)) == 1


def test_a_snapshot_of_what_the_caller_may_set_rolls_back(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.instance('web1')['config']['user.mark'] = 'then'
    fake.instance('web1')['config']['limits.cpu'] = '1'
    _snapshot(fake, 'old')
    fake.instance('web1')['config'].update({'user.mark': 'now', 'limits.cpu': '2', 'snapshots.schedule': '@daily'})
    # the volatile keys of Incus differ between a snapshot and the guest, they are not the caller's
    fake.instance('web1')['config']['volatile.last_state.power'] = 'RUNNING'
    fake.clear_calls()
    got = mgr.rollback_snapshot('incus1', vmid, 'lxc', 'old', caller=USER)
    assert got['success'], got
    assert len(_puts(fake)) == 1
