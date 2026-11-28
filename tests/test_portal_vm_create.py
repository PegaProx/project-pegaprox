"""Client Portal: customers create VMs by cloning a template the hoster allows.

The hoster's vm_create config fixes the cluster, node and storage. The customer only picks a
whitelisted template, the hostname, cores, memory, disk and the Cloud-Init login. These tests
check that:
  - only a whitelisted ID that is a real template on that node gets cloned, and the template's
    config decides the boot disk, the vCPUs (cores x sockets) and the disk the quota counts,
  - the VMID comes from the tenant's range, and two creates at once never get the same one,
  - the quota check happens under the portal's lock and the quota lock
    (rbac.quota_tenant_lock), and the clone after both are released,
  - bad input is refused as in _create_ct (a body that is not a JSON object, a password that is
    not a string or contains a NUL),
  - a VM whose config or resize fails is deleted and gets no ACL; one whose clone fails is not
    deleted (PVE removes it, it may still finish, or the VMID is another create's), and every
    leftover is audited.

test_pve_gets_the_login_and_the_log_does_not runs the real update_vm_config and _api_put and
fakes only the HTTP transport: PVE must get the password as typed and the SSH key URL-encoded,
and the manager's log line must contain neither.
"""
import contextlib
import json
import logging
import types
from unittest.mock import MagicMock
from urllib.parse import parse_qs, quote

import pytest
import requests

from requests.adapters import BaseAdapter
from requests.models import Response

import plugins.client_portal as portal
from pegaprox.core.manager import PegaProxManager, UnreadList
from pegaprox.utils import rbac


KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG2ZJIBiWHI6Ni8irVLL5jlM2abNk1r1dj9Bz+iWkA7D lab'
VM_FORM = {'template': 9000, 'hostname': 'web01', 'cores': 1, 'memory': 1024, 'disk_gb': 8,
           'username': 'cust', 'password': 'hunter2hunter2', 'ssh_key': KEY}
TEMPLATE_ROW = {'vmid': 9000, 'type': 'qemu', 'template': 1, 'node': 'pve1',
                'name': 'tpl-debian-13', 'maxdisk': 3 * 1024 ** 3}
# the template's config as PVE answers GET .../qemu/9000/config, the way the template library (api/templates_lib.py) builds it
TEMPLATE_RAW = {'scsi0': 'local-lvm:base-9000-disk-0,size=3G', 'ide2': 'local-lvm:vm-9000-cloudinit,media=cdrom',
                'boot': 'order=scsi0', 'scsihw': 'virtio-scsi-pci', 'cores': 1, 'memory': 1024,
                'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbr0', 'template': 1}


def _cfg(target_cluster, templates=(9000,)):
    return {
        'allow_vm_create': True,
        'vm_create': {
            'cluster_id': target_cluster, 'node': 'pve1', 'storage': 'local-lvm',
            'templates': list(templates), 'full_clone': True,
            'max_cores': 2, 'max_memory_mb': 2048, 'max_disk_gb': 32,
        },
    }


@contextlib.contextmanager
def _as(api, username, body):
    from flask import request as _rq
    with api.app.test_request_context('/', base_url='http://localhost', json=body):
        _rq.session = {'user': username, 'role': 'user'}
        yield


def _template_config(m, raw=None, status=200):
    """Answer GET .../qemu/9000/config (blueprints._read_config) with raw."""
    raw = TEMPLATE_RAW if raw is None else raw
    m._api_get.side_effect = lambda url, **kw: _ok(status, raw if url.endswith('/qemu/9000/config') else None)


def _ok(status=200, data=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = {'data': data}
    r.text = ''
    return r


class _Transport(BaseAdapter):
    """Fake HTTP transport: records every request and answers each one with a task ID."""

    def __init__(self):
        super().__init__()
        self.sent = []

    def send(self, request, **kw):
        self.sent.append(request)
        r = Response()
        r.status_code = 200
        r._content = json.dumps({'data': 'UPID:pve1:0000:test'}).encode()
        r.headers['Content-Type'] = 'application/json'
        r.request, r.url = request, request.url
        return r

    def close(self):
        pass


def _real_config_path(m):
    """Use the real update_vm_config and _api_put; only the HTTP transport is fake."""
    transport = _Transport()
    sess = requests.Session()
    sess.mount('https://', transport)
    m._create_session = lambda: sess
    m.api_timeout = 5
    m.logger = logging.getLogger('test.portal_vm_create.manager')
    m._api_put = types.MethodType(PegaProxManager._api_put, m)
    m.update_vm_config = types.MethodType(PegaProxManager.update_vm_config, m)
    return transport


@pytest.fixture
def estate(api, seed, monkeypatch):
    for cid in ('cluster_a', 'cluster_b'):
        seed.db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                           VALUES (?, ?, '10.0.0.1', 'root@pam', 'x')''', (cid, cid))
    seed.tenant('t_cust', ['cluster_a'])
    seed.user('cust', role='user', tenant_id='t_cust')

    made = {}
    for cid in ('cluster_a', 'cluster_b'):
        m = api.make_fake_manager(cid)
        m.is_connected = True
        m.host, m.api_port = '10.0.0.1', 8006
        m.get_vm_resources.return_value = [TEMPLATE_ROW]
        m.get_next_vmid.return_value = {'success': True, 'vmid': 105}
        m.clone_vm.return_value = {'success': True, 'data': 'UPID:pve1:clone'}
        m._wait_for_task.return_value = True
        m.update_vm_config.return_value = {'success': True}
        m._api_put.side_effect = lambda url, **kw: _ok(data='UPID:pve1:resize' if url.endswith('/resize') else None)
        m.delete_vm.return_value = {'success': True}
        _template_config(m)
        api.set_manager(cid, m)
        made[cid] = m

    import pegaprox.utils.rbac as rbac
    monkeypatch.setattr(rbac, 'tenants_db', {}, raising=False)
    return made


# --- the target and the template --------------------------------------------------------------

def test_a_target_outside_the_tenant_is_refused(api, estate, monkeypatch):
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_b'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 403, res
    estate['cluster_b'].clone_vm.assert_not_called()


def test_only_a_whitelisted_template_is_cloned(api, estate, monkeypatch):
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a', templates=(9001,)))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 400, res
    estate['cluster_a'].clone_vm.assert_not_called()


def test_a_whitelisted_id_that_is_no_template_is_refused(api, estate, monkeypatch):
    """The whitelist holds IDs, so a normal VM that later reuses a whitelisted ID is refused."""
    estate['cluster_a'].get_vm_resources.return_value = [dict(TEMPLATE_ROW, template=0)]
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 400, res
    estate['cluster_a'].clone_vm.assert_not_called()


def test_a_disk_smaller_than_the_template_is_refused(api, estate, monkeypatch):
    """PVE accepts a shrink and only fails it in the task, so it has to be refused up front."""
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, disk_gb=2)):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 400, res
    estate['cluster_a'].clone_vm.assert_not_called()


# --- what the customer sends ------------------------------------------------------------------

@pytest.mark.parametrize('body', [[VM_FORM], 'web01', 5], ids=['list', 'string', 'number'])
def test_a_body_that_is_no_object_is_refused(api, estate, monkeypatch, body):
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', body):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 400, res
    assert res[0]['error'] == 'Expected a JSON object', res
    estate['cluster_a'].clone_vm.assert_not_called()


@pytest.mark.parametrize('password', [12345678, 1234567.5, ['a'] * 8, {str(i): i for i in range(8)}, True],
                         ids=['int', 'float', 'list', 'dict', 'bool'])
def test_a_password_that_is_no_string_is_refused(api, estate, monkeypatch, password):
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, password=password)):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 400, res
    assert res[0]['error'] == 'Password must be a string', res
    estate['cluster_a'].clone_vm.assert_not_called()


@pytest.mark.parametrize('password', ['\x00' * 8, 'hunter2\x00hunter2', 'hunter2hunter2\x00'],
                         ids=['only_nul', 'nul_inside', 'nul_at_end'])
def test_a_password_with_a_nul_is_refused(api, estate, monkeypatch, password):
    """PVE's crypt() stops at a NUL, so the guest would end up with a shorter password."""
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, password=password)):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 400, res
    assert res[0]['error'] == 'Password must not contain a NUL character', res
    estate['cluster_a'].clone_vm.assert_not_called()


# --- the clone ---------------------------------------------------------------------------------

def test_the_vm_is_cloned_configured_and_granted(api, estate, monkeypatch):
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple), res
    assert res.get('success') is True and res['vmid'] == 105, res
    m = estate['cluster_a']
    m.clone_vm.assert_called_once()
    args, kw = m.clone_vm.call_args
    assert args[:4] == ('pve1', 9000, 'qemu', 105), args
    assert kw.get('full') is True and kw.get('target_storage') == 'local-lvm', kw

    m.update_vm_config.assert_called_once()
    args = m.update_vm_config.call_args.args
    assert args[:3] == ('pve1', 105, 'qemu'), args
    sent = args[3]
    assert sent['cores'] == 1 and sent['memory'] == 1024 and sent['ciuser'] == 'cust' and 'delete' not in sent
    assert ' ' not in sent['sshkeys'] and sent['sshkeys'].startswith('ssh-ed25519%20'), sent['sshkeys']

    resizes = [c for c in m._api_put.call_args_list if c.args[0].endswith('/qemu/105/resize')]
    assert resizes and resizes[0].kwargs['data'] == {'disk': 'scsi0', 'size': '8G'}
    m.delete_vm.assert_not_called()

    from pegaprox.utils.rbac import load_vm_acls, invalidate_vm_acls_cache
    invalidate_vm_acls_cache()
    assert 'cust' in (load_vm_acls().get('cluster_a', {}).get('105') or {}).get('users', [])


def test_pve_gets_the_login_and_the_log_does_not(api, estate, monkeypatch, caplog):
    transport = _real_config_path(estate['cluster_a'])
    caplog.set_level(logging.INFO)
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res.get('success') is True, res
    [sent] = [parse_qs(r.body or '') for r in transport.sent
              if r.method == 'PUT' and r.url.endswith('/qemu/105/config')]
    assert sent['cipassword'] == [VM_FORM['password']]
    assert sent['sshkeys'] == [quote(KEY, safe='')]
    logged = '\n'.join(r.getMessage() for r in caplog.records)
    assert 'Updating qemu/105 config' in logged, logged
    assert VM_FORM['password'] not in logged, logged
    assert 'AAAAC3NzaC1lZDI1NTE5' not in logged, logged


def test_the_vmid_comes_from_the_tenant_range(api, estate, seed, monkeypatch):
    seed.db.save_tenant('t_cust', {'name': 't_cust', 'clusters': ['cluster_a'],
                                   'vmid_range_start': 1000, 'vmid_range_end': 1099})
    estate['cluster_a'].get_vm_resources.return_value = [TEMPLATE_ROW, {'vmid': 1000, 'type': 'qemu'}]
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple), res
    assert res['vmid'] == 1001, res
    assert estate['cluster_a'].clone_vm.call_args.args[3] == 1001


def test_a_failed_config_removes_the_clone_and_grants_nothing(api, estate, monkeypatch):
    m = estate['cluster_a']
    m.update_vm_config.return_value = {'success': False, 'error': 'refused'}
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 500, res
    m.delete_vm.assert_called_once()
    assert m.delete_vm.call_args.args[:3] == ('pve1', 105, 'qemu')
    from pegaprox.utils.rbac import load_vm_acls, invalidate_vm_acls_cache
    invalidate_vm_acls_cache()
    assert '105' not in load_vm_acls().get('cluster_a', {})


def test_a_resize_that_times_out_still_removes_the_clone(api, estate, monkeypatch):
    """_api_put re-raises a timeout instead of answering; the cleanup must still remove the VM."""
    m = estate['cluster_a']
    m._api_put.side_effect = requests.exceptions.Timeout('PVE did not answer')
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 500, res
    m.delete_vm.assert_called_once()
    from pegaprox.utils.rbac import load_vm_acls, invalidate_vm_acls_cache
    invalidate_vm_acls_cache()
    assert '105' not in load_vm_acls().get('cluster_a', {})


# --- the locks, the holds and the VMID ---------------------------------------------------------

@pytest.fixture
def quota(monkeypatch):
    """A tenant with a quota whose check lets the create through; records each check."""
    seen = []

    def check(tenant_id, **adds):
        seen.append(dict(adds, portal_lock=portal._tenant_create_lock(tenant_id).locked(),
                         quota_lock=rbac.quota_tenant_lock(tenant_id)._is_owned()))
        return {'ok': True, 'enforce': 'block', 'violations': [], 'usage': {}, 'quota': {}}
    monkeypatch.setattr(rbac, 'check_tenant_quota', check)
    monkeypatch.setattr(rbac, 'tenant_has_quota', lambda tenant_id: True)
    monkeypatch.setattr(rbac, '_quota_holds', {})
    return seen


def _holds(tenant_id='t_cust'):
    return [h for h in rbac._quota_holds.values() if h['tenant'] == tenant_id]


@pytest.fixture
def audits(monkeypatch):
    import pegaprox.utils.audit as audit
    got = []
    monkeypatch.setattr(audit, 'log_audit', lambda user, action, details=None, **kw: got.append((action, details)))
    return got


def test_the_check_holds_both_locks_and_the_clone_neither(api, estate, monkeypatch, quota):
    """The check holds the portal's lock (a tenant's portal VM and CT creates one at a time) and
    the quota lock (shared with dashboard clones and blueprint deploys); the clone, which can take
    minutes, holds neither."""
    m = estate['cluster_a']
    during_clone = []

    def clone(*a, **kw):
        during_clone.append((portal._tenant_create_lock('t_cust').locked(),
                             rbac.quota_tenant_lock('t_cust')._is_owned()))
        return {'success': True, 'data': 'UPID:pve1:clone'}
    m.clone_vm.side_effect = clone
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple), res
    assert quota[0]['portal_lock'] and quota[0]['quota_lock'], quota
    assert during_clone == [(False, False)], during_clone


def test_the_holds_count_the_vm_while_it_clones_and_give_way_to_a_grow_hold(api, estate, monkeypatch, quota):
    """While cloning: a hold for the VM, tied to its VMID, and one for its size. After the clone:
    one grow hold for what the clone's row does not show yet."""
    m = estate['cluster_a']
    while_cloning, after_clone = [], []

    def clone(*a, **kw):
        while_cloning.extend((h['adds'], h['vmids'], h['grow']) for h in _holds())
        return {'success': True, 'data': 'UPID:pve1:clone'}

    def configure(*a, **kw):
        after_clone.extend((h['adds'], h['vmids'], h['grow']) for h in _holds())
        return {'success': True}
    m.clone_vm.side_effect = clone
    m.update_vm_config.side_effect = configure
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, cores=2, memory=2048)):
        res = portal._create_vm()

    assert not isinstance(res, tuple), res
    size = {'vms': 0.0, 'cores': 2.0, 'memory_gb': 2.0, 'disk_gb': 8.0}
    assert sorted(while_cloning, key=str) == sorted([
        ({'vms': 1.0, 'cores': 0.0, 'memory_gb': 0.0, 'disk_gb': 0.0}, {105}, False),
        (size, set(), False)], key=str), while_cloning
    assert after_clone == [(size, {105}, True)], after_clone


@pytest.mark.parametrize('fail', ['clone_call', 'clone_task', 'config', 'exception'])
def test_every_failure_drops_the_clone_holds_and_the_vmid(api, estate, monkeypatch, quota, fail):
    m = estate['cluster_a']
    if fail == 'clone_call':
        m.clone_vm.return_value = {'success': False, 'error': 'refused'}
    elif fail == 'clone_task':
        m._wait_for_task.return_value = False
    elif fail == 'config':
        m.update_vm_config.return_value = {'success': False, 'error': 'refused'}
    else:
        m.clone_vm.side_effect = RuntimeError('boom')
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        if fail == 'exception':
            with pytest.raises(RuntimeError):
                portal._create_vm()
        else:
            res = portal._create_vm()
            assert isinstance(res, tuple) and res[1] == 500, res

    # a grow hold of a deleted VM goes by itself once its row is gone; nothing else stays
    assert [h for h in _holds() if not h['grow']] == []
    assert portal._vm_ids_in_flight == set()


def test_a_refused_quota_takes_no_hold_and_no_vmid(api, estate, monkeypatch):
    monkeypatch.setattr(rbac, 'check_tenant_quota', lambda tenant_id, **kw: {
        'ok': False, 'enforce': 'block', 'violations': ['vms'], 'usage': {'vms': 3}, 'quota': {'vms': 3}})
    monkeypatch.setattr(rbac, 'tenant_has_quota', lambda tenant_id: True)
    monkeypatch.setattr(rbac, '_quota_holds', {})
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 403 and 'vms' in res[0]['error'], res
    assert _holds() == [] and portal._vm_ids_in_flight == set()
    estate['cluster_a'].clone_vm.assert_not_called()


def test_a_quota_in_warn_mode_lets_the_vm_through_and_says_so(api, estate, monkeypatch, audits):
    monkeypatch.setattr(rbac, 'check_tenant_quota', lambda tenant_id, **kw: {
        'ok': True, 'enforce': 'warn', 'violations': ['cores'], 'usage': {'cores': 5}, 'quota': {'cores': 4}})
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['quota_warning']['violations'] == ['cores'], res
    assert [a for a, _ in audits if a == 'tenant.quota_warning'], audits


@pytest.mark.parametrize('ranged', [False, True], ids=['pve_next_id', 'tenant_range'])
def test_two_creates_at_once_get_different_vmids(api, estate, seed, monkeypatch, ranged):
    """A second create that picks before the first one's clone task has written its config
    must not get the same VMID."""
    if ranged:
        seed.db.save_tenant('t_cust', {'name': 't_cust', 'clusters': ['cluster_a'],
                                       'vmid_range_start': 1000, 'vmid_range_end': 1099})
    m = estate['cluster_a']
    second = []

    def clone(*a, **kw):
        # a clone under the portal's lock would make the second create wait for it forever
        assert not portal._tenant_create_lock('t_cust').locked()
        if not second:
            second.append(None)
            with _as(api, 'cust', dict(VM_FORM, hostname='web02')):
                second[0] = portal._create_vm()
        return {'success': True, 'data': 'UPID:pve1:clone'}
    m.clone_vm.side_effect = clone
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        first = portal._create_vm()

    first_id, second_id = (1000, 1001) if ranged else (105, 106)
    assert first['vmid'] == first_id and second[0]['vmid'] == second_id, (first, second)


# --- the template's config ---------------------------------------------------------------------

@pytest.mark.parametrize('unread', ['guest_list', 'guest_list_at_the_pick', 'template_config'])
def test_what_cannot_be_read_is_a_503(api, estate, monkeypatch, unread):
    """Not "template not allowed", and no VMID picked from a list that was never read (the range
    start may be taken)."""
    m = estate['cluster_a']
    if unread == 'guest_list':
        m.get_vm_resources.return_value = UnreadList('timeout')
    elif unread == 'guest_list_at_the_pick':
        m.get_vm_resources.side_effect = lambda max_age=0: [TEMPLATE_ROW] if max_age else UnreadList('timeout')
    else:
        _template_config(m, status=500)
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 503, res
    m.clone_vm.assert_not_called()


def test_a_template_without_a_cloudinit_drive_is_refused(api, estate, monkeypatch):
    _template_config(estate['cluster_a'], {k: v for k, v in TEMPLATE_RAW.items() if k != 'ide2'})
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 400 and 'Cloud-Init' in res[0]['error'], res
    estate['cluster_a'].clone_vm.assert_not_called()


def test_the_template_sockets_count_as_vcpus(api, estate, monkeypatch, quota):
    """The clone keeps the template's sockets, so the guest gets cores x sockets vCPUs."""
    _template_config(estate['cluster_a'], dict(TEMPLATE_RAW, sockets=2))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, cores=2)):
        refused = portal._create_vm()
    with _as(api, 'cust', dict(VM_FORM, cores=1)):
        res = portal._create_vm()

    assert isinstance(refused, tuple) and refused[1] == 400 and '2 CPU sockets' in refused[0]['error'], refused
    assert not isinstance(res, tuple), res
    assert quota[-1]['add_cores'] == 2, quota


def test_every_disk_of_the_template_counts(api, estate, monkeypatch, quota):
    """A full clone copies every disk; the boot disk is counted at the size asked for."""
    _template_config(estate['cluster_a'], dict(TEMPLATE_RAW, scsi1='local-lvm:base-9000-disk-1,size=2G'))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple), res
    assert quota[-1]['add_disk_gb'] == 10.0, quota


def test_the_boot_disk_is_resized_not_always_scsi0(api, estate, monkeypatch):
    raw = {k: v for k, v in TEMPLATE_RAW.items() if k not in ('scsi0', 'boot')}
    raw.update(virtio0='local-lvm:base-9000-disk-0,size=3G', boot='order=virtio0')
    m = estate['cluster_a']
    _template_config(m, raw)
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple), res
    resizes = [c for c in m._api_put.call_args_list if c.args[0].endswith('/qemu/105/resize')]
    assert resizes and resizes[0].kwargs['data'] == {'disk': 'virtio0', 'size': '8G'}


def test_a_boot_disk_line_without_a_size_is_refused(api, estate, monkeypatch):
    """Without size= neither the config nor the row (PVE takes maxdisk from it) gives the boot
    disk's size, so a shrink could not be stopped."""
    _template_config(estate['cluster_a'], dict(TEMPLATE_RAW, scsi0='local-lvm:base-9000-disk-0'))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, disk_gb=2)):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 400 and 'no size' in res[0]['error'], res
    estate['cluster_a'].clone_vm.assert_not_called()


def test_the_form_offers_templates_with_their_minimums(api, estate, monkeypatch):
    """A 3.5 GiB boot disk needs 4 GB, since the create refuses less. A template whose sockets
    alone exceed the vCPU cap, with no Cloud-Init drive or with no size= on its boot disk is not
    offered; one whose disk is bigger than max_disk_gb still is, though the create then refuses
    every size for it."""
    m = estate['cluster_a']
    m.get_vm_resources.return_value = [dict(TEMPLATE_ROW, vmid=v, name=f'tpl-{v}') for v in (9000, 9001, 9002, 9003, 9004)]
    configs = {9000: dict(TEMPLATE_RAW, scsi0='local-lvm:base-9000-disk-0,size=3584M'),
               9001: dict(TEMPLATE_RAW, sockets=4),
               9002: {k: v for k, v in TEMPLATE_RAW.items() if k != 'ide2'},
               9003: dict(TEMPLATE_RAW, scsi0='local-lvm:base-9003-disk-0,size=40G'),
               9004: dict(TEMPLATE_RAW, scsi0='local-lvm:base-9004-disk-0')}
    m._api_get.side_effect = lambda url, **kw: _ok(data=next(
        (raw for v, raw in configs.items() if url.endswith(f'/qemu/{v}/config')), None))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a', templates=(9000, 9001, 9002, 9003, 9004)))
    with _as(api, 'cust', None):
        out = portal._vm_create_options()

    assert out['templates'] == [{'vmid': 9000, 'name': 'tpl-9000', 'disk_gb': 4, 'sockets': 1},
                                {'vmid': 9003, 'name': 'tpl-9003', 'disk_gb': 40, 'sockets': 1}], out
    assert out['max_disk_gb'] == 32


# --- what is left behind ------------------------------------------------------------------------

def test_a_failed_clone_deletes_nothing_and_is_audited(api, estate, monkeypatch, audits):
    """PVE removes a failed clone itself, a hard-killed one stays locked, one the wait gave up on
    may still finish, and if this create lost a race for the VMID, the VM there is the other
    create's."""
    m = estate['cluster_a']
    m._wait_for_task.return_value = False
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 500, res
    m.delete_vm.assert_not_called()
    assert [d for a, d in audits if a == 'portal.vm_create_failed' and 'VM 105' in d], audits


def test_a_cleanup_that_fails_is_audited(api, estate, monkeypatch, audits):
    m = estate['cluster_a']
    m.update_vm_config.return_value = {'success': False, 'error': 'refused'}
    m.delete_vm.return_value = {'success': False, 'error': 'TASK ERROR: VM is locked (backup)'}
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 500, res
    assert [d for a, d in audits if a == 'portal.vm_create_failed' and 'locked (backup)' in d], audits


def test_an_acl_grant_that_fails_is_a_500_and_audited(api, estate, monkeypatch, audits):
    """save_vm_acls returns False instead of raising; the customer would never see the VM."""
    monkeypatch.setattr(rbac, 'save_vm_acls', lambda acls: False)
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 500 and res[0]['vmid'] == 105, res
    estate['cluster_a'].delete_vm.assert_not_called()
    assert [d for a, d in audits if a == 'portal.vm_create_failed' and 'could not be granted' in d], audits


# --- found in the lab --------------------------------------------------------------------------

def test_a_clone_pve_refuses_is_audited(api, estate, monkeypatch, audits):
    """A refusal mostly comes from the hoster's setup (the storage, say), and a call that timed
    out may have started the clone after all: neither is one to try again."""
    estate['cluster_a'].clone_vm.return_value = {'success': False, 'error': 'storage does not exist'}
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 500, res
    assert res[0]['error'].endswith(' - contact your administrator'), res
    assert [d for a, d in audits if a == 'portal.vm_create_failed' and 'could not be started' in d], audits


def test_a_vm_removed_after_a_failed_config_is_audited(api, estate, monkeypatch, audits):
    estate['cluster_a'].update_vm_config.return_value = {'success': False, 'error': 'refused'}
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert res == ({'error': 'VM creation failed (configuring the VM failed) - try again shortly'}, 500), res
    assert [d for a, d in audits if a == 'portal.vm_create_failed' and 'so it was removed' in d], audits


def test_the_template_vcpus_is_dropped(api, estate, monkeypatch):
    """The clone keeps the template's vcpus, which would start the guest with that many vCPUs
    instead of the cores x sockets the cap and the quota count."""
    m = estate['cluster_a']
    _template_config(m, dict(TEMPLATE_RAW, cores=4, vcpus=4))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple), res
    assert m.update_vm_config.call_args.args[3]['delete'] == 'vcpus'
