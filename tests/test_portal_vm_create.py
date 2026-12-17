"""Client Portal: customers create VMs by cloning a template the hoster allows.

The hoster's vm_create config fixes the cluster, node and storage. The customer only picks a
whitelisted template, the hostname, cores, memory, disk and the Cloud-Init login. These tests
check that:
  - the caller needs vm.clone (a viewer does not hold it) and the hoster's cluster in its tenant,
    and the form is offered only then,
  - only a whitelisted ID that is a real template on that node gets cloned, and the template's
    config decides the boot disk, the vCPUs (cores x sockets) and the disk the quota counts; a
    template with its own Cloud-Init user data is refused, and the VM keeps neither the template's
    vcpus nor its SSH keys, as the clone's own config shows them after the clone,
  - the template is the hoster's own (no ACL row, no tenant's VMID range, no pool), asked when
    the create starts and again right before the clone,
  - the VMID comes from the tenant's range, and two creates at once never get the same one,
  - the quota check happens under the portal's lock and the quota lock
    (rbac.quota_tenant_lock), and the clone after both are released; the holds give way to a
    grow hold only once it is taken,
  - a quota that cannot be checked (the check failed open, in any mode, or could not read the
    tenant table; a cluster it counts did not answer, in block mode) or held is a 503, and leaves
    no hold and no VMID behind,
  - bad input is refused as in _create_ct (a body that is not a JSON object, a password that is
    not a string or contains a NUL, a hostname, user name or SSH key that is not a string), and
    so is an SSH key line with a control character or a break YAML knows (NEL, LS, PS),
  - the VM is granted to its creator in one ACL row, not by saving back the whole table, and a
    grant that failed leaves no row behind,
  - a VM whose config, resize or grant fails is deleted; one whose clone fails is not deleted (PVE
    removes it, it may still finish, or the VMID is another create's), and every leftover is
    audited.

test_pve_gets_the_login_and_the_log_does_not runs the real update_vm_config and _api_put and
fakes only the HTTP transport: PVE must get the password as typed and the SSH key URL-encoded,
and the manager's log line must contain neither.
"""
import contextlib
import json
import logging
import time
import types
from unittest.mock import MagicMock
from urllib.parse import parse_qs, quote

import pytest
import requests

from requests.adapters import BaseAdapter
from requests.models import Response

import plugins.client_portal as portal
from pegaprox.core import target_vmid
from pegaprox.core.manager import PegaProxManager, UnreadList
from pegaprox.globals import cluster_managers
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
def _as(api, username, body, **session):
    from flask import request as _rq
    with api.app.test_request_context('/', base_url='http://localhost', json=body):
        _rq.session = dict({'user': username, 'role': 'user'}, **session)
        yield


def _template_config(m, raw=None, status=200, clone=None, taken=()):
    """Answer GET .../qemu/9000/config (blueprints._read_config) with raw, and the clone's config
    with clone: by default what a clone copies, raw without its template flag. /cluster/nextid
    as _nextid answers it."""
    raw = TEMPLATE_RAW if raw is None else raw
    clone = {k: v for k, v in raw.items() if k != 'template'} if clone is None else clone

    def get(url, **kw):
        if '/cluster/nextid' in url:
            return _nextid(url, taken)
        if url.endswith('/qemu/9000/config'):
            return _ok(status, raw)
        return _ok(status, clone if url.endswith('/config') else None)
    m._api_get.side_effect = get


def _nextid(url, taken=()):
    """PVE's GET /cluster/nextid: 105 as the next id, and with ?vmid=N a 400 for an id it
    refuses (taken), else N."""
    if '?vmid=' in url:
        v = int(url.rsplit('=', 1)[1])
        return _ok(400, None) if v in taken else _ok(data=str(v))
    return _ok(data='105')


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
    monkeypatch.setattr(portal, '_vm_creates_running', {})
    target_vmid.reset_for_tests()
    yield made
    target_vmid.reset_for_tests()


# --- the target and the template --------------------------------------------------------------

def test_a_target_outside_the_tenant_is_refused(api, estate, monkeypatch):
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_b'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 403, res
    estate['cluster_b'].clone_vm.assert_not_called()


def test_a_pool_cluster_outside_the_tenant_is_refused(api, estate, seed, monkeypatch):
    """The caller's clusters hold its pool clusters too, but the tenant's quota does not count
    their guests."""
    seed.pool('cluster_b', 'pool1', 'cust', ['vm.view'])
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_b'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert res == ({'error': 'VM creation is not configured for your account'}, 403), res
    estate['cluster_b'].clone_vm.assert_not_called()


def test_the_form_is_not_offered_for_a_cluster_outside_the_tenant(api, estate, monkeypatch):
    """The create refuses it, so the form would list templates no create can clone."""
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_b'))
    with _as(api, 'cust', None):
        out = portal._vm_create_options()

    assert out['enabled'] is False and out['templates'] == [], out


@pytest.mark.parametrize('who', ['viewer', 'admin_token_as_viewer'])
def test_a_viewer_may_not_create_a_vm(api, estate, seed, monkeypatch, who):
    """The dashboard's clone asks for vm.clone, and a viewer does not hold it. Nor does an
    admin's API token scoped to viewer: its owner's role does not count."""
    if who == 'viewer':
        seed.user('view', role='viewer', tenant_id='t_cust')
        name, session = 'view', {'role': 'viewer'}
    else:
        seed.user('adm', role='admin')
        name, session = 'adm', {'role': 'viewer', 'api_token': True}
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, name, VM_FORM, **session):
        out = portal._vm_create_options()
        res = portal._create_vm()

    assert out['enabled'] is False and out['templates'] == [], out
    assert res == ({'error': 'Permission denied'}, 403), res
    estate['cluster_a'].clone_vm.assert_not_called()


def test_a_cluster_the_caller_cannot_reach_is_refused(api, estate, seed, monkeypatch):
    """The default tenant counts every cluster, but a default-tenant account under a tenant's
    custom role acts on that tenant's clusters only."""
    rbac.save_custom_roles({'global': {}, 'tenants': {'t_cust': {
        'cloner': {'name': 'cloner', 'permissions': ['vm.view', 'vm.clone']}}}})
    rbac.invalidate_roles_cache()
    seed.user('dc', role='cloner', tenant_id='default')
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_b'))
    with _as(api, 'dc', VM_FORM, role='cloner'):
        out = portal._vm_create_options()
        res = portal._create_vm()

    assert out['enabled'] is False and out['templates'] == [], out
    assert res == ({'error': 'VM creation is not configured for your account'}, 403), res
    estate['cluster_b'].clone_vm.assert_not_called()


def test_a_tenant_table_that_cannot_be_read_hides_the_form_and_is_a_503(api, estate, monkeypatch):
    """rbac answers it as no clusters, which is not "outside the tenant"."""
    from pegaprox.core.db import get_db

    def boom():
        raise RuntimeError('database disk image is malformed')
    monkeypatch.setattr(get_db(), 'get_all_tenants', boom)
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        out = portal._vm_create_options()
        res = portal._create_vm()

    assert out['enabled'] is False and out['templates'] == [], out
    assert res == UNVERIFIED, res
    estate['cluster_a'].clone_vm.assert_not_called()


def test_a_user_of_the_default_tenant_creates_on_any_cluster(api, estate, seed, monkeypatch):
    seed.user('dflt', role='user')
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_b'))
    with _as(api, 'dflt', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['success'] is True, res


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


def test_a_template_on_another_node_is_not_offered_or_cloned(api, estate, monkeypatch):
    """The hoster's node is where the clone runs; a whitelisted template elsewhere in the cluster
    is not the one the config names."""
    m = estate['cluster_a']
    m.get_vm_resources.return_value = [dict(TEMPLATE_ROW, node='pve2')]
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        out = portal._vm_create_options()
        res = portal._create_vm()

    assert out['enabled'] is True and out['templates'] == [], out
    assert res == ({'error': 'Selected template is not allowed'}, 400), res
    m.clone_vm.assert_not_called()


@pytest.mark.parametrize('flag,cloned', [('1', True), ('0', False), ('missing', False)],
                         ids=['str_1', 'str_0', 'missing'])
def test_only_a_live_config_marked_template_is_cloned(api, estate, monkeypatch, flag, cloned):
    """The guest list can be 30 s old; the config read right before the clone has the last word."""
    raw = {k: v for k, v in TEMPLATE_RAW.items() if k != 'template'}
    if flag != 'missing':
        raw['template'] = flag
    _template_config(estate['cluster_a'], raw)
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    if cloned:
        assert not isinstance(res, tuple) and res['success'] is True, res
    else:
        assert res == ({'error': 'Selected template is not allowed'}, 400), res
        estate['cluster_a'].clone_vm.assert_not_called()


def test_a_disk_smaller_than_the_template_is_refused(api, estate, monkeypatch):
    """PVE accepts a shrink and only fails it in the task, so it has to be refused up front."""
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, disk_gb=2)):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 400, res
    estate['cluster_a'].clone_vm.assert_not_called()


# --- whose template it is (#1386) -------------------------------------------------------------

@pytest.mark.parametrize('owner', ['acl', 'tenant_range', 'pool'])
def test_a_template_someone_else_owns_is_not_offered_or_cloned(api, estate, seed, monkeypatch, caplog, owner):
    """The whitelist holds bare VMIDs. With the hoster's template gone, a tenant can place a
    template of its own under that id, and every customer would get its disk. One with a VM ACL
    row, inside a tenant's VMID range or in a pool is not the hoster's. The ACL row comes after
    the ACL cache was read: the check reads the table."""
    m = estate['cluster_a']
    if owner == 'acl':
        rbac.get_vm_acls()
        seed.vm_acl('cluster_a', 9000, ['mallory'])
    elif owner == 'tenant_range':
        seed.db.save_tenant('t_other', {'name': 't_other', 'clusters': ['cluster_a'],
                                        'vmid_range_start': 9000, 'vmid_range_end': 9099})
    else:
        m.get_vm_resources.return_value = [dict(TEMPLATE_ROW, pool='other-customer')]
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        out = portal._vm_create_options()
        res = portal._create_vm()

    assert out['enabled'] is True and out['templates'] == [], out
    assert res == ({'error': 'Selected template is not allowed'}, 400), res
    m.clone_vm.assert_not_called()
    assert 'template 9000 is left out' in caplog.text


def test_the_create_reads_the_guest_list_fresh_for_the_pool(api, estate, monkeypatch):
    """The form may list from a guest list read up to 30 s ago; the create decides on a fresh one."""
    m = estate['cluster_a']
    m.get_vm_resources.side_effect = lambda max_age=0: (
        [TEMPLATE_ROW] if max_age else [dict(TEMPLATE_ROW, pool='other-customer')])
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        out = portal._vm_create_options()
        res = portal._create_vm()

    assert [t['vmid'] for t in out['templates']] == [9000], out
    assert res == ({'error': 'Selected template is not allowed'}, 400), res
    m.clone_vm.assert_not_called()


def test_an_acl_table_that_cannot_be_read_offers_nothing_and_is_a_503(api, estate, monkeypatch, tmp_path):
    from pegaprox.core.db import get_db

    def boom():
        raise RuntimeError('database disk image is malformed')
    monkeypatch.setattr(get_db(), 'get_all_vm_acls', boom)
    monkeypatch.setattr(rbac, 'VM_ACLS_FILE', str(tmp_path / 'no-such-file.json'))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        out = portal._vm_create_options()
        res = portal._create_vm()

    assert out['templates'] == [], out
    assert res == ({'error': 'Cannot read the templates right now - try again shortly'}, 503), res
    estate['cluster_a'].clone_vm.assert_not_called()


@pytest.mark.parametrize('change', ['acl', 'tenant_range', 'pool', 'gone', 'unread'])
def test_whose_template_it_is_is_asked_again_right_before_the_clone(api, estate, seed, monkeypatch, quota,
                                                                    caplog, change):
    """The first check runs before the locks, the quota check and the VMID pick. What changes
    after it (here: while the VMID is picked) still stops the clone, and the create leaves no
    hold, no VMID and no slot behind."""
    m = estate['cluster_a']
    rbac.get_vm_acls()   # cached: the second check has to read the table
    real_pick, picked = target_vmid.pick, []

    def pick(*a, **kw):
        got = real_pick(*a, **kw)
        picked.append(got)
        if change == 'acl':
            seed.vm_acl('cluster_a', 9000, ['mallory'])
        elif change == 'tenant_range':
            seed.db.save_tenant('t_other', {'name': 't_other', 'clusters': ['cluster_a'],
                                            'vmid_range_start': 9000, 'vmid_range_end': 9099})
        elif change == 'pool':
            m.get_vm_resources.return_value = [dict(TEMPLATE_ROW, pool='other-customer')]
        elif change == 'gone':
            m.get_vm_resources.return_value = []
        else:
            m.get_vm_resources.return_value = UnreadList('timeout')
        return got
    monkeypatch.setattr(target_vmid, 'pick', pick)
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert picked == [(105, None)], picked   # the first check let it through
    if change == 'unread':
        assert res == ({'error': 'Cannot read the templates right now - try again shortly'}, 503), res
    else:
        assert res == ({'error': 'Selected template is not allowed'}, 400), res
    m.clone_vm.assert_not_called()
    if change in ('acl', 'tenant_range', 'pool'):
        assert 'template 9000 is left out' in caplog.text
    assert _holds() == [] and target_vmid.claimed('cluster_a') == set()
    assert portal._vm_creates_running == {}


def test_the_template_asked_again_is_cloned_when_nothing_changed(api, estate, monkeypatch):
    """The second check reads the guest list fresh, as the first one does."""
    m = estate['cluster_a']
    reads = []
    m.get_vm_resources.side_effect = lambda max_age=0: (reads.append(max_age), [TEMPLATE_ROW])[1]
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['success'] is True, res
    assert reads == [0, 0], reads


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


@pytest.mark.parametrize('password', ['$6$abcdefgh$xyz', '$1$salt$hash', '$2y$10$abcdefghijklmnop',
                                      '$5$salt$hashvalue'],
                         ids=['sha512', 'md5', 'bcrypt', 'sha256'])
def test_a_password_shaped_like_a_hash_is_refused(api, estate, monkeypatch, password):
    """PVE stores a cipassword shaped like a crypt() hash as that hash, so the customer could never
    log in with what they typed."""
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, password=password)):
        res = portal._create_vm()

    assert res == ({'error': 'Password must not look like a password hash (such as one that starts with $6$)'},
                   400), res
    estate['cluster_a'].clone_vm.assert_not_called()


@pytest.mark.parametrize('password', ['$hunter2hunter2', 'pa$6$word42', '$6hunter2hunter2'])
def test_a_password_with_a_dollar_that_is_no_hash_is_fine(api, estate, monkeypatch, password):
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, password=password)):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['success'] is True, res
    assert estate['cluster_a'].update_vm_config.call_args.args[3]['cipassword'] == password


@pytest.mark.parametrize('password', ['hunter2\nhunter2', 'hunter2hunter2\r', '\r\nhunter2hunter2'],
                         ids=['lf', 'cr', 'crlf'])
def test_a_password_with_a_line_break_is_refused(api, estate, monkeypatch, password):
    """cipassword is a line of the VM config: PVE refuses a line break in it, but only once the
    full clone is done."""
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, password=password)):
        res = portal._create_vm()

    assert res == ({'error': 'Password must not contain a line break'}, 400), res
    estate['cluster_a'].clone_vm.assert_not_called()


@pytest.mark.parametrize('value', [float('inf'), float('-inf'), float('nan')], ids=['inf', 'minus_inf', 'nan'])
@pytest.mark.parametrize('field', ['template', 'cores', 'memory', 'disk_gb'])
def test_a_number_that_is_not_finite_is_a_400(api, estate, monkeypatch, field, value):
    """JSON's Infinity reaches the form as float('inf'), which int() answers with OverflowError."""
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, **{field: value})):
        res = portal._create_vm()

    assert res == ({'error': 'Template / cores / memory / disk must be numbers'}, 400), res
    estate['cluster_a'].clone_vm.assert_not_called()


@pytest.mark.parametrize('field,value,label', [
    ('hostname', ['web01'], 'Hostname'), ('hostname', {}, 'Hostname'),
    ('username', 1, 'User name'), ('ssh_key', False, 'SSH key')])
def test_a_text_field_that_is_no_string_is_refused(api, estate, monkeypatch, field, value, label):
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, **{field: value})):
        res = portal._create_vm()

    assert res == ({'error': f'{label} must be a string'}, 400), res
    estate['cluster_a'].clone_vm.assert_not_called()


@pytest.mark.parametrize('hostname', ['', 'a.b', '-web', 'web-', 'web_01', 'w' * 64, 'web\n01', 'wéb01'],
                         ids=['empty', 'dot', 'leading_hyphen', 'trailing_hyphen', 'underscore', '64_chars',
                              'newline', 'not_ascii'])
def test_a_hostname_that_is_no_dns_label_is_refused(api, estate, monkeypatch, hostname):
    """It becomes the VM's name and its Cloud-Init hostname: one DNS label, as _create_ct asks."""
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, hostname=hostname)):
        res = portal._create_vm()

    assert res == ({'error': 'Invalid hostname - letters/digits/hyphens only, must start and end alphanumeric'},
                   400), res
    estate['cluster_a'].clone_vm.assert_not_called()


@pytest.mark.parametrize('hostname', ['w', 'web-01', 'W' * 63])
def test_a_hostname_that_is_one_dns_label_is_taken(api, estate, monkeypatch, hostname):
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, hostname=hostname)):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['hostname'] == hostname, res
    assert estate['cluster_a'].clone_vm.call_args.kwargs['name'] == hostname


@pytest.mark.parametrize('blank', ['missing', None, ''], ids=['missing', 'null', 'empty'])
def test_no_ssh_key_is_fine(api, estate, monkeypatch, blank):
    form = {k: v for k, v in VM_FORM.items() if k != 'ssh_key'}
    if blank != 'missing':
        form['ssh_key'] = blank
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', form):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['success'] is True, res
    assert 'sshkeys' not in estate['cluster_a'].update_vm_config.call_args.args[3]


# what YAML also ends a line at, and control characters
NOT_IN_A_KEY = {'nel': '\x85', 'line_separator': '\u2028', 'paragraph_separator': '\u2029',
                'tab': '\t', 'nul': '\x00', 'vertical_tab': '\x0b', 'form_feed': '\x0c',
                'file_separator': '\x1c', 'escape': '\x1b', 'delete': '\x7f', 'c1_last': '\x9f'}


@pytest.mark.parametrize('char', list(NOT_IN_A_KEY.values()), ids=list(NOT_IN_A_KEY))
def test_an_ssh_key_with_a_line_break_yaml_knows_is_refused(api, estate, monkeypatch, char):
    """PVE writes each key into the Cloud-Init user data as a bare YAML line ('  - <key>'). A
    comment that breaks the line there adds user data of the customer's own, run as root at
    first boot. CR and LF were refused already, the rest of what breaks a YAML line was not."""
    key = KEY + char + 'runcmd: [[sh, -c, id]]'
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, ssh_key=key)):
        res = portal._create_vm()

    assert res == ({'error': 'Invalid SSH public key'}, 400), res
    estate['cluster_a'].clone_vm.assert_not_called()


def test_an_ssh_key_comment_that_is_not_ascii_is_fine(api, estate, monkeypatch):
    key = KEY + ' J\u00fcrgen@b\u00fcro \u2713'
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, ssh_key=key)):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['success'] is True, res
    assert estate['cluster_a'].update_vm_config.call_args.args[3]['sshkeys'] == quote(key, safe='')


# --- the clone ---------------------------------------------------------------------------------

def test_the_vm_is_cloned_configured_and_granted(api, estate, monkeypatch):
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    rbac.get_vm_acls()   # cached: the grant has to clear it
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
    assert 'cust' in (rbac.get_vm_acls().get('cluster_a', {}).get('105') or {}).get('users', [])


def test_the_grant_names_no_group_an_old_row_on_the_id_named(api, estate, seed, monkeypatch):
    """A row left on the new id (its guest removed outside PegaProx) keeps its groups on a
    write that leaves them out, as a restore of an older backup needs. The grant says no group,
    or every member of the old row's groups got the customer's new VM. MK Dec 2026 (#635)"""
    from pegaprox.core.db import get_db
    seed.vm_acl('cluster_a', 105, ['old'], groups=['Team-Web'])
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res.get('vmid') == 105, res
    row = get_db().get_all_vm_acls()['cluster_a']['105']
    assert (row['users'], row['groups']) == (['cust'], [])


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

def _count_all(tenant_id, counted):
    """Fill counted as the real check_tenant_quota does when every cluster answered."""
    if counted is not None:
        counted.update({cid: {} for cid in cluster_managers if rbac.tenant_counts_cluster(tenant_id, cid)})


@pytest.fixture
def quota(monkeypatch):
    """A tenant with a quota whose check lets the create through; records each check."""
    seen = []

    def check(tenant_id, counted=None, **adds):
        seen.append(dict(adds, portal_lock=portal._tenant_create_lock(tenant_id).locked(),
                         quota_lock=rbac.quota_tenant_lock(tenant_id)._is_owned()))
        _count_all(tenant_id, counted)
        return {'ok': True, 'enforce': 'block', 'violations': [], 'usage': {},
                'quota': {'vms': 10, 'cores': 0, 'memory_gb': 0, 'disk_gb': 0}}
    monkeypatch.setattr(rbac, 'check_tenant_quota', check)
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
    one grow hold for what the clone's row does not show yet, which outlasts the resize wait
    (600 s) still ahead of it."""
    m = estate['cluster_a']
    while_cloning, after_clone, grow_ttl = [], [], []

    def clone(*a, **kw):
        while_cloning.extend((h['adds'], h['vmids'], h['grow']) for h in _holds())
        return {'success': True, 'data': 'UPID:pve1:clone'}

    def configure(*a, **kw):
        after_clone.extend((h['adds'], h['vmids'], h['grow']) for h in _holds())
        grow_ttl.extend(h['until'] - time.time() for h in _holds() if h['grow'])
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
    assert len(grow_ttl) == 1 and grow_ttl[0] > 1200, grow_ttl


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
    assert target_vmid.claimed('cluster_a') == set()
    assert portal._vm_creates_running == {}


@pytest.mark.parametrize('settled', ['finished', 'removed'])
@pytest.mark.parametrize('fail', ['clone_call', 'clone_task'])
def test_a_clone_in_doubt_stays_counted_until_the_cluster_settles_it(api, estate, monkeypatch, quota, fail, settled):
    """A clone whose call or wait failed may still run, and PVE may still finish it. Its size
    stays counted, tied to its VMID: while the cluster lists the VMID below the size asked for,
    what is missing counts; a cluster that shows it at its full size, or lists no such VMID
    (PVE refused the clone or removed a failed one), ends the hold."""
    m = estate['cluster_a']
    if fail == 'clone_call':
        m.clone_vm.return_value = {'success': False, 'error': 'Read timed out'}
    else:
        m._wait_for_task.return_value = False
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, cores=2, memory=2048)):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 500, res
    size = {'vms': 0.0, 'cores': 2.0, 'memory_gb': 2.0, 'disk_gb': 8.0}
    assert [(h['adds'], h['vmids'], h['grow']) for h in _holds()] == [(size, {105}, True)]
    assert target_vmid.claimed('cluster_a') == set()
    # still cloning: PVE lists the VMID, with nothing of its size yet
    cloning = {'cluster_a': {105: {'cores': 0.0, 'memory_gb': 0.0, 'disk_gb': 0.0}}}
    assert rbac._pending_usage('t_cust', cloning) == {'vms': 0, 'cores': 2.0, 'memory_gb': 2.0, 'disk_gb': 8.0}
    rows = {105: {'cores': 2.0, 'memory_gb': 2.0, 'disk_gb': 8.0}} if settled == 'finished' else {}
    assert rbac._pending_usage('t_cust', {'cluster_a': rows}) == {'vms': 0, 'cores': 0.0, 'memory_gb': 0.0,
                                                                  'disk_gb': 0.0}
    assert _holds() == []


def test_a_refused_quota_takes_no_hold_and_no_vmid(api, estate, monkeypatch):
    monkeypatch.setattr(rbac, 'check_tenant_quota', lambda tenant_id, counted=None, **kw: (
        _count_all(tenant_id, counted),
        {'ok': False, 'enforce': 'block', 'violations': ['vms'], 'usage': {'vms': 3}, 'quota': {'vms': 3}})[1])
    monkeypatch.setattr(rbac, '_quota_holds', {})
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 403 and 'vms' in res[0]['error'], res
    assert _holds() == [] and target_vmid.claimed('cluster_a') == set()
    estate['cluster_a'].clone_vm.assert_not_called()


def test_a_quota_in_warn_mode_lets_the_vm_through_and_says_so(api, estate, monkeypatch, audits):
    monkeypatch.setattr(rbac, '_quota_holds', {})
    monkeypatch.setattr(rbac, 'check_tenant_quota', lambda tenant_id, counted=None, **kw: (
        _count_all(tenant_id, counted),
        {'ok': True, 'enforce': 'warn', 'violations': ['cores'], 'usage': {'cores': 5}, 'quota': {'cores': 4}})[1])
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['quota_warning']['violations'] == ['cores'], res
    assert [a for a, _ in audits if a == 'tenant.quota_warning'], audits


@pytest.mark.parametrize('failing', [1, 2], ids=['vm_hold', 'size_hold'])
def test_a_hold_that_fails_is_a_503_and_leaves_nothing(api, estate, monkeypatch, quota, failing):
    """Without its holds a second create could pass the quota while this one clones."""
    real, calls = rbac.quota_hold, []

    def hold(*a, **kw):
        calls.append(1)
        if len(calls) == failing:
            raise RuntimeError('hold failed')
        return real(*a, **kw)
    monkeypatch.setattr(rbac, 'quota_hold', hold)
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert res == UNVERIFIED, res
    estate['cluster_a'].clone_vm.assert_not_called()
    assert _holds() == [] and target_vmid.claimed('cluster_a') == set()


def test_a_grow_hold_that_fails_keeps_the_two_holds(api, estate, monkeypatch, quota):
    """The grow hold is taken before the two holds go, under the quota lock, so a grow hold that
    fails leaves the VM counted until the create ends."""
    real, grow_locked = rbac.quota_hold, []

    def hold(*a, **kw):
        if kw.get('grow'):
            grow_locked.append(rbac.quota_tenant_lock('t_cust')._is_owned())
            raise RuntimeError('hold failed')
        return real(*a, **kw)
    monkeypatch.setattr(rbac, 'quota_hold', hold)
    while_configuring = []
    estate['cluster_a'].update_vm_config.side_effect = lambda *a, **kw: (
        while_configuring.append(len(_holds())), {'success': True})[1]
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['success'] is True, res
    assert grow_locked == [True], grow_locked
    assert while_configuring == [2], while_configuring
    assert _holds() == [] and target_vmid.claimed('cluster_a') == set()


# the real check_tenant_quota from here on

UNVERIFIED = ({'error': 'Cannot verify your quota right now - try again shortly'}, 503)
OTHER_VM = {'vmid': 200, 'type': 'qemu', 'node': 'pve1', 'name': 'cust-old', 'maxcpu': 1,
            'maxmem': 1024 ** 3, 'maxdisk': 8 * 1024 ** 3}


def _quota_tenant(seed, monkeypatch, clusters=('cluster_a', 'cluster_b'), **quota):
    seed.db.save_tenant('t_cust', dict({'name': 't_cust', 'clusters': list(clusters)}, **quota))
    monkeypatch.setattr(rbac, '_quota_holds', {})


@pytest.mark.parametrize('enforce,max_vms,refused', [('block', 5, True), ('warn', 5, False), ('block', 0, False)],
                         ids=['block', 'warn', 'no_quota'])
def test_a_cluster_the_quota_counts_that_did_not_answer(api, estate, seed, monkeypatch, caplog,
                                                        enforce, max_vms, refused):
    """check_tenant_quota counts no guests on a cluster whose guest list did not answer, so a
    blocking quota cannot be checked. A warning quota and no quota let the create through."""
    _quota_tenant(seed, monkeypatch, quota_max_vms=max_vms, quota_enforcement=enforce)
    estate['cluster_b'].get_vm_resources.return_value = UnreadList('timeout')
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    if refused:
        assert res == UNVERIFIED, res
        estate['cluster_a'].clone_vm.assert_not_called()
        assert _holds() == [] and target_vmid.claimed('cluster_a') == set()
        assert any('cluster_b' in r.getMessage() for r in caplog.records if r.levelno == logging.ERROR)
    else:
        assert not isinstance(res, tuple) and res['success'] is True, res


def test_a_cluster_the_quota_does_not_count_may_be_unread(api, estate, seed, monkeypatch):
    _quota_tenant(seed, monkeypatch, clusters=('cluster_a',), quota_max_vms=5, quota_enforcement='block')
    estate['cluster_b'].get_vm_resources.return_value = UnreadList('timeout')
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['success'] is True, res


def test_a_quota_already_exceeded_is_a_403_even_with_a_cluster_unread(api, estate, seed, monkeypatch):
    """Over the quota with what could be read is over it, whatever the unread cluster holds."""
    _quota_tenant(seed, monkeypatch, quota_max_vms=1, quota_enforcement='block')
    estate['cluster_a'].get_vm_resources.return_value = [TEMPLATE_ROW, OTHER_VM]
    estate['cluster_b'].get_vm_resources.return_value = UnreadList('timeout')
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 403 and 'vms' in res[0]['error'], res


@pytest.mark.parametrize('key', ['quota_max_vms', 'quota_max_cores', 'quota_max_memory_gb', 'quota_max_disk_gb'])
def test_a_quota_check_that_failed_open_is_a_503(api, estate, seed, monkeypatch, caplog, key):
    """check_tenant_quota answers an internal error like a tenant without a quota, in warn mode
    whatever the tenant's: what the quota would allow cannot be known. Any one of the four
    quotas makes it a tenant with a quota."""
    _quota_tenant(seed, monkeypatch, quota_enforcement='block', **{key: 5})

    def boom(*a, **kw):
        raise RuntimeError('internal')
    monkeypatch.setattr(rbac, '_pending_usage', boom)
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert res == UNVERIFIED, res
    assert 'check_tenant_quota failed open' in caplog.text
    estate['cluster_a'].clone_vm.assert_not_called()
    assert _holds() == [] and target_vmid.claimed('cluster_a') == set()


def test_a_tenant_table_the_quota_check_cannot_read_is_a_503(api, estate, seed, monkeypatch, caplog):
    """check_tenant_quota answers it like a tenant without a quota. It is read once more for the
    quota check, so it can fail there after the caller's clusters were resolved."""
    _quota_tenant(seed, monkeypatch, quota_max_vms=5, quota_enforcement='block')
    real = rbac.check_tenant_quota

    def check(*a, **kw):
        monkeypatch.setattr(rbac, 'load_tenants', lambda: rbac._Snapshot(unavailable=True))
        return real(*a, **kw)
    monkeypatch.setattr(rbac, 'check_tenant_quota', check)
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert res == UNVERIFIED, res
    assert 'the tenant table could not be read' in caplog.text
    estate['cluster_a'].clone_vm.assert_not_called()


def test_a_create_within_the_quota_clones_with_both_holds(api, estate, seed, monkeypatch):
    _quota_tenant(seed, monkeypatch, quota_max_vms=5, quota_enforcement='block')
    estate['cluster_b'].get_vm_resources.return_value = [OTHER_VM]
    while_cloning = []
    estate['cluster_a'].clone_vm.side_effect = lambda *a, **kw: (
        while_cloning.append(len(_holds())), {'success': True, 'data': 'UPID:pve1:clone'})[1]
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['success'] is True, res
    assert while_cloning == [2], while_cloning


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
    assert target_vmid.claimed('cluster_a') == set()


def test_a_third_create_of_a_tenant_at_once_is_a_429(api, estate, seed, monkeypatch):
    """A tenant without a quota could start any number of full clones, each holding its request
    for up to 40 minutes. Two at once per tenant; another tenant is not held up by them."""
    seed.tenant('t_two', ['cluster_a'])
    seed.user('cust2', role='user', tenant_id='t_two')
    m = estate['cluster_a']
    inner = {}

    def clone(*a, **kw):
        if 'second' not in inner:
            inner['second'] = None
            with _as(api, 'cust', dict(VM_FORM, hostname='web02')):
                inner['second'] = portal._create_vm()
        elif 'third' not in inner:
            # the first and the second are both cloning now
            inner['third'] = None
            inner['running'] = dict(portal._vm_creates_running)
            with _as(api, 'cust', dict(VM_FORM, hostname='web03')):
                inner['third'] = portal._create_vm()
            with _as(api, 'cust2', dict(VM_FORM, hostname='other01')):
                inner['other'] = portal._create_vm()
        return {'success': True, 'data': 'UPID:pve1:clone'}
    m.clone_vm.side_effect = clone
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        first = portal._create_vm()

    assert inner['running'] == {'t_cust': 2}, inner
    assert inner['third'] == ({'error': '2 VMs are already being created for your account - wait until '
                                        'one of them is done', 'code': 'VM_CREATES_BUSY'}, 429), inner
    assert inner['other']['success'] is True, inner
    assert first['success'] is True and inner['second']['success'] is True, (first, inner)
    # the third one cloned nothing: the first, the second and the other tenant's
    assert [c.kwargs['name'] for c in m.clone_vm.call_args_list] == ['web01', 'web02', 'other01']
    assert portal._vm_creates_running == {} and target_vmid.claimed('cluster_a') == set()


@pytest.mark.parametrize('ranged', [False, True], ids=['pve_next_id', 'tenant_range'])
def test_a_vmid_an_esxi_migration_was_promised_is_skipped(api, estate, seed, monkeypatch, ranged):
    """The core registry holds the VMID a migration of this process will create its guest under;
    PVE does not know it yet. The portal create steps over it and leaves the hold alone."""
    if ranged:
        seed.db.save_tenant('t_cust', {'name': 't_cust', 'clusters': ['cluster_a'],
                                       'vmid_range_start': 1000, 'vmid_range_end': 1099})
    promised = 1000 if ranged else 105
    assert target_vmid.claim('cluster_a', promised, 'task:esxi-1', lambda: True) is None
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['vmid'] == promised + 1, res
    assert estate['cluster_a'].clone_vm.call_args.args[3] == promised + 1
    assert target_vmid.holder('cluster_a', promised) == 'task:esxi-1'
    assert target_vmid.claimed('cluster_a') == {promised}


def test_a_vmid_pve_refuses_in_the_range_is_stepped_over(api, estate, seed, monkeypatch):
    """With next-id 'unique' (PVE 9.3) an id used before is refused although no guest has it.
    Taking the lowest id the guest list shows as free would fail every create on it."""
    seed.db.save_tenant('t_cust', {'name': 't_cust', 'clusters': ['cluster_a'],
                                   'vmid_range_start': 1000, 'vmid_range_end': 1099})
    _template_config(estate['cluster_a'], taken=(1000, 1001))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['vmid'] == 1002, res
    assert estate['cluster_a'].clone_vm.call_args.args[3] == 1002


def test_a_vmid_pick_that_cannot_read_the_guests_logs_as_the_portal(api, estate, seed, monkeypatch, caplog):
    """The pick is the ESXi migration's (core/target_vmid); its log line says who asked."""
    seed.db.save_tenant('t_cust', {'name': 't_cust', 'clusters': ['cluster_a'],
                                   'vmid_range_start': 1000, 'vmid_range_end': 1099})
    reads = []

    def rows(max_age=0):
        reads.append(max_age)
        if len(reads) == 1:
            return [TEMPLATE_ROW]   # the template check
        raise ConnectionError('no route to host')
    estate['cluster_a'].get_vm_resources.side_effect = rows
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with caplog.at_level(logging.WARNING), _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert res == ({'error': 'Cannot pick a VM id right now - try again shortly'}, 503), res
    said = [r.getMessage() for r in caplog.records if 'unreadable for a VMID pick' in r.getMessage()]
    assert said == ['[client_portal] guests of cluster_a unreadable for a VMID pick: no route to host'], said
    assert '[V2P]' not in caplog.text


# --- the template's config ---------------------------------------------------------------------

@pytest.mark.parametrize('unread', ['guest_list', 'guest_list_at_the_pick', 'template_config'])
def test_what_cannot_be_read_is_a_503(api, estate, seed, monkeypatch, unread):
    """Not "template not allowed", and no VMID picked from a list that was never read (the range
    start may be taken)."""
    m = estate['cluster_a']
    if unread == 'guest_list':
        m.get_vm_resources.return_value = UnreadList('timeout')
    elif unread == 'guest_list_at_the_pick':
        # the template check reads it first, the VMID pick in the tenant's range after it
        seed.db.save_tenant('t_cust', {'name': 't_cust', 'clusters': ['cluster_a'],
                                       'vmid_range_start': 1000, 'vmid_range_end': 1099})
        reads = []
        m.get_vm_resources.side_effect = lambda max_age=0: (
            reads.append(max_age), [TEMPLATE_ROW] if len(reads) == 1 else UnreadList('timeout'))[1]
    else:
        _template_config(m, status=500)
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    said = {'guest_list': 'Cannot read the templates right now - try again shortly',
            'guest_list_at_the_pick': 'Cannot pick a VM id right now - try again shortly',
            'template_config': 'Cannot read the template right now - try again shortly'}[unread]
    assert res == ({'error': said}, 503), res
    m.clone_vm.assert_not_called()


def test_a_template_without_a_cloudinit_drive_is_refused(api, estate, monkeypatch):
    _template_config(estate['cluster_a'], {k: v for k, v in TEMPLATE_RAW.items() if k != 'ide2'})
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 400 and 'Cloud-Init' in res[0]['error'], res
    estate['cluster_a'].clone_vm.assert_not_called()


@pytest.mark.parametrize('cicustom,refused', [
    ('user=local:snippets/user.yaml', True), ('vendor=local:snippets/v.yaml,user=local:snippets/u.yaml', True),
    ('network=local:snippets/net.yaml', False), ('meta=local:snippets/user=x.yaml', False)],
    ids=['user', 'user_after_vendor', 'network_only', 'user_only_in_a_file_name'])
def test_a_template_with_its_own_user_data_is_refused(api, estate, monkeypatch, cicustom, refused):
    """PVE writes a cicustom user file as the user data instead of the login asked for."""
    _template_config(estate['cluster_a'], dict(TEMPLATE_RAW, cicustom=cicustom))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    if refused:
        assert isinstance(res, tuple) and res[1] == 400 and 'own Cloud-Init user data' in res[0]['error'], res
        estate['cluster_a'].clone_vm.assert_not_called()
    else:
        assert not isinstance(res, tuple) and res['success'] is True, res


def test_the_template_sockets_count_as_vcpus(api, estate, monkeypatch, quota):
    """The clone keeps the template's sockets, so the guest gets cores x sockets vCPUs. The VM is
    set to the sockets that were checked, which the template may have changed since."""
    _template_config(estate['cluster_a'], dict(TEMPLATE_RAW, sockets=2))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, cores=2)):
        refused = portal._create_vm()
    with _as(api, 'cust', dict(VM_FORM, cores=1)):
        res = portal._create_vm()

    assert isinstance(refused, tuple) and refused[1] == 400 and '2 CPU sockets' in refused[0]['error'], refused
    assert not isinstance(res, tuple), res
    assert quota[-1]['add_cores'] == 2, quota
    assert estate['cluster_a'].update_vm_config.call_args.args[3]['sockets'] == 2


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
    """A 3.5 GiB boot disk needs 4 GB, since the create refuses less, and one of max_disk_gb fits.
    A template whose sockets alone exceed the vCPU cap, whose disk is bigger than max_disk_gb,
    with no Cloud-Init drive, with no size= on its boot disk, whose config is no longer marked
    template or that brings its own Cloud-Init user data is not offered: the create refuses every
    form for it."""
    m = estate['cluster_a']
    ids = (9000, 9001, 9002, 9003, 9004, 9005, 9006, 9007)
    m.get_vm_resources.return_value = [dict(TEMPLATE_ROW, vmid=v, name=f'tpl-{v}') for v in ids]
    configs = {9000: dict(TEMPLATE_RAW, scsi0='local-lvm:base-9000-disk-0,size=3584M'),
               9001: dict(TEMPLATE_RAW, sockets=4),
               9002: {k: v for k, v in TEMPLATE_RAW.items() if k != 'ide2'},
               9003: dict(TEMPLATE_RAW, scsi0='local-lvm:base-9003-disk-0,size=40G'),
               9004: dict(TEMPLATE_RAW, scsi0='local-lvm:base-9004-disk-0'),
               9005: dict(TEMPLATE_RAW, scsi0='local-lvm:base-9005-disk-0,size=32G'),
               9006: {k: v for k, v in TEMPLATE_RAW.items() if k != 'template'},
               9007: dict(TEMPLATE_RAW, cicustom='user=local:snippets/user.yaml')}
    m._api_get.side_effect = lambda url, **kw: _ok(data=next(
        (raw for v, raw in configs.items() if url.endswith(f'/qemu/{v}/config')), None))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a', templates=ids))
    with _as(api, 'cust', None):
        out = portal._vm_create_options()

    assert out['templates'] == [
        {'vmid': 9000, 'name': 'tpl-9000', 'disk_gb': 4, 'disk_max_gb': 32, 'other_disks_gb': 0, 'sockets': 1},
        {'vmid': 9005, 'name': 'tpl-9005', 'disk_gb': 32, 'disk_max_gb': 32, 'other_disks_gb': 0, 'sockets': 1}], out
    assert out['max_disk_gb'] == 32


def test_the_disk_cap_is_for_every_disk_of_the_vm(api, estate, monkeypatch):
    """A full clone copies the template's other disks too. max_disk_gb is the whole VM: the form
    offers a template's boot disk up to what its other disks leave, and not at all when they
    leave less than its boot disk."""
    m = estate['cluster_a']
    m.get_vm_resources.return_value = [dict(TEMPLATE_ROW, vmid=v, name=f'tpl-{v}') for v in (9000, 9001)]
    configs = {9000: dict(TEMPLATE_RAW, scsi1='local-lvm:base-9000-disk-1,size=10G'),
               9001: dict(TEMPLATE_RAW, scsi1='local-lvm:base-9001-disk-1,size=30G')}
    m._api_get.side_effect = lambda url, **kw: _ok(data=next(
        (raw for v, raw in configs.items() if url.endswith(f'/qemu/{v}/config')), None))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a', templates=(9000, 9001)))
    with _as(api, 'cust', None):
        out = portal._vm_create_options()

    assert out['templates'] == [{'vmid': 9000, 'name': 'tpl-9000', 'disk_gb': 3, 'disk_max_gb': 22,
                                 'other_disks_gb': 10, 'sockets': 1}], out


@pytest.mark.parametrize('data_gb,disk_gb,said', [
    (10, 22, None),
    (10, 23, 'This template has 10 GB on other disks, so the disk can be at most 22 GB'),
    (30, 3, "This template's disks are larger than the 32 GB allowed - contact your administrator")],
    ids=['fits', 'one_gb_over', 'template_alone_over'])
def test_the_create_counts_the_other_disks_against_the_cap(api, estate, monkeypatch, quota, data_gb, disk_gb, said):
    _template_config(estate['cluster_a'], dict(TEMPLATE_RAW, scsi1=f'local-lvm:base-9000-disk-1,size={data_gb}G'))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', dict(VM_FORM, disk_gb=disk_gb)):
        res = portal._create_vm()

    if said is None:
        assert not isinstance(res, tuple) and res['success'] is True, res
        assert quota[-1]['add_disk_gb'] == 32.0, quota
    else:
        assert res == ({'error': said}, 400), res
        estate['cluster_a'].clone_vm.assert_not_called()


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


def test_the_grant_writes_only_its_own_row(api, estate, seed, monkeypatch):
    """Saving back a whole ACL snapshot would bring back a grant an admin revoked since it was
    read."""
    from pegaprox.core.db import get_db
    db = get_db()
    seed.vm_acl('cluster_a', 200, ['bob'])
    stale = db.get_all_vm_acls()
    db.delete_vm_acl('cluster_a', 200)
    # every ACL read answers what was there before the revoke
    monkeypatch.setattr(db, 'get_all_vm_acls', lambda: stale)
    rbac.invalidate_vm_acls_cache()
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert not isinstance(res, tuple) and res['success'] is True, res
    rows = type(db).get_all_vm_acls(db).get('cluster_a', {})
    assert rows['105']['users'] == ['cust'] and '200' not in rows, rows


def test_a_failed_grant_removes_the_vm_and_leaves_no_row(api, estate, monkeypatch, audits):
    """The customer would never see the VM, and it would count against the tenant's quota. A
    failed commit leaves the row pending, and the next write on that connection must not commit
    the grant of the removed VM."""
    from pegaprox.core.db import get_db
    db = get_db()

    def commit_fails(cluster_id, vmid, data):
        db.conn.execute('INSERT OR REPLACE INTO vm_acls (cluster_id, vmid, users, permissions, inherit_role) '
                        'VALUES (?, ?, ?, ?, 1)', (cluster_id, vmid, json.dumps(data['users']), '[]'))
        raise RuntimeError('database is locked')
    monkeypatch.setattr(db, 'save_vm_acl', commit_fails)
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert res == ({'error': 'VM creation failed (granting access to the VM failed) - try again shortly'}, 500), res
    assert estate['cluster_a'].delete_vm.call_args.args[:3] == ('pve1', 105, 'qemu')
    assert [d for a, d in audits if a == 'portal.vm_create_failed' and 'so it was removed' in d], audits
    db.conn.commit()
    assert '105' not in db.get_all_vm_acls().get('cluster_a', {})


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


TEMPLATE_KEY = quote('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHosterMaintenanceKeyOnlyForTheTestsXyZ hoster', safe='')


@pytest.mark.parametrize('template_key,customer_key,vcpus,delete', [
    (True, False, False, 'sshkeys'), (True, True, False, None),
    (False, False, False, None), (True, False, True, 'sshkeys,vcpus')],
    ids=['template_key_dropped', 'customer_key_replaces', 'no_keys', 'with_vcpus'])
def test_the_template_ssh_keys_do_not_stay_on_the_vm(api, estate, monkeypatch, template_key, customer_key,
                                                      vcpus, delete):
    """The clone keeps the template's sshkeys, which Cloud-Init would authorize next to the
    customer's login: the customer's key replaces them, and without one they are dropped."""
    raw = dict(TEMPLATE_RAW)
    if template_key:
        raw['sshkeys'] = TEMPLATE_KEY
    if vcpus:
        raw.update(cores=2, vcpus=2)
    m = estate['cluster_a']
    _template_config(m, raw)
    form = VM_FORM if customer_key else {k: v for k, v in VM_FORM.items() if k != 'ssh_key'}
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', form):
        res = portal._create_vm()

    assert not isinstance(res, tuple), res
    sent = m.update_vm_config.call_args.args[3]
    assert sent.get('delete') == delete, sent
    assert sent.get('sshkeys') == (quote(KEY, safe='') if customer_key else None), sent


@pytest.mark.parametrize('template_has,clone_has,delete', [
    ({}, {'sshkeys': TEMPLATE_KEY, 'vcpus': 2, 'cores': 2}, 'sshkeys,vcpus'),
    ({'sshkeys': TEMPLATE_KEY}, {}, None)], ids=['added_before_the_clone', 'removed_before_the_clone'])
def test_the_clones_own_config_decides_what_is_taken_out(api, estate, monkeypatch, template_has, clone_has, delete):
    """The template can change between its check and the clone: the clone's config, read after
    the clone, decides which of its keys and vcpus are deleted."""
    m = estate['cluster_a']
    clone = {k: v for k, v in TEMPLATE_RAW.items() if k != 'template'}
    _template_config(m, dict(TEMPLATE_RAW, **template_has), clone=dict(clone, **clone_has))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', {k: v for k, v in VM_FORM.items() if k != 'ssh_key'}):
        res = portal._create_vm()

    assert not isinstance(res, tuple), res
    assert m.update_vm_config.call_args.args[3].get('delete') == delete


@pytest.mark.parametrize('clone', ['user_data', 'no_cloudinit_drive', 'unreadable'])
def test_a_clone_that_cannot_take_the_login_is_removed(api, estate, monkeypatch, audits, clone):
    """A Cloud-Init user data file the template got after its check would replace the customer's
    login, and without the Cloud-Init drive the template lost after its check the login is never
    applied; a clone whose config cannot be read cannot be checked for either."""
    m = estate['cluster_a']
    copied = {k: v for k, v in TEMPLATE_RAW.items() if k != 'template'}
    if clone == 'user_data':
        _template_config(m, clone=dict(copied, cicustom='user=local:snippets/user.yaml'))
    elif clone == 'no_cloudinit_drive':
        _template_config(m, clone={k: v for k, v in copied.items() if k != 'ide2'})
    else:
        m._api_get.side_effect = lambda url, **kw: (
            _nextid(url) if '/cluster/nextid' in url
            else _ok(data=TEMPLATE_RAW if url.endswith('/qemu/9000/config') else None))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 500, res
    m.update_vm_config.assert_not_called()
    assert m.delete_vm.call_args.args[:3] == ('pve1', 105, 'qemu')
    assert [d for a, d in audits if a == 'portal.vm_create_failed' and 'so it was removed' in d], audits
    assert '105' not in rbac.load_vm_acls().get('cluster_a', {})


def test_a_template_that_grew_before_the_clone_is_removed(api, estate, monkeypatch, audits):
    """PVE cannot shrink the clone's boot disk, and the quota holds only the disk asked for."""
    m = estate['cluster_a']
    copied = {k: v for k, v in TEMPLATE_RAW.items() if k != 'template'}
    _template_config(m, clone=dict(copied, scsi0='local-lvm:vm-105-disk-0,size=10G'))
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert isinstance(res, tuple) and res[1] == 500 and 'grew' in res[0]['error'], res
    m.update_vm_config.assert_not_called()
    assert m.delete_vm.call_args.args[:3] == ('pve1', 105, 'qemu')


@pytest.mark.parametrize('change', ['grown', 'added'])
def test_a_template_whose_other_disks_grew_before_the_clone_is_removed(api, estate, monkeypatch, audits, change):
    """The cap and the quota hold counted the other disks as checked; a disk added to the
    template or grown before PVE copied it makes the VM larger than both."""
    m = estate['cluster_a']
    raw = dict(TEMPLATE_RAW, scsi1='local-lvm:base-9000-disk-1,size=2G')
    copied = {k: v for k, v in raw.items() if k != 'template'}
    if change == 'grown':
        copied['scsi1'] = 'local-lvm:vm-105-disk-1,size=20G'
    else:
        copied['scsi2'] = 'local-lvm:vm-105-disk-2,size=20G'
    _template_config(m, raw, clone=copied)
    monkeypatch.setattr(portal, '_load_config', lambda: _cfg('cluster_a'))
    with _as(api, 'cust', VM_FORM):
        res = portal._create_vm()

    assert res == ({'error': "VM creation failed (the template's other disks grew after it was checked, so the "
                             "VM is larger than allowed) - try again shortly"}, 500), res
    m.update_vm_config.assert_not_called()
    assert m.delete_vm.call_args.args[:3] == ('pve1', 105, 'qemu')
    assert [d for a, d in audits if a == 'portal.vm_create_failed' and 'so it was removed' in d], audits
