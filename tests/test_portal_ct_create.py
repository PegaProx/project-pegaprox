"""Client Portal: the container create form.

The customer picks a whitelisted template, cores, memory, disk, a hostname and the root
password; the hoster's ct_create config fixes the rest. These tests check what the form
refuses before anything reaches PVE: a number that is not finite (JSON's Infinity) and a
password shaped like a crypt() hash, which PVE would store as that hash. That an SSH key sent
along never reaches PVE: the form has no key field. That the container's id comes from the
tenant's VMID range (PVE's next id without one), held in the core registry until PVE has the
container, past ids another create holds. That the container is granted in one ACL row. And
that the quota counts the container from the check on: two holds under rbac.quota_tenant_lock, as the
portal VM create takes them, the size traded for a grow hold once PVE has the container. A
quota that cannot be checked (the check failed open, or could not read the tenant table; a
cluster it counts did not answer, in block mode) is a 503, as for the VM create.
"""
import contextlib
from unittest.mock import MagicMock

import pytest

import plugins.client_portal as portal
from pegaprox.core import target_vmid
from pegaprox.utils import rbac


CT_FORM = {'template': 'local:vztmpl/debian-13.tar.zst', 'cores': 1, 'memory': 512,
           'disk_gb': 8, 'hostname': 'web01', 'password': 'hunter2hunter2'}


def _cfg():
    return {
        'allow_ct_create': True,
        'ct_create': {
            'cluster_id': 'cluster_a', 'node': 'pve1', 'storage': 'local-lvm', 'bridge': 'vmbr0',
            'templates': ['local:vztmpl/debian-13.tar.zst'],
            'max_cores': 2, 'max_memory_mb': 2048, 'max_disk_gb': 16,
        },
    }


@contextlib.contextmanager
def _as(api, username, body):
    from flask import request as _rq
    with api.app.test_request_context('/', base_url='http://localhost', json=body):
        _rq.session = {'user': username, 'role': 'user'}
        yield


def _answer(status=200, data=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = {'data': data}
    r.text = ''
    return r


def _nextid(taken=()):
    """PVE's GET /cluster/nextid: 200 as the next id, and with ?vmid=N a 400 for an id it
    refuses (taken), else N."""
    def get(url, **kw):
        if '/cluster/nextid' not in url:
            return _answer(404)
        if '?vmid=' in url:
            v = int(url.rsplit('=', 1)[1])
            return _answer(400) if v in taken else _answer(data=str(v))
        return _answer(data='200')
    return get


@pytest.fixture
def mgr(api, seed, monkeypatch):
    seed.db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                       VALUES ('cluster_a', 'cluster_a', '10.0.0.1', 'root@pam', 'x')''')
    seed.tenant('t_cust', ['cluster_a'])
    seed.user('cust', role='user', tenant_id='t_cust')
    m = api.make_fake_manager('cluster_a')
    m.is_connected = True
    m.host, m.api_port = '10.0.0.1', 8006
    m.get_vm_resources.return_value = []
    m._api_get.side_effect = _nextid()
    m.create_container.return_value = {'success': True, 'vmid': 200, 'task': 'UPID:pve1:create'}
    api.set_manager('cluster_a', m)
    import pegaprox.utils.rbac as rbac
    monkeypatch.setattr(rbac, 'tenants_db', {}, raising=False)
    monkeypatch.setattr(portal, '_load_config', _cfg)
    target_vmid.reset_for_tests()
    yield m
    target_vmid.reset_for_tests()


def test_the_form_as_sent_creates_the_container(api, mgr):
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert not isinstance(res, tuple) and res['success'] is True and res['vmid'] == 200, res
    assert mgr.create_container.call_args.args[1]['password'] == 'hunter2hunter2'
    assert _holds() == []      # no quota, nothing to hold


@pytest.mark.parametrize('value', [float('inf'), float('-inf'), float('nan')], ids=['inf', 'minus_inf', 'nan'])
@pytest.mark.parametrize('field', ['cores', 'memory', 'disk_gb'])
def test_a_number_that_is_not_finite_is_a_400(api, mgr, field, value):
    """JSON's Infinity reaches the form as float('inf'), which int() answers with OverflowError."""
    with _as(api, 'cust', dict(CT_FORM, **{field: value})):
        res = portal._create_ct()

    assert res == ({'error': 'Cores / memory / disk must be numbers'}, 400), res
    mgr.create_container.assert_not_called()


@pytest.mark.parametrize('password', ['$6$abcdefgh$xyz', '$1$salt$hash', '$2$10$abcdefghijklmnop',
                                      '$5$salt$hashvalue'],
                         ids=['sha512', 'md5', 'bcrypt', 'sha256'])
def test_a_password_shaped_like_a_hash_is_refused(api, mgr, password):
    """pve-container sets a root password shaped like a crypt() hash as that hash, so the
    customer could never log in with what they typed."""
    with _as(api, 'cust', dict(CT_FORM, password=password)):
        res = portal._create_ct()

    assert res == ({'error': 'Password must not look like a password hash (such as one that starts with $6$)'},
                   400), res
    mgr.create_container.assert_not_called()


@pytest.mark.parametrize('field', ['ssh_key', 'ssh_public_keys'])
@pytest.mark.parametrize('char', ['\x85', '\u2028', '\u2029', '\x0b'],
                         ids=['nel', 'line_separator', 'paragraph_separator', 'vertical_tab'])
def test_the_container_form_passes_no_ssh_key_on(api, mgr, field, char):
    """The portal VM form refuses a key line that YAML or a control character would break. The
    container form has no key field: the root password is the login, and a key sent along
    anyway never reaches create_container, which would hand it to PVE."""
    key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG2ZJIBiWHI6Ni8irVLL5jlM2abNk1r1dj9Bz+iWkA7D lab' + char + 'x'
    with _as(api, 'cust', dict(CT_FORM, **{field: key})):
        res = portal._create_ct()

    assert not isinstance(res, tuple) and res['success'] is True, res
    sent = mgr.create_container.call_args.args[1]
    assert not {'ssh_key', 'ssh_public_keys', 'ssh-public-keys'} & set(sent), sent


# --- the quota holds -----------------------------------------------------------------------------

OTHER = {'vmid': 150, 'type': 'lxc', 'node': 'pve1', 'name': 'old', 'maxcpu': 1,
         'maxmem': 1024 ** 3, 'maxdisk': 8 * 1024 ** 3}
# what the cluster shows of the new container while PVE's task runs: its config is there,
# locked, without the size it gets at the end
CT_STARTED = {'vmid': 200, 'type': 'lxc', 'node': 'pve1', 'name': 'web01', 'maxcpu': 0,
              'maxmem': 512 * 1024 ** 2, 'maxdisk': 0}
CT_DONE = dict(CT_STARTED, maxcpu=1, maxmem=2 * 1024 ** 3, maxdisk=8 * 1024 ** 3)


def _holds():
    return [h for h in rbac._quota_holds.values() if h['tenant'] == 't_cust']


def _with_quota(seed, **quota):
    seed.db.save_tenant('t_cust', dict({'name': 't_cust', 'clusters': ['cluster_a'],
                                        'quota_enforcement': 'block'}, **quota))


def _fits(mem_gb):
    """What another create of the tenant that adds mem_gb would hear from the quota now: its
    check runs under the tenant's quota lock, as every create's does (only such a check ends
    a hold the cluster shows done)"""
    with rbac.quota_tenant_lock('t_cust'):
        return rbac.check_tenant_quota('t_cust', add_vms=0, add_mem_gb=mem_gb)['ok']


def test_the_container_counts_from_the_check_until_the_cluster_shows_its_size(api, mgr, seed):
    """A dashboard create, a clone or a portal VM create of the tenant that checks while this one
    runs must count the container: before PVE answers, and after it until the cluster shows the
    container at its size."""
    _with_quota(seed, quota_max_memory_gb=3)
    mgr.get_vm_resources.return_value = [OTHER]
    during = []

    def create(node, config):
        during.append(_fits(0.5))
        mgr.get_vm_resources.return_value = [OTHER, CT_STARTED]
        return {'success': True, 'vmid': 200, 'task': 'UPID:pve1:create'}
    mgr.create_container.side_effect = create
    with _as(api, 'cust', dict(CT_FORM, memory=2048)):
        res = portal._create_ct()

    assert not isinstance(res, tuple) and res['success'] is True, res
    # 1 GB in use and 2 GB held: half a GB more is over 3 GB
    assert during == [False]
    # the cluster shows the container with 512 MB so far, the grow hold the other 1.5 GB
    assert _fits(0.5) is False
    assert [(h['vmids'], h['grow']) for h in _holds()] == [({200}, True)]
    # PVE's task is done: the row has all of it and the hold goes
    mgr.get_vm_resources.return_value = [OTHER, CT_DONE]
    assert _fits(0.0) is True and _holds() == []


def test_the_check_and_the_holds_are_under_the_quota_lock_and_the_create_is_not(api, mgr, seed, monkeypatch):
    """The lock the dashboard create, the clone and the blueprint deploy take for their check."""
    _with_quota(seed, quota_max_vms=5)
    real, locked, during = rbac.check_tenant_quota, [], []

    def check(*a, **kw):
        locked.append(rbac.quota_tenant_lock('t_cust')._is_owned())
        return real(*a, **kw)
    monkeypatch.setattr(rbac, 'check_tenant_quota', check)
    mgr.create_container.side_effect = lambda node, config: (
        during.append((rbac.quota_tenant_lock('t_cust')._is_owned(), len(_holds()))),
        {'success': True, 'vmid': 200, 'task': 'UPID:pve1:create'})[1]
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert not isinstance(res, tuple) and res['success'] is True, res
    assert locked == [True] and during == [(False, 2)], (locked, during)


@pytest.mark.parametrize('fail', ['refused', 'exception', 'cluster_gone'])
def test_a_create_that_fails_leaves_no_hold(api, mgr, seed, fail):
    _with_quota(seed, quota_max_vms=5)
    if fail == 'refused':
        mgr.create_container.return_value = {'success': False, 'error': 'storage full'}
    elif fail == 'exception':
        mgr.create_container.side_effect = RuntimeError('boom')
    else:
        mgr.is_connected = False
    with _as(api, 'cust', CT_FORM):
        if fail == 'exception':
            with pytest.raises(RuntimeError):
                portal._create_ct()
        else:
            res = portal._create_ct()
            assert isinstance(res, tuple) and res[1] in (500, 503), res

    assert _holds() == []
    assert target_vmid.claimed('cluster_a') == set()


# --- the container's id --------------------------------------------------------------------------

def _range(seed, start=3000, end=3099, **quota):
    seed.db.save_tenant('t_cust', dict({'name': 't_cust', 'clusters': ['cluster_a'],
                                        'vmid_range_start': start, 'vmid_range_end': end}, **quota))


def _create_as_asked(mgr):
    """create_container as the manager does it: under the id asked for, else PVE's next one (200
    here). Records who held the id here while PVE created the container."""
    held = []

    def create(node, config):
        vmid = config.get('vmid') or 200
        held.append(target_vmid.holder('cluster_a', vmid))
        return {'success': True, 'vmid': vmid, 'task': 'UPID:pve1:create'}
    mgr.create_container.side_effect = create
    return held


def test_the_container_id_comes_from_the_tenant_range(api, mgr, seed):
    """PVE's next id (200 here) knows nothing of the tenant's range: the container would land
    outside it, maybe inside another tenant's."""
    _range(seed)
    mgr.get_vm_resources.return_value = [{'vmid': 3000, 'type': 'lxc', 'node': 'pve1'}]
    held = _create_as_asked(mgr)
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert not isinstance(res, tuple) and res['vmid'] == 3001, res
    assert len(held) == 1 and str(held[0]).startswith('portal-ct:'), held
    assert target_vmid.claimed('cluster_a') == set()


def test_without_a_range_the_container_takes_the_cluster_next_id(api, mgr):
    held = _create_as_asked(mgr)
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert not isinstance(res, tuple) and res['vmid'] == 200, res
    assert str(held[0]).startswith('portal-ct:') and target_vmid.claimed('cluster_a') == set()


@pytest.mark.parametrize('ranged', [False, True], ids=['pve_next_id', 'tenant_range'])
@pytest.mark.parametrize('owner', ['task:esxi-1', 'portal-vm:6f1c'], ids=['esxi_migration', 'portal_vm_create'])
def test_an_id_another_create_holds_is_skipped(api, mgr, seed, ranged, owner):
    """An ESXi migration or a portal VM create that is still cloning holds an id PVE does not
    know yet."""
    if ranged:
        _range(seed)
    promised = 3000 if ranged else 200
    assert target_vmid.claim('cluster_a', promised, owner, lambda: True) is None
    _create_as_asked(mgr)
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert not isinstance(res, tuple) and res['vmid'] == promised + 1, res
    assert target_vmid.holder('cluster_a', promised) == owner
    assert target_vmid.claimed('cluster_a') == {promised}


def test_an_id_pve_refuses_in_the_range_is_stepped_over(api, mgr, seed):
    _range(seed)
    mgr._api_get.side_effect = _nextid(taken=(3000, 3001))
    _create_as_asked(mgr)
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert not isinstance(res, tuple) and res['vmid'] == 3002, res


def test_a_full_range_is_a_403_and_creates_nothing(api, mgr, seed):
    _range(seed, 3000, 3001, quota_enforcement='block', quota_max_vms=5)
    mgr.get_vm_resources.return_value = [{'vmid': v, 'type': 'lxc', 'node': 'pve1'} for v in (3000, 3001)]
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert res == ({'error': 'No free container id left in your range - contact your administrator'}, 403), res
    mgr.create_container.assert_not_called()
    assert _holds() == [] and target_vmid.claimed('cluster_a') == set()


def test_a_guest_list_that_cannot_be_read_picks_no_id_in_the_range(api, mgr, seed, caplog):
    """Not the range's first id: it may be taken."""
    from pegaprox.core.manager import UnreadList
    _range(seed)
    mgr.get_vm_resources.return_value = UnreadList('timeout')
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert res == ({'error': 'Cannot pick a container id right now - try again shortly'}, 503), res
    mgr.create_container.assert_not_called()
    assert 'no id for a container of tenant' in caplog.text


# --- the grant ---------------------------------------------------------------------------------------

def test_the_grant_writes_only_its_own_row(api, mgr, seed, monkeypatch):
    """Saving back a whole ACL snapshot brought back a grant an admin revoked since it was read."""
    from pegaprox.core.db import get_db
    db = get_db()
    seed.vm_acl('cluster_a', 150, ['bob'])
    stale = db.get_all_vm_acls()
    db.delete_vm_acl('cluster_a', 150)
    # every ACL read answers what was there before the revoke
    monkeypatch.setattr(db, 'get_all_vm_acls', lambda: stale)
    rbac.invalidate_vm_acls_cache()
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert not isinstance(res, tuple) and res['success'] is True, res
    rows = type(db).get_all_vm_acls(db).get('cluster_a', {})
    assert rows['200']['users'] == ['cust'] and '150' not in rows, rows


def test_the_grant_names_no_group_an_old_row_on_the_id_named(api, mgr, seed):
    """As for a VM: the grant says no group, or the groups of a row left on the id got the
    customer's container. MK Dec 2026 (#635)"""
    from pegaprox.core.db import get_db
    seed.vm_acl('cluster_a', 200, ['old'], groups=['Team-Web'])
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert not isinstance(res, tuple) and res['success'] is True, res
    row = get_db().get_all_vm_acls()['cluster_a']['200']
    assert (row['users'], row['groups']) == (['cust'], [])


def test_a_failed_grant_is_said_and_audited_and_leaves_no_row(api, mgr, monkeypatch):
    """The customer would never see the container, and was told it was created. It cannot be
    removed while PVE's task runs, so the hoster learns of it from the audit log."""
    import json
    import pegaprox.utils.audit as audit
    from pegaprox.core.db import get_db
    db = get_db()
    audits = []
    monkeypatch.setattr(audit, 'log_audit', lambda user, action, details=None, **kw: audits.append((action, details)))

    def commit_fails(cluster_id, vmid, data):
        db.conn.execute('INSERT OR REPLACE INTO vm_acls (cluster_id, vmid, users, permissions, inherit_role) '
                        'VALUES (?, ?, ?, ?, 1)', (cluster_id, vmid, json.dumps(data['users']), '[]'))
        raise RuntimeError('database is locked')
    monkeypatch.setattr(db, 'save_vm_acl', commit_fails)
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert res == ({'error': 'The container was created (CT 200), but it could not be added to your account - '
                             'contact your administrator'}, 500), res
    assert [d for a, d in audits if a == 'portal.ct_create_failed' and 'left without an owner' in d], audits
    assert not [a for a, _ in audits if a == 'portal.ct_created'], audits
    db.conn.commit()
    assert '200' not in db.get_all_vm_acls().get('cluster_a', {})


# --- a quota that cannot be checked ---------------------------------------------------------------

UNVERIFIED = ({'error': 'Cannot verify your quota right now - try again shortly'}, 503)


@pytest.mark.parametrize('key', ['quota_max_vms', 'quota_max_cores', 'quota_max_memory_gb', 'quota_max_disk_gb'])
def test_a_quota_check_that_failed_open_is_a_503(api, mgr, seed, monkeypatch, caplog, key):
    """check_tenant_quota answers an internal error like a tenant without a quota, in warn mode
    whatever the tenant's. The container went through on that; the VM create answers 503."""
    _with_quota(seed, **{key: 5})

    def boom(*a, **kw):
        raise RuntimeError('internal')
    monkeypatch.setattr(rbac, '_pending_usage', boom)
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert res == UNVERIFIED, res
    assert 'check_tenant_quota failed open' in caplog.text
    mgr.create_container.assert_not_called()
    assert _holds() == []


def test_a_tenant_table_the_quota_check_cannot_read_is_a_503(api, mgr, seed, monkeypatch, caplog):
    _with_quota(seed, quota_max_vms=5)
    real = rbac.check_tenant_quota

    def check(*a, **kw):
        monkeypatch.setattr(rbac, 'load_tenants', lambda: rbac._Snapshot(unavailable=True))
        return real(*a, **kw)
    monkeypatch.setattr(rbac, 'check_tenant_quota', check)
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert res == UNVERIFIED, res
    assert 'the tenant table could not be read' in caplog.text
    mgr.create_container.assert_not_called()


@pytest.mark.parametrize('enforce,max_vms,refused', [('block', 5, True), ('warn', 5, False), ('block', 0, False)],
                         ids=['block', 'warn', 'no_quota'])
def test_a_cluster_the_quota_counts_that_did_not_answer(api, mgr, seed, caplog, enforce, max_vms, refused):
    """check_tenant_quota counts no guests on a cluster whose guest list did not answer, so a
    blocking quota cannot be checked. A warning quota and no quota let the container through."""
    from pegaprox.core.manager import UnreadList
    seed.db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                       VALUES ('cluster_b', 'cluster_b', '10.0.0.2', 'root@pam', 'x')''')
    other = api.make_fake_manager('cluster_b')
    other.is_connected = True
    other.get_vm_resources.return_value = UnreadList('timeout')
    api.set_manager('cluster_b', other)
    seed.db.save_tenant('t_cust', {'name': 't_cust', 'clusters': ['cluster_a', 'cluster_b'],
                                   'quota_enforcement': enforce, 'quota_max_vms': max_vms})
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    if refused:
        assert res == UNVERIFIED, res
        mgr.create_container.assert_not_called()
        assert _holds() == []
        assert any('cluster_b' in r.getMessage() and 'container' in r.getMessage()
                   for r in caplog.records if r.levelname == 'ERROR'), caplog.text
    else:
        assert not isinstance(res, tuple) and res['success'] is True, res
