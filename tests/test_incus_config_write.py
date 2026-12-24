"""The config writes of an Incus guest (core/incus_config.py) on the protocol fake: the whole
InstancePut goes out with If-Match, the volatile keys as they were read; a key goes by that
PUT and never by a PATCH (which keeps what it is not given and cannot take a device away);
a 412 reads the guest again and writes on what it found, a second
one is a 409 INCUS_CHANGED; nothing is read or written without a caller, nor what the policy
refuses; the keys of Proxmox VE that Incus has are translated; a rename goes alone to
rename_vm; an operation that fails says why, one that is still running is a task; a guest
made again under its name is not written; and without an ETag the name is checked after
the write (PEG-FD-42).

MK Dec 2026 (#542)
"""
import pytest

from _incus_env import manager_from_db, store, trusted_identity
from _incus_fake import IncusFake, _etag
from pegaprox.core import incus_config
from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import instance_path, valid_operation_id

CID = 'inc0cfgw'
ADMIN = pol.Caller(pol.ADMIN, 'root', CID)
USER = pol.Caller(pol.USER, 'alice', CID)
CONFINED = pol.Caller(pol.CONFINED, 'bob', CID)


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_instance('web1', location='incus1', config={'limits.memory': '1GiB', 'user.note': 'kept'},
                   devices={'data': {'type': 'disk', 'source': '/srv/data', 'path': '/data'}})
    f.add_instance('vm1', itype='virtual-machine', status='Stopped', location='incus1')
    yield f
    f.stop()


@pytest.fixture
def mgr(db, fake):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    yield m
    m.stop()


def _vmid(mgr, name):
    return next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == name)


def _writes(fake):
    return [c for c in fake.calls if c.method not in ('GET',)]


def test_a_limit_goes_out_as_the_whole_instance_with_if_match(mgr, fake):
    inst = fake.instance('web1')
    before = {k: v for k, v in inst['config'].items()}
    tag = _etag(inst)
    vmid = _vmid(mgr, 'web1')
    fake.clear_calls()
    got = mgr.update_vm_config('incus1', vmid, 'lxc', {'limits.cpu': '2'}, caller=USER)
    assert got == {'success': True, 'message': 'Config updated'}, got
    (put,) = _writes(fake)
    assert put.method == 'PUT' and put.path == '/1.0/instances/web1' and put.query.get('project') == 'default'
    assert put.headers.get('If-Match') == f'"{tag}"'
    body = put.json
    # the whole InstancePut: what is not changed goes back as it was read, volatile keys too
    assert body['config'] == dict(before, **{'limits.cpu': '2'})
    assert body['devices'] == {'data': {'type': 'disk', 'source': '/srv/data', 'path': '/data'}}
    assert body['profiles'] == ['default'] and body['ephemeral'] is False and body['architecture'] == 'x86_64'
    assert fake.instance('web1')['config']['limits.cpu'] == '2'
    assert fake.instance('web1')['config']['volatile.uuid'] == before['volatile.uuid']


def test_a_key_goes_by_put_not_patch(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.clear_calls()
    got = mgr.update_vm_config('incus1', vmid, 'lxc', {'delete': 'memory,user.note'}, caller=CONFINED)
    assert got['success'], got
    (put,) = _writes(fake)
    assert put.method == 'PUT' and put.headers.get('If-Match')
    # the key is not in the body: a PUT replaces the local config, nothing is sent as ""
    assert 'limits.memory' not in put.json['config'] and 'user.note' not in put.json['config']
    cfg = fake.instance('web1')['config']
    assert 'limits.memory' not in cfg and 'user.note' not in cfg
    # why one PUT for every write: a PATCH keeps what it is not given (instance_patch.go
    # merges the local config and devices back in), and it cannot take a device away at
    # all, a null device is a 400 (lab, Incus 7.0.2)
    from pegaprox.core.incus_client import IncusError
    with pytest.raises(IncusError) as e:
        mgr._client.patch(instance_path('web1'), {'devices': {'data': None}}, project='default')
    assert e.value.status == 400 and 'data' in fake.instance('web1')['devices']


def test_a_412_reads_the_guest_again_and_writes_on_what_it_found(mgr, fake, monkeypatch):
    vmid = _vmid(mgr, 'web1')
    client = mgr._client
    real = client.put
    seen = []

    def put(path, body=None, **kw):
        if not seen:
            # someone else writes in between: the ETag read is stale now
            fake.instance('web1')['config']['user.other'] = 'theirs'
        seen.append(kw.get('etag'))
        return real(path, body, **kw)
    monkeypatch.setattr(client, 'put', put)
    got = mgr.update_vm_config('incus1', vmid, 'lxc', {'limits.cpu': '3'}, caller=ADMIN)
    assert got['success'], got
    assert len(seen) == 2 and seen[0] != seen[1]
    cfg = fake.instance('web1')['config']
    assert cfg['limits.cpu'] == '3' and cfg['user.other'] == 'theirs', 'the change of the other one stays'


def test_a_second_412_is_a_409_changed(mgr, fake, monkeypatch):
    vmid = _vmid(mgr, 'web1')
    client = mgr._client
    real = client.put
    n = []

    def put(path, body=None, **kw):
        n.append(1)
        fake.instance('web1')['config'][f'user.other{len(n)}'] = 'theirs'
        return real(path, body, **kw)
    monkeypatch.setattr(client, 'put', put)
    got = mgr.update_vm_config('incus1', vmid, 'lxc', {'limits.cpu': '3'}, caller=ADMIN)
    assert got['success'] is False and got['code'] == incus_config.CHANGED and got['http_status'] == 409, got
    assert len(n) == 2 and 'limits.cpu' not in fake.instance('web1')['config']


WRITES = [
    ('update_vm_config', ('incus1', None, 'lxc', {'limits.cpu': '2'})),
    ('resize_vm_disk', ('incus1', None, 'lxc', 'root', '+1G')),
    ('add_disk', ('incus1', None, 'lxc', {'storage': 'local', 'volume': 'data1'})),
    ('remove_disk', ('incus1', None, 'lxc', 'data', True)),
    ('set_cdrom', ('incus1', None, 'local/alpine.iso', 'ide2')),
    ('add_network', ('incus1', None, 'lxc', {'network': 'incusbr0'})),
    ('update_network', ('incus1', None, 'lxc', 'eth0', {'mtu': '1400'})),
    ('remove_network', ('incus1', None, 'lxc', 'eth0')),
]


@pytest.mark.parametrize('name,args', WRITES, ids=[w[0] for w in WRITES])
def test_without_a_caller_nothing_is_read_nor_written(mgr, fake, name, args):
    vmid = _vmid(mgr, 'web1')
    args = tuple(vmid if a is None else a for a in args)
    fake.clear_calls()
    for caller in (None, pol.Caller(pol.PORTAL, 'p', CID), pol.Caller(pol.ADMIN, 'root', 'inc0other'),
                   {'kind': 'admin'}):
        kw = {} if caller is None else {'caller': caller}
        got = getattr(mgr, name)(*args, **kw)
        assert got == {'success': False, 'error': 'Permission denied', 'code': pol.NO_CALLER,
                       'http_status': 403}, (name, caller)
    assert fake.calls == []


def test_what_the_policy_refuses_is_not_written(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.clear_calls()
    for caller, body, code in ((USER, {'security.privileged': 'true'}, pol.KEY_REFUSED),
                               (CONFINED, {'cloud-init.user-data': '#cloud-config'}, pol.KEY_REFUSED),
                               (USER, {'user.user-data': '#cloud-config'}, pol.KEY_REFUSED),
                               (ADMIN, {'raw.lxc': 'lxc.cap.drop='}, pol.KEY_REFUSED),
                               (ADMIN, {'volatile.uuid': '00000000-0000-4000-8000-000000000000'}, pol.KEY_REFUSED),
                               (USER, {'profiles': ['default', 'gpu']}, pol.ADMIN_ONLY)):
        got = mgr.update_vm_config('incus1', vmid, 'lxc', body, caller=caller)
        assert got['success'] is False and got['code'] == code and got['http_status'] == 403, (body, got)
    assert _writes(fake) == []
    # one the guest has that a user may not set may not be taken away by them either
    fake.instance('web1')['config']['security.nesting'] = 'true'
    got = mgr.update_vm_config('incus1', vmid, 'lxc', {'delete': 'security.nesting'}, caller=USER)
    assert got['code'] == pol.KEY_REFUSED and fake.instance('web1')['config']['security.nesting'] == 'true'


def test_the_keys_of_proxmox_ve_that_incus_has_are_translated(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    got = mgr.update_vm_config('incus1', vmid, 'lxc', {'cores': 2, 'memory': '2048', 'onboot': 1, 'protection': '1',
                                                       'digest': 'abc'}, caller=USER)
    assert got['success'], got
    cfg = fake.instance('web1')['config']
    assert (cfg['limits.cpu'], cfg['limits.memory'], cfg['boot.autostart'], cfg['security.protection.delete']) \
        == ('2', '2048MiB', 'true', 'true')
    assert mgr.update_vm_config('incus1', vmid, 'lxc', {'delete': 'cores,onboot'}, caller=USER)['success']
    cfg = fake.instance('web1')['config']
    assert 'limits.cpu' not in cfg and 'boot.autostart' not in cfg and cfg['limits.memory'] == '2048MiB'
    for bad in ({'cores': 0}, {'memory': 'lots'}, {'onboot': 'maybe'}, {'tags': 'a;b'}, {'net0': 'virtio'},
                {'limits.cpu': ['1']}, {'devices': {}}, {'limits.cpu': '1', 'delete': 'limits.cpu'}, ['x']):
        got = mgr.update_vm_config('incus1', vmid, 'lxc', bad, caller=ADMIN)
        assert got['success'] is False and got['http_status'] == 400, (bad, got)


def test_the_description_is_written_and_nothing_to_change_writes_nothing(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    assert mgr.update_vm_config('incus1', vmid, 'lxc', {'description': 'front end'}, caller=CONFINED)['success']
    assert fake.instance('web1')['description'] == 'front end'
    fake.clear_calls()
    got = mgr.update_vm_config('incus1', vmid, 'lxc', {'description': 'front end', 'user.note': 'kept'},
                               caller=CONFINED)
    assert got == {'success': True, 'message': 'Nothing to change'} and _writes(fake) == []


def test_a_rename_goes_alone_to_rename_vm(mgr, fake, monkeypatch):
    vmid = _vmid(mgr, 'web1')
    # its own name is no change, the rest is written
    assert mgr.update_vm_config('incus1', vmid, 'lxc', {'name': 'web1', 'limits.cpu': '2'}, caller=USER)['success']
    got = mgr.update_vm_config('incus1', vmid, 'lxc', {'name': 'web9', 'limits.cpu': '3'}, caller=USER)
    assert got['http_status'] == 400 and fake.instance('web1')['config']['limits.cpu'] == '2'
    assert mgr.update_vm_config('incus1', vmid, 'lxc', {'name': 'bad_name'}, caller=USER)['http_status'] == 400
    # MK Dec 2026 - rename_vm is there since S4 (tests/test_incus_clone_delete_rename.py): the
    # write hands the name to it as it is
    assert callable(getattr(mgr, 'rename_vm', None))
    calls = []
    monkeypatch.setattr(mgr, 'rename_vm', lambda *a, **kw: calls.append((a, kw)) or {'success': True, 'data': 'op'},
                        raising=False)
    assert mgr.update_vm_config('incus1', vmid, 'lxc', {'name': 'web9'}, caller=USER) == {'success': True,
                                                                                         'data': 'op'}
    assert calls == [(('incus1', vmid, 'lxc', 'web9'), {'caller': USER})]


def test_the_profile_list_is_written_for_an_admin(mgr, fake):
    fake.add_profile('extra', devices={})
    vmid = _vmid(mgr, 'web1')
    got = mgr.update_vm_config('incus1', vmid, 'lxc', {'profiles': ['default', 'extra']}, caller=ADMIN)
    assert got['success'], got
    assert fake.instance('web1')['profiles'] == ['default', 'extra']


def test_an_operation_that_fails_says_why(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.plan_operation(outcome='failure', err='Invalid config: Invalid value for limits.cpu "999"')
    got = mgr.update_vm_config('incus1', vmid, 'lxc', {'limits.cpu': '999'}, caller=ADMIN)
    assert got['success'] is False and got['http_status'] == 400 and 'Invalid value for limits.cpu' in got['error']


def test_an_operation_still_running_is_a_task(mgr, fake, monkeypatch):
    monkeypatch.setattr(incus_config, 'CONFIG_WAIT', 0.3)
    vmid = _vmid(mgr, 'web1')
    fake.plan_operation(hold=True)
    got = mgr.update_vm_config('incus1', vmid, 'lxc', {'limits.cpu': '2'}, caller=ADMIN)
    assert got['success'] is True and valid_operation_id(got['task']), got
    assert 'still applying' in got['message']
    row = next(t for t in mgr.get_tasks() if t['upid'] == got['task'])
    assert row['vmid'] == vmid and row['status'] == 'running'
    fake.finish_operation(got['task'])


def test_a_guest_made_again_under_its_name_is_not_written(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.instance('web1')['status'] = 'Stopped'
    fake.delete_instance('web1')
    fake.add_instance('web1', location='incus1')
    fake.clear_calls()
    got = mgr.update_vm_config('incus1', vmid, 'lxc', {'limits.cpu': '2'}, caller=ADMIN)
    assert got['success'] is False and got['http_status'] == 404
    assert _writes(fake) == [] and 'limits.cpu' not in fake.instance('web1')['config']


def test_without_an_etag_the_name_is_checked_after_the_write(mgr, fake, monkeypatch):
    """PEG-FD-42: a PUT without If-Match goes by the name alone. Another instance under it
    once the write ended is said and audited."""
    vmid = _vmid(mgr, 'web1')
    client = mgr._client
    real_get, real_put = client.get_etag, client.put
    monkeypatch.setattr(client, 'get_etag', lambda path, **kw: (real_get(path, **kw)[0], None))

    def put(path, body=None, **kw):
        assert kw.get('etag') is None
        resp = real_put(path, body, **kw)
        fake.settle()
        fake.instance('web1')['status'] = 'Stopped'
        fake.delete_instance('web1')
        fake.add_instance('web1', location='incus1')
        return resp
    monkeypatch.setattr(client, 'put', put)
    audited = []
    import pegaprox.utils.audit as audit
    monkeypatch.setattr(audit, 'log_audit', lambda user, action, *a, **kw: audited.append(action))
    got = mgr.update_vm_config('incus1', vmid, 'lxc', {'limits.cpu': '2'}, caller=ADMIN)
    assert got['success'], got
    assert 'vm.target_changed' in audited


def test_the_config_says_what_is_the_guests_own_and_what_comes_from_profiles(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    got = mgr.get_vm_config('incus1', vmid, 'lxc')
    inc = got['config']['incus']
    assert set(inc['local']['devices']) == {'data'} and inc['local']['devices']['data']['source'] == '***'
    assert inc['local']['config']['user.note'] == '***' and inc['local']['config']['limits.memory'] == '1GiB'
    assert inc['from_profiles'] == {'config': [], 'devices': ['eth0', 'root']}
    assert {d['id']: d['local'] for d in got['config']['disks']} == {'data': True, 'root': False}
    assert [(n['id'], n['local']) for n in got['config']['networks']] == [('eth0', False)]


def test_a_cluster_that_goes_offline_during_a_write_is_an_answer_not_a_crash(mgr, fake, monkeypatch):
    vmid = _vmid(mgr, 'web1')
    fake.add_volume('local', 'data1', config={'size': '1GiB'}, location='incus1')
    fake.instance('web1')['devices']['vol'] = {'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/v'}
    client, real = mgr._client, mgr._fetch_guest

    def fetch_then_gone(*a, **kw):
        # the guest is read, then the connection goes
        mgr._client = client
        got = real(*a, **kw)
        mgr._client = None
        return got
    monkeypatch.setattr(mgr, '_fetch_guest', fetch_then_gone)
    for got in (mgr.update_vm_config('incus1', vmid, 'lxc', {'limits.cpu': '2'}, caller=ADMIN),
                mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'volume': 'data1'}, caller=USER),
                mgr.add_network('incus1', vmid, 'lxc', {'network': 'incusbr1'}, caller=USER),
                mgr.resize_vm_disk('incus1', vmid, 'lxc', 'vol', '+1G', caller=ADMIN)):
        assert got['success'] is False and got['http_status'] in (502, 503), got
    # a profile that cannot be read: what the limit falls back to is not known
    from pegaprox.utils.rbac import QUOTA_UNKNOWN
    assert mgr.config_growth('incus1', vmid, 'lxc', {'delete': 'memory'}) == {'memory_gb': float(QUOTA_UNKNOWN)}
    assert mgr.rollback_growth('incus1', vmid, 'lxc', 'snap0') is None
    mgr._client = client
