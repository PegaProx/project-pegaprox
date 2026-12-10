"""Resource pool, tags, notes, start order and protection of a new VM or container.

PVE's create wizard offers them on its General step; the create routes had none of them, so
a guest got them only afterwards, one dialog at a time. They are body fields now, checked
against PVE's formats before they go out: the pool name as pve-access-control reads one
(three levels of nesting), each tag as pve-tag, the notes up to the 8192 characters
qemu-server and pve-container keep, the start order as pve-startup-order. A pool the
cluster's pool list does not have is refused when the list reads.

Putting a guest into a pool is what the pool member route asks pool.assign for; a create
with a pool asks for it too. Pool membership drives who reaches a guest, so the pool cache
is dropped after such a create.

A VM name and a container hostname are DNS names (dns-name), refused before PVE refuses
them; an empty one is vm-<id> or ct-<id>.
"""
import types

import pytest

import pegaprox.utils.rbac as rbac
from test_start_after_create import VM, CT, CID, _manager

KINDS = [('qemu', 'create_vm', VM), ('lxc', 'create_container', CT)]
POOLS = [{'poolid': 'prod'}, {'poolid': 'team/web.1'}, {'poolid': 'lab'}]


def _ok(data):
    return types.SimpleNamespace(status_code=200, text='', json=lambda: {'data': data})


def _cluster(pools=POOLS):
    m = _manager()

    def get(url, **kw):
        if url.endswith('/api2/json/pools'):
            if pools is None:
                return types.SimpleNamespace(status_code=403, text='Permission check failed', json=lambda: {})
            return _ok(pools)
        return types.SimpleNamespace(status_code=404, text='', json=lambda: {'data': None})
    m._api_get = get
    return m


def _sent(create, base, m=None, **body):
    m = m or _cluster()
    res = getattr(m, create)('n1', dict(base, **body))
    assert res['success'] is True, res
    return m.posted[0][1]


def _refused(create, base, m=None, **body):
    m = m or _cluster()
    res = getattr(m, create)('n1', dict(base, **body))
    assert res['success'] is False and res['code'] == 'INVALID_CREATE', res
    assert m.posted == []
    return res


# ---- pool -----------------------------------------------------------------------------------

@pytest.mark.parametrize('kind,create,base', KINDS)
@pytest.mark.parametrize('pool', ['a,b', 'a=b', 'a/b/c/d', 'a//b', '/a', 'a b', 7])
def test_a_pool_name_pve_does_not_take_is_refused(kind, create, base, pool):
    assert _refused(create, base, pool=pool)['field'] == 'pool'


@pytest.mark.parametrize('kind,create,base', KINDS)
@pytest.mark.parametrize('pool', ['prod', 'team/web.1'])
def test_a_listed_pool_goes_out(kind, create, base, pool):
    assert _sent(create, base, pool=pool)['pool'] == pool


@pytest.mark.parametrize('kind,create,base', KINDS)
def test_a_pool_the_cluster_does_not_list_is_refused(kind, create, base):
    res = _refused(create, base, pool='staging')
    assert res['field'] == 'pool' and "'staging'" in res['error']


@pytest.mark.parametrize('kind,create,base', KINDS)
def test_an_unread_pool_list_leaves_the_pool_to_pve(kind, create, base):
    assert _sent(create, base, m=_cluster(pools=None), pool='staging')['pool'] == 'staging'


@pytest.mark.parametrize('kind,create,base', KINDS)
@pytest.mark.parametrize('pool', [None, ''])
def test_no_pool_sends_none_and_reads_no_list(kind, create, base, pool):
    m = _cluster()
    m.get_pools_strict = lambda: pytest.fail('the pool list was read')
    assert 'pool' not in _sent(create, base, m=m, pool=pool)


@pytest.fixture
def route(api, seed):
    m = api.make_fake_manager(CID, create_vm={'success': True, 'vmid': 100},
                              create_container={'success': True, 'vmid': 100})
    m.is_connected = True
    m.config.name = CID
    api.set_manager(CID, m)
    return m


@pytest.mark.parametrize('kind,create,base', KINDS)
def test_a_pool_needs_pool_assign(api, seed, route, kind, create, base):
    perms = ['vm.create', 'vm.view', 'cluster.view']
    without = api.as_user(seed.user('op', role='viewer', permissions=perms))
    r = without.post(f'/api/clusters/{CID}/nodes/n1/{kind}', json=dict(base, pool='prod'))
    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'MISSING_PERMISSION' and r.get_json()['required'] == 'pool.assign'
    r = without.post(f'/api/clusters/{CID}/nodes/n1/{kind}/preview', json=dict(base, pool='prod'))
    assert r.status_code == 403 and r.get_json()['required'] == 'pool.assign'
    assert not getattr(route, create).called
    # the same caller without a pool, and one who holds pool.assign
    assert without.post(f'/api/clusters/{CID}/nodes/n1/{kind}', json=dict(base)).status_code == 200
    holder = api.as_user(seed.user('assigner', role='viewer', permissions=perms + ['pool.assign']))
    assert holder.post(f'/api/clusters/{CID}/nodes/n1/{kind}', json=dict(base, pool='prod')).status_code == 200


@pytest.mark.parametrize('kind,create,base', KINDS)
def test_a_pool_scoped_caller_creates_into_no_pool(api, seed, route, kind, create, base):
    import time
    seed.tenant('tenant_x', [CID])
    pooled = seed.user('pooluser', role='viewer', tenant_id='tenant_x',
                       permissions=['vm.create', 'vm.view', 'pool.assign'])
    seed.pool(CID, 'prod', 'pooluser', ['pool.view', 'vm.view', 'pool.assign'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'prod'}, 'timestamp': time.time(),
                                            'refreshing': False}
    who = api.as_user(pooled)
    for suffix in ('', '/preview'):
        r = who.post(f'/api/clusters/{CID}/nodes/n1/{kind}{suffix}', json=dict(base, pool='prod'))
        assert r.status_code == 403 and 'whole cluster' in r.get_json()['error']
    assert not getattr(route, create).called


@pytest.mark.parametrize('kind,create,base', KINDS)
def test_the_pool_cache_is_dropped_after_a_create_into_a_pool(api, seed, route, monkeypatch,
                                                               kind, create, base):
    dropped = []
    monkeypatch.setattr(rbac, 'invalidate_pool_cache', lambda cid=None: dropped.append(cid))
    admin = api.as_user(seed.user('root', role='admin'))
    url = f'/api/clusters/{CID}/nodes/n1/{kind}'
    assert admin.post(url, json=dict(base)).status_code == 200
    assert dropped == []
    assert admin.post(url + '/preview', json=dict(base, pool='prod')).status_code in (200, 400)
    assert dropped == []
    getattr(route, create).return_value = {'success': False, 'error': 'PVE said no'}
    assert admin.post(url, json=dict(base, pool='prod')).status_code == 400
    assert dropped == []
    getattr(route, create).return_value = {'success': True, 'vmid': 100}
    assert admin.post(url, json=dict(base, pool='prod')).status_code == 200
    assert dropped == [CID]


# ---- tags -----------------------------------------------------------------------------------

@pytest.mark.parametrize('kind,create,base', KINDS)
@pytest.mark.parametrize('tags', [['web', 'eu-1'], 'web;eu-1', 'web, eu-1', 'web eu-1', ['web', 'eu-1', 'web']])
def test_tags_go_out_as_pve_lists_them(kind, create, base, tags):
    assert _sent(create, base, tags=tags)['tags'] == 'web;eu-1'


@pytest.mark.parametrize('kind,create,base', KINDS)
@pytest.mark.parametrize('tags', [['a,b'], ['-x'], ['a b'], ['ok', 'a=b'], 'a;b=c', [1], {'a': 1}])
def test_a_tag_pve_does_not_take_is_refused(kind, create, base, tags):
    assert _refused(create, base, tags=tags)['field'] == 'tags'


@pytest.mark.parametrize('kind,create,base', KINDS)
def test_sixty_four_tags_at_most(kind, create, base):
    assert _sent(create, base, tags=[f't{i}' for i in range(64)])['tags'].count(';') == 63
    assert _refused(create, base, tags=[f't{i}' for i in range(65)])['field'] == 'tags'


@pytest.mark.parametrize('kind,create,base', KINDS)
@pytest.mark.parametrize('tags', [None, '', []])
def test_no_tags_send_none(kind, create, base, tags):
    assert 'tags' not in _sent(create, base, tags=tags)


# ---- notes ----------------------------------------------------------------------------------

@pytest.mark.parametrize('kind,create,base', KINDS)
def test_notes_up_to_8192_characters(kind, create, base):
    text = 'ä' * 8191 + '\n'
    assert _sent(create, base, description=text)['description'] == text
    assert _refused(create, base, description='x' * 8193)['field'] == 'description'
    assert _refused(create, base, description='a\x00b')['field'] == 'description'
    assert _refused(create, base, description=['a'])['field'] == 'description'
    assert 'description' not in _sent(create, base, description='')


# ---- start/shutdown order -------------------------------------------------------------------

@pytest.mark.parametrize('kind,create,base', KINDS)
@pytest.mark.parametrize('body, sent', [
    ({'startup_order': 2}, 'order=2'),
    ({'startup_up': '30'}, 'up=30'),
    ({'startup_down': 0}, 'down=0'),
    ({'startup_order': 1, 'startup_up': 10, 'startup_down': 60}, 'order=1,up=10,down=60'),
    ({'startup_order': '', 'startup_down': 5}, 'down=5'),
])
def test_the_start_order_is_built_from_the_parts_given(kind, create, base, body, sent):
    assert _sent(create, base, **body)['startup'] == sent


@pytest.mark.parametrize('kind,create,base', KINDS)
@pytest.mark.parametrize('body, field', [
    ({'startup_order': -1}, 'startup_order'), ({'startup_up': 1.5}, 'startup_up'),
    ({'startup_down': '5,order=1'}, 'startup_down'), ({'startup_order': True}, 'startup_order'),
])
def test_a_start_order_part_that_is_no_whole_number_is_refused(kind, create, base, body, field):
    assert _refused(create, base, **body)['field'] == field


@pytest.mark.parametrize('kind,create,base', KINDS)
def test_no_start_order_sends_none(kind, create, base):
    assert 'startup' not in _sent(create, base)


# ---- protection -----------------------------------------------------------------------------

@pytest.mark.parametrize('kind,create,base', KINDS)
def test_protection_only_when_asked(kind, create, base):
    assert _sent(create, base, protection=True)['protection'] == '1'
    assert 'protection' not in _sent(create, base, protection=False)
    assert 'protection' not in _sent(create, base)


# ---- names ----------------------------------------------------------------------------------

@pytest.mark.parametrize('kind,create,base,key', [('qemu', 'create_vm', VM, 'name'),
                                                  ('lxc', 'create_container', CT, 'hostname')])
@pytest.mark.parametrize('name', ['web-01', 'web01.example.org', 'A1', 'x' * 63])
def test_a_dns_name_is_taken(kind, create, base, key, name):
    assert _sent(create, base, **{key: name})[key] == name


@pytest.mark.parametrize('kind,create,base,key', [('qemu', 'create_vm', VM, 'name'),
                                                  ('lxc', 'create_container', CT, 'hostname')])
@pytest.mark.parametrize('name', ['my vm', 'a_b', 'x' * 64, '-web', 'web-', 'a..b', 'web,ok', 5])
def test_a_name_that_is_no_dns_name_is_refused(kind, create, base, key, name):
    assert _refused(create, base, **{key: name})['field'] == key


def test_an_empty_name_is_the_default_one():
    assert _sent('create_vm', VM, name='')['name'] == 'vm-100'
    assert _sent('create_vm', dict(VM), name=None)['name'] == 'vm-100'
    assert _sent('create_container', CT, hostname='')['hostname'] == 'ct-100'
    # the portal sends the hostname as name
    ct = dict(CT)
    ct.pop('hostname')
    assert _sent('create_container', ct, name='portal-ct')['hostname'] == 'portal-ct'
