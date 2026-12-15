"""A guest the create dialog puts into HA gets there the way PVE's own create does it.

The HA resource was POSTed right after the create answered, without a state. PVE's default
is 'started', so the HA stack started a guest whose "start after creation" was off, and did
so while the create task still held the guest's lock. A group the cluster did not have, or
any group on a cluster whose groups PVE moved to rules, failed in the log only: the create
said success and the guest was not in HA. And the create route asked for vm.create alone,
where the HA route asks for ha.config.

Now: a node whose create takes 'ha-managed' (qemu-server 9.0.24, pve-container 6.0.14) gets
it, and PVE adds the guest once it is made, stopped or started as 'start' says. Elsewhere,
and with a group, the resource is POSTed with that state. A group is checked first; a
failed HA add comes back as a warning of the create; ha.config is asked for.
"""
import types

import pytest

from pegaprox.core import migration_tunnel
from test_start_after_create import VM, CT, CID, _manager


@pytest.fixture(autouse=True)
def _fresh_versions():
    migration_tunnel.reset_for_tests()
    yield
    migration_tunnel.reset_for_tests()


def _ok(data):
    return types.SimpleNamespace(status_code=200, text='', json=lambda: {'data': data})


def _err(status, message):
    return types.SimpleNamespace(status_code=status, text='{"data":null,"message":"%s\\n"}' % message,
                                 json=lambda: {'data': None})


def _cluster(qemu='9.1.4', lxc='6.1.29', groups=None, ha_post=None):
    """A manager on a node with these qemu-server and pve-container releases (None: unread),
    whose HA groups answer `groups` (a list, or a response), and whose HA POST answers ha_post"""
    m = _manager()
    m.asked = []

    def get(url, **kw):
        m.asked.append(url)
        if url.endswith('/apt/versions'):
            if qemu is None:
                return _err(403, 'Permission check failed (/nodes/n1, Sys.Audit)')
            return _ok([{'Package': 'qemu-server', 'OldVersion': qemu},
                        {'Package': 'pve-container', 'OldVersion': lxc}])
        if url.endswith('/cluster/ha/groups'):
            return groups if hasattr(groups, 'status_code') else _ok(groups or [])
        return _err(404, 'no')
    m._api_get = get
    post = m._api_post

    def post_ha(url, **kw):
        if url.endswith('/cluster/ha/resources') and ha_post is not None:
            m.posted.append((url, kw.get('data') or {}))
            return ha_post
        return post(url, **kw)
    m._api_post = post_ha
    return m


KINDS = [('qemu', 'create_vm', VM, 'vm'), ('lxc', 'create_container', CT, 'ct')]


def _create(m, create, base, **config):
    return getattr(m, create)('n1', dict(base, ha_enabled=True, **config))


def _ha_posts(m):
    return [d for u, d in m.posted if u.endswith('/cluster/ha/resources')]


@pytest.mark.parametrize('kind,create,base,sid', KINDS)
@pytest.mark.parametrize('start', [False, True])
def test_a_node_whose_create_takes_ha_managed_gets_it(kind, create, base, sid, start):
    m = _cluster(qemu='9.0.24', lxc='6.0.14')
    res = _create(m, create, base, start=start)
    assert res['success'] is True and 'warnings' not in res
    (url, data), = m.posted
    assert url.endswith(f'/nodes/n1/{kind}')
    assert data['ha-managed'] == 1
    assert _ha_posts(m) == []


@pytest.mark.parametrize('kind,create,base,sid', KINDS)
@pytest.mark.parametrize('qemu,lxc', [('9.0.23', '6.0.13'), ('8.4.2', '5.3.3'), (None, None)])
@pytest.mark.parametrize('start,state', [(False, 'stopped'), (True, 'started')])
def test_elsewhere_the_resource_gets_the_state_of_the_start_box(kind, create, base, sid, qemu, lxc, start, state):
    m = _cluster(qemu=qemu, lxc=lxc)
    res = _create(m, create, base, start=start)
    assert res['success'] is True and 'warnings' not in res
    assert 'ha-managed' not in m.posted[0][1]
    assert _ha_posts(m) == [{'sid': f'{sid}:100', 'state': state}]


@pytest.mark.parametrize('kind,create,base,sid', KINDS)
def test_a_group_goes_with_the_resource(kind, create, base, sid):
    m = _cluster(qemu='9.1.4', groups=[{'group': 'rack-a', 'nodes': 'n1,n2'}])
    res = _create(m, create, base, ha_group='rack-a')
    assert res['success'] is True
    assert 'ha-managed' not in m.posted[0][1]
    assert _ha_posts(m) == [{'sid': f'{sid}:100', 'state': 'stopped', 'group': 'rack-a'}]


@pytest.mark.parametrize('kind,create,base,sid', KINDS)
def test_a_group_the_cluster_does_not_have_refuses_the_create(kind, create, base, sid):
    m = _cluster(groups=[{'group': 'rack-a'}])
    res = _create(m, create, base, ha_group='rack-b')
    assert res['success'] is False and "HA group 'rack-b' does not exist" in res['error']
    assert m.posted == []


@pytest.mark.parametrize('kind,create,base,sid', KINDS)
def test_a_group_on_a_cluster_with_rules_refuses_the_create(kind, create, base, sid):
    m = _cluster(groups=_err(500, 'cannot index groups: ha groups have been migrated to rules'))
    res = _create(m, create, base, ha_group='rack-a')
    assert res['success'] is False and 'node-affinity rule' in res['error']
    assert m.posted == []


@pytest.mark.parametrize('group', ['rack-a,state=started', '9rack', 'a'])
def test_a_group_name_pve_would_not_take_is_refused(group):
    m = _cluster(groups=[{'group': group}])
    assert _create(m, 'create_vm', VM, ha_group=group)['success'] is False
    assert m.posted == []


@pytest.mark.parametrize('kind,create,base,sid', KINDS)
def test_a_failed_ha_add_is_a_warning_of_the_create(kind, create, base, sid):
    m = _cluster(qemu=None, ha_post=_err(403, 'Permission check failed (/, Sys.Console)'))
    res = _create(m, create, base)
    assert res['success'] is True
    assert res['warnings'] == ['Created, but not added to HA: Permission check failed (/, Sys.Console)']


@pytest.mark.parametrize('kind,create,base,sid', KINDS)
def test_without_the_box_nothing_about_ha_is_asked(kind, create, base, sid):
    m = _cluster()
    res = getattr(m, create)('n1', dict(base, ha_enabled=False, ha_group='rack-a'))
    assert res['success'] is True
    assert 'ha-managed' not in m.posted[0][1] and _ha_posts(m) == []
    assert not [u for u in m.asked if 'cluster/ha' in u or 'apt/versions' in u]


@pytest.mark.parametrize('kind', ['qemu', 'lxc'])
class TestRoute:
    def _fake(self, api, kind, result):
        fake = api.make_fake_manager(CID, create_vm=result, create_container=result)
        fake.is_connected = True
        api.set_manager(CID, fake)
        return fake.create_vm if kind == 'qemu' else fake.create_container

    def _body(self, kind):
        return dict(VM if kind == 'qemu' else CT, ha_enabled=True)

    def test_ha_needs_ha_config(self, api, seed, kind):
        called = self._fake(api, kind, {'success': True, 'vmid': 100})
        user = seed.user('creator', role='viewer', permissions=['vm.create'])
        r = api.as_user(user).post(f'/api/clusters/{CID}/nodes/n1/{kind}', json=self._body(kind))
        assert r.status_code == 403 and r.get_json()['required'] == 'ha.config'
        called.assert_not_called()

    def test_with_ha_config_it_goes_through_and_says_what_went_wrong(self, api, seed, kind):
        called = self._fake(api, kind, {'success': True, 'vmid': 100,
                                        'warnings': ['Created, but not added to HA: x']})
        user = seed.user('creator', role='viewer', permissions=['vm.create', 'ha.config'])
        r = api.as_user(user).post(f'/api/clusters/{CID}/nodes/n1/{kind}', json=self._body(kind))
        assert r.status_code == 200, r.get_data(as_text=True)
        assert r.get_json()['warnings'] == ['Created, but not added to HA: x']
        called.assert_called_once()

    def test_without_ha_no_ha_permission_is_needed(self, api, seed, kind):
        called = self._fake(api, kind, {'success': True, 'vmid': 100})
        user = seed.user('creator', role='viewer', permissions=['vm.create'])
        r = api.as_user(user).post(f'/api/clusters/{CID}/nodes/n1/{kind}',
                                   json=dict(self._body(kind), ha_enabled=False))
        assert r.status_code == 200
        called.assert_called_once()
