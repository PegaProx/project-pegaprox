"""A container made in the create dialog gets what Proxmox VE's own wizard gives it.

- 'unprivileged' went out only when ticked. pve-container 6.0.6 and newer take a missing
  value for 1, so unticking the box made a privileged container on PVE 8 and an
  unprivileged one on PVE 9. It always goes out now, 1 or 0, as PVE's wizard sends it.
- Mount points were made without backup=1, and PVE leaves a volume mount point out of
  every backup without it. PVE's dialog ticks it for a new mount point; so do we, unless
  the request unticks it.
- keepattrs and idmap were dropped without a word below PVE 9.2, although pve-container
  6.1.2 and 6.1.6 (PVE 9.1.6 and 9.1.12) take them. The node's pve-container decides now,
  and a node without them refuses the create with the reason instead of losing the values.
- A root password shorter than PVE's minimum of 5 was a raw 400 at the very end. The route
  refuses it first, with code INVALID_CREATE like the other create refusals.
"""
import types

import pytest

from pegaprox.core import migration_tunnel
from test_start_after_create import CT, CID, _manager


@pytest.fixture(autouse=True)
def _fresh_versions():
    migration_tunnel.reset_for_tests()
    yield
    migration_tunnel.reset_for_tests()


def _node(pve_container=None):
    """A manager whose node reports this pve-container (None: the list cannot be read)"""
    m = _manager()
    m.asked = []

    def get(url, **kw):
        m.asked.append(url)
        if url.endswith('/nodes/n1/apt/versions') and pve_container:
            return types.SimpleNamespace(status_code=200, json=lambda: {'data': [
                {'Package': 'pve-container', 'OldVersion': pve_container, 'Version': pve_container},
                {'Package': 'qemu-server', 'OldVersion': '9.1.4', 'Version': '9.1.4'}]})
        return types.SimpleNamespace(status_code=403, text='no', json=lambda: {'data': None})
    m._api_get = get
    return m


def _created(m=None, **config):
    m = m or _node()
    res = m.create_container('n1', dict(CT, **config))
    assert res['success'] is True, res
    return m.posted[0][1]


def _refused(m, **config):
    res = m.create_container('n1', dict(CT, **config))
    assert res['success'] is False and res['code'] == 'INVALID_CREATE', res
    assert m.posted == []
    return res['error']


# ---- unprivileged -----------------------------------------------------------------------------

@pytest.mark.parametrize('box,sent', [(True, '1'), (False, '0'), (0, '0'), ('absent', '1')])
def test_unprivileged_always_goes_out(box, sent):
    data = _created(**({} if box == 'absent' else {'unprivileged': box}))
    assert data['unprivileged'] == sent


# ---- backup of mount points -------------------------------------------------------------------

def test_a_mount_point_is_in_the_backups_by_default():
    data = _created(additional_disks=[{'size': '4', 'path': '/srv'}, {'size': '2', 'path': '/opt', 'backup': True}])
    assert data['mp0'] == 'local:4,mp=/srv,backup=1'
    assert data['mp1'] == 'local:2,mp=/opt,backup=1'


def test_a_mount_point_unticked_stays_out():
    data = _created(additional_disks=[{'size': '4', 'path': '/scratch', 'backup': False}])
    assert data['mp0'] == 'local:4,mp=/scratch'


def test_the_rootfs_takes_no_backup_option():
    assert _created()['rootfs'] == 'local:4'


# ---- keepattrs and idmap by the node's pve-container ------------------------------------------

@pytest.mark.parametrize('have,ok', [('6.1.1', False), ('6.1.2', True), ('6.1.29', True), ('6.0.17', False)])
def test_keepattrs_needs_pve_container_6_1_2(have, ok):
    m = _node(have)
    disk = [{'size': '4', 'path': '/srv', 'keepattrs': True}]
    if ok:
        assert 'keepattrs=1' in _created(m, additional_disks=disk)['mp0']
    else:
        why = _refused(m, additional_disks=disk)
        assert 'keepattrs' in why and '6.1.2' in why and have in why


@pytest.mark.parametrize('have,ok', [('6.1.5', False), ('6.1.6', True), ('7.0.1', True)])
def test_idmap_needs_pve_container_6_1_6(have, ok):
    m = _node(have)
    disk = [{'size': '4', 'path': '/srv', 'idmap': 'u:1000:1000:1;g:1000:1000:1'}]
    if ok:
        assert 'idmap=u:1000:1000:1;g:1000:1000:1' in _created(m, additional_disks=disk)['mp0']
    else:
        assert 'idmap' in _refused(m, additional_disks=disk)


def test_options_on_pve_9_1_are_no_longer_dropped():
    # PVE 9.1 nodes have both; the cluster's (9, 1) said "older than 9.2" and lost them
    m = _node('6.1.12')
    m.get_pve_version_tuple = lambda: (9, 1)
    data = _created(m, additional_disks=[{'size': '4', 'path': '/srv', 'idmap': 'passthrough', 'keepattrs': True}])
    assert data['mp0'] == 'local:4,mp=/srv,backup=1,idmap=passthrough,keepattrs=1'


def test_an_unreadable_version_leaves_it_to_pve():
    m = _node(None)
    data = _created(m, additional_disks=[{'size': '4', 'path': '/srv', 'keepattrs': True}])
    assert 'keepattrs=1' in data['mp0']


def test_no_option_asks_for_no_version():
    m = _node('6.1.1')
    _created(m, additional_disks=[{'size': '4', 'path': '/srv'}])
    assert not [u for u in m.asked if 'apt/versions' in u]


# ---- the root password ------------------------------------------------------------------------

@pytest.mark.parametrize('password', ['a', 'abcd', '1234'])
def test_a_password_shorter_than_5_is_refused(password):
    assert '5 characters' in _refused(_node(), password=password)


def test_five_characters_are_enough():
    assert _created(password='abcde')['password'] == 'abcde'


def test_the_route_says_so_before_anything_else(api, seed):
    m = api.make_fake_manager(CID, create_container={'success': True, 'vmid': 100})
    m.is_connected = True
    api.set_manager(CID, m)
    r = api.as_user(seed.user('root', role='admin')).post(f'/api/clusters/{CID}/nodes/n1/lxc',
                                                         json=dict(CT, password='abc'))
    assert r.status_code == 400 and '5 characters' in r.get_json()['error']
    # with the code of every other create refusal, the wizard and API callers go by it
    assert r.get_json()['code'] == 'INVALID_CREATE', r.get_json()
    m.create_container.assert_not_called()
