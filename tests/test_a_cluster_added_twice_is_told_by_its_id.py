"""The same Proxmox VE cluster added twice is told by the random id PVE 9.3 gives it.

GET /cluster/status of a 9.3 node carries "cluster-id" on the entry of type cluster (from
/etc/pve/cluster-id); a node on its own reports its id on its node entry. A 9.2 node of the
same cluster answers without it, so whether the id is seen depends on the node asked.
PegaProx reads it on every connect and keeps the last one seen with the cluster.

Adding a cluster that is configured already, or re-configuring an entry to point at one,
is refused with 409 cluster_already_added, naming the entry that has it. Two entries that
were configured before this (or through a node that did not say) are only marked in the
cluster list. Without an id nothing is refused and nothing is guessed. XCP-ng pools have
no such id and are never compared.

MK Dec 2026
"""
import types

import pytest

import pegaprox.api.clusters as clusters_api
import pegaprox.globals as ppglobals
from pegaprox.core import ha
from pegaprox.core.manager import PegaProxManager, pve_cluster_id_of
from pegaprox.models.tasks import PegaProxConfig
from tests.test_a_token_makes_no_migration_token_1389 import (  # noqa: F401 - fixtures by name
    PASSWORD, FakePVE, _cluster, _handler_passes_headers, pve)
from tests.test_cluster_clients_follow_no_redirects import tls  # noqa: F401 - fixture by name
from test_ha_api import _admin, ADMIN_PW

ID = 'npqbcyeeaingijrjltyz'
NODE = {'type': 'node', 'name': 'pve1', 'id': 'node/pve1', 'local': 1, 'nodeid': 1,
        'online': 1, 'ip': '10.0.0.1'}
CLUSTER_93 = [{'type': 'cluster', 'id': 'cluster', 'name': 'lab', 'nodes': 3, 'quorate': 1,
               'version': 3, 'cluster-id': ID}, NODE]
# the same cluster asked through a node of 9.2
CLUSTER_92 = [{'type': 'cluster', 'id': 'cluster', 'name': 'lab', 'nodes': 3, 'quorate': 1,
               'version': 3}, NODE]
STANDALONE_93 = [dict(NODE, nodeid=0, **{'cluster-id': 'standalonenodeidabcd'})]


class _Pve(FakePVE):
    """FakePVE that answers /cluster/status as a node of the given release would."""

    def __init__(self, status, users=None):
        super().__init__(users or {'root@pam': PASSWORD})
        self.status = status

    def answer(self, method, path, headers, body):
        if method == 'GET' and path == '/api2/json/cluster/status' and self._who(headers):
            self.seen.append((method, path, 'status', {}))
            return 200, {'data': self.status}
        return super().answer(method, path, headers, body)


# --- reading it ------------------------------------------------------------------------------

@pytest.mark.parametrize('entries,expected', [
    (CLUSTER_93, ID),
    (CLUSTER_92, None),
    (STANDALONE_93, 'standalonenodeidabcd'),
    # a cluster entry without the id: no node entry is taken for it
    ([CLUSTER_92[0], dict(NODE, **{'cluster-id': 'notthecluster'})], None),
    ([], None), (None, None), ({'cluster-id': ID}, None),
    ([dict(CLUSTER_93[0], **{'cluster-id': 'bad id/../x'})], None),
    ([dict(CLUSTER_93[0], **{'cluster-id': 42})], None),
])
def test_the_id_comes_from_the_cluster_entry_or_a_node_on_its_own(entries, expected):
    assert pve_cluster_id_of(entries) == expected


def test_every_connect_reads_the_id_and_keeps_it_with_the_cluster(pve, db):  # noqa: F811
    fake = _Pve(CLUSTER_93)
    srv = pve(fake)
    db.save_cluster('c1389', {'name': 'target', 'host': '127.0.0.1', 'user': 'root@pam', 'pass': PASSWORD})
    m = _cluster(srv.port, 'root@pam', PASSWORD)

    assert m.connect_to_proxmox(), m.connection_error
    assert m.config.pve_cluster_id == ID
    assert db.get_cluster('c1389')['pve_cluster_id'] == ID

    # asked through a 9.2 node later: the id seen last stays
    fake.status = CLUSTER_92
    assert m.connect_to_proxmox() and m._using_api_token
    assert m.config.pve_cluster_id == ID and db.get_cluster('c1389')['pve_cluster_id'] == ID

    # the address now leads to another cluster: the login with the token reads that one
    fake.status = [dict(CLUSTER_93[0], **{'cluster-id': 'anotherclusteridxyz'}), NODE]
    assert m.connect_to_proxmox() and m._using_api_token
    assert m.config.pve_cluster_id == 'anotherclusteridxyz'
    assert db.get_cluster('c1389')['pve_cluster_id'] == 'anotherclusteridxyz'


def test_an_id_whose_write_failed_is_written_at_the_next_connect(pve, db, monkeypatch):  # noqa: F811
    """MK Dec 2026 - the id stayed on the config after the row refused it, and the next
    connect found it there and wrote nothing: a restart before another save lost it."""
    fake = _Pve(CLUSTER_93)
    srv = pve(fake)
    db.save_cluster('c1389', {'name': 'target', 'host': '127.0.0.1', 'user': 'root@pam', 'pass': PASSWORD})
    m = _cluster(srv.port, 'root@pam', PASSWORD)
    real = db.update_cluster

    def locked(cid, fields):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(db, 'update_cluster', locked)
    assert m.connect_to_proxmox(), m.connection_error
    assert m.config.pve_cluster_id == ID and db.get_cluster('c1389')['pve_cluster_id'] == ''

    monkeypatch.setattr(db, 'update_cluster', real)
    assert m.connect_to_proxmox()
    assert db.get_cluster('c1389')['pve_cluster_id'] == ID
    # once stored, a connect that reads the same id writes nothing more
    writes = []
    monkeypatch.setattr(db, 'update_cluster', lambda cid, fields: writes.append(fields))
    assert m.connect_to_proxmox() and writes == []


def test_a_standby_keeps_the_id_and_leaves_the_row_to_the_active(pve, db, monkeypatch):  # noqa: F811
    srv = pve(_Pve(STANDALONE_93))
    db.save_cluster('c1389', {'name': 'target', 'host': '127.0.0.1', 'user': 'root@pam', 'pass': PASSWORD})
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    m = _cluster(srv.port, 'root@pam', PASSWORD)
    assert m.connect_to_proxmox(), m.connection_error
    assert m.config.pve_cluster_id == 'standalonenodeidabcd'
    assert db.get_cluster('c1389')['pve_cluster_id'] == ''


def test_the_id_survives_a_round_trip(db):
    db.save_cluster('c1', {'name': 'lab', 'host': 'h', 'user': 'root@pam', 'pass': 'x', 'pve_cluster_id': ID})
    assert db.get_cluster('c1')['pve_cluster_id'] == ID == db.get_all_clusters()['c1']['pve_cluster_id']
    cfg = PegaProxConfig(db.get_cluster('c1'))
    assert cfg.pve_cluster_id == ID
    # the next save of the running config, and a save without the field
    ppglobals.cluster_managers.clear()
    ppglobals.cluster_managers['c1'] = PegaProxManager('c1', cfg)
    try:
        from pegaprox.core.config import save_config
        assert save_config()
        db.save_cluster('c1', {'name': 'lab', 'host': 'h', 'user': 'root@pam', 'pass': 'x'})
        assert db.get_cluster('c1')['pve_cluster_id'] == ID
    finally:
        ppglobals.cluster_managers.clear()


# --- adding it twice -------------------------------------------------------------------------

def _existing(cid='c1', pve_id=ID, name='prod', cluster_type='proxmox'):
    m = PegaProxManager(cid, PegaProxConfig({'name': name, 'host': '10.1.0.1', 'user': 'root@pam',
                                             'pass': 'x', 'pve_cluster_id': pve_id}))
    if cluster_type != 'proxmox':
        m.cluster_type = cluster_type
    ppglobals.cluster_managers[cid] = m
    return m


@pytest.fixture
def adding(api, seed, pve, monkeypatch):  # noqa: F811
    monkeypatch.setattr(PegaProxManager, 'start', lambda self: None)
    import pegaprox.core.node_creds as node_creds
    monkeypatch.setattr(node_creds, 'check_in_background', lambda cid: None)
    admin = api.as_user(seed.user('root', role='admin', tenant_id='default'))

    def add(fake):
        srv = pve(fake)
        return admin.post('/api/clusters', json={'name': 'again', 'host': '127.0.0.1', 'api_port': srv.port,
                                                 'user': 'root@pam', 'pass': PASSWORD,
                                                 'ssl_verification': False})
    return add


def test_adding_a_cluster_that_is_added_already_is_refused(adding):
    first = _existing()
    fake = _Pve(CLUSTER_93)

    r = adding(fake)

    assert r.status_code == 409, r.get_data(as_text=True)
    body = r.get_json()
    assert body['code'] == 'cluster_already_added'
    assert body['existing_cluster'] == {'id': 'c1', 'name': 'prod'} and "'prod'" in body['error']
    assert list(ppglobals.cluster_managers) == ['c1'] and ppglobals.cluster_managers['c1'] is first
    # the API token the login made for the refused entry is not left on the cluster
    assert fake.tokens == {}
    assert [m for m, _path, _who in fake.token_calls()] == ['POST', 'DELETE', 'DELETE']


def test_two_adds_of_one_cluster_side_by_side_end_in_one_entry(adding, monkeypatch):
    """Both connect before either is kept: the second must still see the first."""
    import threading
    gate = threading.Barrier(2, timeout=3)
    real = clusters_api._already_added_refusal

    def checked_then_slow(manager, exclude=None):
        got = real(manager, exclude)
        try:
            gate.wait()          # both have checked before either is kept
        except threading.BrokenBarrierError:
            pass                 # the other one is held at the lock
        return got
    monkeypatch.setattr(clusters_api, '_already_added_refusal', checked_then_slow)
    codes = []
    runs = [threading.Thread(target=lambda: codes.append(adding(_Pve(CLUSTER_93)).status_code))
            for _ in range(2)]
    for r in runs:
        r.start()
    for r in runs:
        r.join(20)

    assert sorted(codes) == [201, 409]
    assert len(ppglobals.cluster_managers) == 1


def test_a_standalone_node_added_twice_is_refused_by_its_own_id(adding):
    _existing(pve_id='standalonenodeidabcd')
    assert adding(_Pve(STANDALONE_93)).get_json()['code'] == 'cluster_already_added'


@pytest.mark.parametrize('status', [CLUSTER_92, CLUSTER_93], ids=['no-id-from-9.2', 'another-cluster'])
def test_without_the_same_id_it_is_added(adding, status):
    _existing(pve_id='' if status is CLUSTER_92 else 'someotherclusterxyz')
    r = adding(_Pve(status))
    assert r.status_code == 201, r.get_data(as_text=True)
    new = ppglobals.cluster_managers[r.get_json()['id']]
    assert new.config.pve_cluster_id == ('' if status is CLUSTER_92 else ID)


def test_an_xcp_ng_pool_is_never_compared():
    ppglobals.cluster_managers.clear()
    try:
        _existing('x1', cluster_type='xcpng')
        assert clusters_api._added_already(ID) == []
        _existing('c1')
        assert clusters_api._added_already(ID) == [('c1', 'prod')]
        assert clusters_api._added_already(ID, exclude='c1') == []
        assert clusters_api._added_already('') == []
    finally:
        ppglobals.cluster_managers.clear()


# --- pointing an entry at it ----------------------------------------------------------------

DIALOG = {'current_password': ADMIN_PW, 'name': 'lab', 'host': '10.9.0.1', 'user': 'root@pam',
          'pass': 'new-pw', 'ssl_verification': False}


@pytest.fixture
def reconfiguring(api, seed, monkeypatch):
    ppglobals.cluster_managers.clear()
    found = {'id': ID}

    def connect(self):
        self.config.pve_cluster_id = found['id']
        self.is_connected = True
        return True
    monkeypatch.setattr(PegaProxManager, 'connect_to_proxmox', connect)
    monkeypatch.setattr(PegaProxManager, 'start', lambda self: None)
    yield types.SimpleNamespace(admin=_admin(api, seed), found=found)
    ppglobals.cluster_managers.clear()


def test_re_configuring_an_entry_onto_a_cluster_added_already_is_refused(reconfiguring):
    _existing('c1')
    old = _existing('c2', pve_id='', name='lab')

    r = reconfiguring.admin.post('/api/clusters/c2/reconfigure', json=DIALOG)

    assert r.status_code == 409, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'cluster_already_added'
    assert r.get_json()['existing_cluster'] == {'id': 'c1', 'name': 'prod'}
    assert ppglobals.cluster_managers['c2'] is old and old.config.host == '10.1.0.1'


def test_a_re_configure_body_cannot_bring_its_own_cluster_id(reconfiguring):
    """Asked through a 9.2 node the new manager reads no id: what the body says is no id
    either, or it could take one that refuses or marks another entry."""
    _existing('c1', pve_id='', name='lab')
    reconfiguring.found['id'] = ''
    r = reconfiguring.admin.post('/api/clusters/c1/reconfigure', json=dict(DIALOG, pve_cluster_id=ID, paused=True))
    assert r.status_code == 200, r.get_data(as_text=True)
    new = ppglobals.cluster_managers['c1']
    assert new.config.pve_cluster_id == '' and new.config.paused is False


def test_re_configuring_an_entry_onto_its_own_cluster_goes_through(reconfiguring):
    old = _existing('c1', name='lab')
    r = reconfiguring.admin.post('/api/clusters/c1/reconfigure', json=DIALOG)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert ppglobals.cluster_managers['c1'] is not old


@pytest.mark.parametrize('method,url', [('put', '/api/clusters/c1'), ('patch', '/api/clusters/c1/config')])
def test_a_new_address_drops_the_id_read_at_the_old_one(api, seed, method, url):
    """An edit that moves the cluster to another host logs in nowhere before it is saved;
    the id read at the old address could be another cluster's, and would refuse or mark
    entries that have nothing to do with this one until the next connect."""
    ppglobals.cluster_managers.clear()
    try:
        m = _existing('c1')
        admin = api.as_user(seed.user('root', role='admin', tenant_id='default'))
        r = getattr(admin, method)(url, json={'name': 'prod'})
        assert r.status_code == 200 and m.config.pve_cluster_id == ID
        r = getattr(admin, method)(url, json={'host': '10.7.0.1', 'pass': 'retyped'})
        assert r.status_code == 200, r.get_data(as_text=True)
        assert m.config.host == '10.7.0.1' and m.config.pve_cluster_id == ''
    finally:
        ppglobals.cluster_managers.clear()


# --- two entries there already ------------------------------------------------------------

def test_two_entries_of_one_cluster_are_marked_on_both(api, seed):
    ppglobals.cluster_managers.clear()
    _existing('c1', name='prod')
    _existing('c2', name='prod-again')
    _existing('c3', pve_id='someotherclusterxyz', name='lab')
    _existing('c4', pve_id='', name='old')
    _existing('c5', pve_id='', name='older')
    admin = api.as_user(seed.user('root', role='admin', tenant_id='default'))

    rows = {c['id']: c for c in admin.get('/api/clusters').get_json()}

    assert rows['c1']['also_added_as'] == [{'id': 'c2', 'name': 'prod-again'}]
    assert rows['c2']['also_added_as'] == [{'id': 'c1', 'name': 'prod'}]
    # nothing to compare without an id, and nothing is refused or dropped for it
    for cid in ('c3', 'c4', 'c5'):
        assert 'also_added_as' not in rows[cid]
    assert rows['c1']['pve_cluster_id'] == ID and len(rows) == 5


def test_the_mark_names_only_entries_the_caller_sees(api, seed):
    ppglobals.cluster_managers.clear()
    _existing('c1', name='prod')
    _existing('c2', name='prod-again')
    seed.tenant('t1', ['c1'])
    user = api.as_user(seed.user('ops', role='user', tenant_id='t1'))

    rows = user.get('/api/clusters').get_json()

    assert [r['id'] for r in rows] == ['c1'] and 'also_added_as' not in rows[0]
