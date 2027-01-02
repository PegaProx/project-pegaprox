"""The Prometheus exporter and the storage overview for an Incus cluster (phase 4b):
api/metrics_exporter.py and api/clusters.py get_storage_overview, from
IncusNodesMixin.get_storage_rows.

  * a pool is a storage row per member (one row for a pool all members share), with the
    figures the member state read; a pool on an offline member is inactive
  * what was not read is no sample: pools that were not read are a source that is down, a
    member whose state did not come (or is old) has no row sample at all, not "inactive";
    members that were not read give no node series rather than "0 online"
  * the APT gauge of a member comes from reads over SSH beside the scrape, at most
    _INCUS_APT_READS new ones per scrape and none on a standby; a member whose read
    failed is no sample, never a 0
  * the storage overview lists the pools, refuses them to a confined caller, and the guest
    inventory still takes no Incus cluster; Proxmox VE rows and its APT gauge are as before

Against the protocol fake and the SSH fake. MK Dec 2026 (#542)
"""
import re

import pytest

import pegaprox.api.metrics_exporter as mx
from _incus_env import GIB, wait_for
from _incus_parity_env import CID, admin, app_lab, lab, listed, tenant  # noqa: F401
from _incus_ssh_lab import ssh_lab

_LINE = re.compile(r'^(\w+)\{(.*)\} (\S+)$')
_LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


def samples(body, name, **match):
    """{frozenset of labels: value} of the samples of `name` whose labels hold `match`."""
    out = {}
    for line in body.splitlines():
        m = _LINE.match(line)
        if not m or m.group(1) != name:
            continue
        labels = dict(_LABEL.findall(m.group(2)))
        if all(labels.get(k) == v for k, v in match.items()):
            out[frozenset(labels.items())] = float(m.group(3))
    return out


def by(body, name, key, **match):
    return {dict(k)[key]: v for k, v in samples(body, name, **match).items()}


@pytest.fixture
def scrape(monkeypatch):
    monkeypatch.setattr(mx, '_auth_ok', lambda: True)
    with mx._incus_apt_lock:
        mx._incus_apt.clear()

    def go(api):
        r = api.anon().get('/api/metrics')
        assert r.status_code == 200, r.data[:300]
        return r.get_data(as_text=True)
    yield go
    with mx._incus_apt_lock:
        mx._incus_apt.clear()


def _no_reads_running():
    return wait_for(lambda: not any(k[0] == 'incus_apt' for k in mx._reads_running))


# -- storage rows ---------------------------------------------------------------------------

def test_the_pools_of_each_member_are_storage_rows(app_lab, scrape):
    api, mgr, fake = app_lab
    fake.clear_calls()
    body = scrape(api)
    assert by(body, 'pegaprox_cluster_source_up', 'source', cluster_id=CID)['storage'] == 1
    assert by(body, 'pegaprox_storage_active', 'node', cluster_id=CID, storage='local', type='dir',
              shared='0') == {'incus-1': 1, 'incus-2': 1, 'incus-3': 1}
    assert by(body, 'pegaprox_storage_used_bytes', 'node', cluster_id=CID) == {m: 3 * GIB for m in
                                                                                ('incus-1', 'incus-2', 'incus-3')}
    assert by(body, 'pegaprox_storage_total_bytes', 'node', cluster_id=CID) == {m: 22 * GIB for m in
                                                                                 ('incus-1', 'incus-2', 'incus-3')}
    # from the cache: the scrape asks Incus nothing
    assert fake.calls == []


def test_pools_that_were_not_read_are_a_source_that_is_down(app_lab, scrape):
    api, mgr, fake = app_lab
    mgr._step_ok.pop('storage')
    body = scrape(api)
    assert by(body, 'pegaprox_cluster_source_up', 'source', cluster_id=CID)['storage'] == 0
    assert samples(body, 'pegaprox_storage_active', cluster_id=CID) == {}


def test_a_member_whose_state_did_not_come_has_no_pool_sample(app_lab, scrape):
    api, mgr, fake = app_lab
    # the last state read of incus-2 failed (kept from before), that of incus-3 is old
    mgr._cache['member_errors']['incus-2'] = 'no answer'
    mgr._cache['member_state']['incus-3']['at'] -= 1000
    body = scrape(api)
    assert by(body, 'pegaprox_storage_active', 'node', cluster_id=CID) == {'incus-1': 1}
    assert by(body, 'pegaprox_storage_used_bytes', 'node', cluster_id=CID) == {'incus-1': 3 * GIB}
    # the samples that are known go out, and the source says it was not read in full
    assert by(body, 'pegaprox_cluster_source_up', 'source', cluster_id=CID)['storage'] == 0
    rows = {r['node']: r for r in mgr.get_storage_rows()}
    assert rows['incus-2']['active'] is None and rows['incus-2']['used'] is None
    assert rows['incus-3']['active'] is None and rows['incus-1']['active'] is True


def test_a_pool_on_an_offline_member_is_inactive_and_a_shared_one_counts_it(app_lab, scrape):
    api, mgr, fake = app_lab
    fake.add_pool('remote', driver='ceph', config={'ceph.cluster_name': 'ceph'})
    for m in fake.members.values():
        m['_pools']['remote'] = (1 * GIB, 100 * GIB)
    fake.set_member('incus-3', status='Offline', message='No heartbeat')
    assert mgr.refresh_now('members', 'member_state', 'storage')
    body = scrape(api)
    assert by(body, 'pegaprox_storage_active', 'node', cluster_id=CID, storage='local') == \
        {'incus-1': 1, 'incus-2': 1, 'incus-3': 0}
    assert 'incus-3' not in by(body, 'pegaprox_storage_used_bytes', 'node', cluster_id=CID, storage='local')
    assert samples(body, 'pegaprox_storage_active', cluster_id=CID, storage='remote', shared='1', node='') \
        == {frozenset({'cluster_id': CID, 'cluster': 'lab', 'node': '', 'storage': 'remote', 'type': 'ceph',
                       'shared': '1'}.items()): 1.0}
    assert by(body, 'pegaprox_storage_inactive_nodes', 'storage', cluster_id=CID) == {'remote': 1}
    assert by(body, 'pegaprox_storage_total_bytes', 'storage', cluster_id=CID, shared='1') == {'remote': 100 * GIB}


def test_members_that_were_not_read_give_no_node_series(app_lab, scrape):
    api, mgr, fake = app_lab
    body = scrape(api)
    assert samples(body, 'pegaprox_cluster_nodes_total', cluster_id=CID)
    mgr._step_ok.pop('members')
    body = scrape(api)
    assert samples(body, 'pegaprox_cluster_connected', cluster_id=CID)
    for name in ('pegaprox_cluster_nodes_total', 'pegaprox_cluster_nodes_online', 'pegaprox_cluster_quorum_held',
                 'pegaprox_node_online'):
        assert samples(body, name, cluster_id=CID) == {}, name


# -- the APT gauge --------------------------------------------------------------------------

@pytest.fixture
def ssh_app(api, seed, db, tmp_path, monkeypatch, listed):
    with ssh_lab(db, tmp_path, monkeypatch, cid=CID) as (fake, ssh, mgr):
        api.set_manager(CID, mgr)
        yield api, fake, ssh, mgr


def _plans(ssh):
    return [r for r in ssh.runs if 'apt-get -s' in r.command]


def test_the_apt_gauge_comes_from_reads_beside_the_scrape_and_unread_is_no_sample(ssh_app, scrape, monkeypatch):
    api, fake, ssh, mgr = ssh_app
    monkeypatch.setattr(mx, '_INCUS_APT_READS', 2)
    asked, real = [], mgr.get_node_apt_updates

    def apt(node):
        asked.append(node)
        return real(node)
    monkeypatch.setattr(mgr, 'get_node_apt_updates', apt)
    ssh.set_updates('incus-2', [('openssl', '3.5.1-1', '3.5.4-1~deb13u1')], refreshed=True)
    ssh.sshd_off('incus-3')
    # nothing read yet: no sample, and the scrape did not wait for one
    body = scrape(api)
    assert samples(body, 'pegaprox_node_apt_updates_available', cluster_id=CID) == {}
    assert _no_reads_running()
    assert asked == ['incus-1', 'incus-2'], 'more members read than one scrape may start'
    assert len(_plans(ssh)) == 2
    body = scrape(api)
    assert by(body, 'pegaprox_node_apt_updates_available', 'node', cluster_id=CID) == {'incus-1': 0, 'incus-2': 1}
    # the second scrape started the read of incus-3, which gets no SSH
    assert _no_reads_running()
    body = scrape(api)
    got = by(body, 'pegaprox_node_apt_updates_available', 'node', cluster_id=CID)
    assert got == {'incus-1': 0, 'incus-2': 1}, 'a member that was not read is no 0'
    assert mx._incus_apt[CID]['incus-3'][1] is None
    assert asked == ['incus-1', 'incus-2', 'incus-3']
    # read once: the next scrapes ask none of them again within their time
    scrape(api)
    assert _no_reads_running() and len(asked) == 3


def test_a_member_without_package_lists_has_no_apt_sample(ssh_app, scrape):
    """apt-get update never went through there: the plan says "0 upgraded" and knows
    nothing, so the gauge has no sample for it, not a 0."""
    api, fake, ssh, mgr = ssh_app
    ssh.members['incus-3'].package_lists = False
    got = mgr.get_node_apt_updates('incus-3')
    assert getattr(got, 'unavailable', False), f'{got!r} reads as a member with nothing to install'
    assert got.code == 'INCUS_APT_NO_LISTS' and 'no package lists' in got.text, got
    scrape(api)
    assert _no_reads_running()
    got = by(scrape(api), 'pegaprox_node_apt_updates_available', 'node', cluster_id=CID)
    assert got == {'incus-1': 0, 'incus-2': 0}, got
    assert mx._incus_apt[CID]['incus-3'][1] is None


def test_the_apt_reads_of_the_members_run_side_by_side(ssh_app, scrape, monkeypatch):
    import gevent
    api, fake, ssh, mgr = ssh_app
    now, most = [0], [0]

    def slow(node):
        now[0] += 1
        most[0] = max(most[0], now[0])
        gevent.sleep(0.3)
        now[0] -= 1
        return []
    monkeypatch.setattr(mgr, 'get_node_apt_updates', slow)
    scrape(api)
    assert _no_reads_running()
    assert most[0] == 3, most
    assert set(mx._incus_apt[CID]) == {'incus-1', 'incus-2', 'incus-3'}


def test_an_offline_member_has_no_apt_sample(ssh_app, scrape):
    api, fake, ssh, mgr = ssh_app
    scrape(api)
    assert _no_reads_running()
    fake.set_member('incus-1', status='Offline', message='No heartbeat')
    assert mgr.refresh_now('members', 'member_state')
    got = by(scrape(api), 'pegaprox_node_apt_updates_available', 'node', cluster_id=CID)
    assert 'incus-1' not in got and got == {'incus-2': 0, 'incus-3': 0}


def test_a_standby_starts_no_apt_read(ssh_app, scrape, monkeypatch):
    api, fake, ssh, mgr = ssh_app
    monkeypatch.setattr(mx.ha, 'is_active', lambda: False)
    body = scrape(api)
    assert _no_reads_running()
    assert _plans(ssh) == [] and samples(body, 'pegaprox_node_apt_updates_available', cluster_id=CID) == {}


def test_the_proxmox_apt_gauge_and_storage_rows_are_as_before(monkeypatch):
    """Proxmox VE: the gauge asks the node beside the scrape (a read that does not wait for
    the node here is done at once), cached as before, and a storage row that is not active
    still says 0."""
    calls = []

    class Pve:
        cluster_type = 'proxmox'

        def get_node_apt_updates(self, node):
            calls.append(node)
            return [{'Package': 'pve-manager'}]
    with mx._apt_update_cache_lock:
        mx._apt_update_cache.clear()
    assert mx._node_apt_updates_available('cluster_1', Pve(), 'pve1') == 1
    assert mx._node_apt_updates_available('cluster_1', Pve(), 'pve1') == 1
    assert calls == ['pve1']
    fam = {n: [] for n in ('pegaprox_storage_active', 'pegaprox_storage_inactive_nodes', 'pegaprox_storage_used_bytes',
                           'pegaprox_storage_total_bytes')}
    mx._put_storage(fam, {'cluster_id': 'cluster_1', 'cluster': 'pve'},
                    [{'node': 'pve1', 'storage': 'local', 'type': 'dir', 'shared': False, 'active': False,
                      'used': None, 'total': None}])
    assert fam['pegaprox_storage_active'] == [
        'pegaprox_storage_active{cluster_id="cluster_1",cluster="pve",node="pve1",storage="local",type="dir",'
        'shared="0"} 0']
    with mx._apt_update_cache_lock:
        mx._apt_update_cache.clear()


# -- the storage overview --------------------------------------------------------------------

def test_the_storage_overview_lists_the_pools_of_an_incus_cluster(app_lab, seed):
    api, mgr, fake = app_lab
    fake.clear_calls()
    body = admin(api, seed).get('/api/storage-overview').get_json()
    (entry,) = [c for c in body['clusters'] if c['cluster_id'] == CID]
    assert entry == {'cluster_id': CID, 'cluster_name': 'lab', 'state': 'ok', 'count': 3}
    rows = [r for r in body['storages'] if r['cluster_id'] == CID]
    assert [(r['node'], r['storage'], r['type'], r['active'], r['used'], r['total'], r['percent']) for r in rows] == [
        (m, 'local', 'dir', True, 3 * GIB, 22 * GIB, 13.6) for m in ('incus-1', 'incus-2', 'incus-3')]
    assert fake.calls == []
    mgr._step_ok.pop('storage')
    body = admin(api, seed).get('/api/storage-overview').get_json()
    assert [c['state'] for c in body['clusters'] if c['cluster_id'] == CID] == ['unreadable']
    assert [r for r in body['storages'] if r['cluster_id'] == CID] == []


def test_a_confined_caller_gets_no_pool_of_the_cluster(app_lab, seed):
    api, mgr, fake = app_lab
    tina = tenant(api, seed, 'tina', {'tenant-a': ['vm.view']})
    body = tina.get('/api/storage-overview').get_json()
    assert [c['state'] for c in body['clusters'] if c['cluster_id'] == CID] == ['confined']
    assert body['storages'] == []


def test_the_guest_inventory_takes_no_incus_cluster_as_before(app_lab, seed):
    api, mgr, fake = app_lab
    body = admin(api, seed).get('/api/inventory/guests').get_json()
    assert [c for c in body['clusters'] if c['cluster_id'] == CID] == []


def test_a_member_whose_apt_read_was_cut_at_the_deadline_is_unknown(ssh_app, scrape, monkeypatch):
    """The batch ends at its deadline and the read still running is killed: its old 0 is no
    answer of now, it is unknown (a new time, no value); the members that answered keep theirs."""
    import time

    import gevent
    from pegaprox.core import incus_ssh
    api, fake, ssh, mgr = ssh_app
    old = time.time() - mx._APT_UPDATE_CACHE_TTL - 60
    with mx._incus_apt_lock:
        mx._incus_apt[CID] = {m: (old, 0) for m in ('incus-1', 'incus-2', 'incus-3')}

    def apt(node):
        if node == 'incus-2':
            gevent.sleep(5)
        return [{'Package': 'openssl'}] if node == 'incus-1' else []
    monkeypatch.setattr(mgr, 'get_node_apt_updates', apt)
    monkeypatch.setattr(incus_ssh, 'APT_PLAN_TIMEOUT', -29.5)
    started = time.time()
    scrape(api)
    assert _no_reads_running()
    with mx._incus_apt_lock:
        held = dict(mx._incus_apt[CID])
    assert held['incus-1'][1] == 1 and held['incus-3'][1] == 0
    assert held['incus-2'][1] is None and held['incus-2'][0] >= started, held
    assert mx._incus_apt_available(CID, 'incus-2', time.time()) is None
