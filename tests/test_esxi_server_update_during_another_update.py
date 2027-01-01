"""An update of an ESXi or PBS server that runs while another one is still connecting sees
the server that other update stored.

update_vmware_server saved the row, then logged the new manager in, and only then put it
into the registry; update_pbs_server did the same. For the whole connect() the row already
named the new host and links while the registry still held the old manager. A second PUT
in that window:

  * (ESXi) with only {"notes": ...} passed the host guard, which compares with the row, and
    took the password from the old manager, so the real stored password went to the host
    the first PUT had just set, with a made-up password
  * found the old links on the registry, got in as a tenant the first PUT was unlinking,
    and wrote its own links back
  * and a delete in the window came back, because the first PUT registered its manager
    after the delete had removed it

The new manager is registered right after the save now, before connect(), and the ESXi
update takes the live manager's password only where that manager logs in to the host and
port being saved. connect() is replaced; the second request is sent from inside it.
MK Jan 2027
"""
import json

import pytest

import pegaprox.globals as ppglobals
from pegaprox.core import pbs as corepbs
from pegaprox.core.vmware import VMwareManager, save_vmware_server
from test_esxi_server_writes_need_the_whole_server import PERMS

SID = 'esx-race'
OLD_HOST, NEW_HOST = '10.0.0.5', '10.0.0.66'
STORED = {'name': 'lab esxi', 'host': OLD_HOST, 'port': 443, 'username': 'root',
          'password': 'stored-pw', 'server_type': 'esxi', 'ssl_verify': False,
          'notes': '', 'linked_clusters': ['cluster_1', 'cluster_2']}


def _vrow(seed, sid=SID):
    r = seed.db.conn.execute('SELECT * FROM vmware_servers WHERE id = ?', (sid,)).fetchone()
    if r is None:
        return None
    r = dict(r)
    r['password'] = seed.db._decrypt(r['pass_encrypted']) if r['pass_encrypted'] else ''
    r['linked_clusters'] = json.loads(r['linked_clusters'] or '[]')
    return r


class _Inside:
    """connect() of the patched class: records (host, port, password) of each login and runs
    `during` once, from inside the first one that matches `first`."""

    def __init__(self):
        self.seen, self.during, self.first, self.answer = [], None, None, None

    def __call__(self, mgr):
        self.seen.append((mgr.host, getattr(mgr, 'port', None), mgr.password))
        if self.during and (self.first is None or self.first(mgr)):
            fn, self.during = self.during, None
            self.answer = fn()
        mgr.connected = False
        return False


@pytest.fixture
def esx_connect(monkeypatch):
    inside = _Inside()
    monkeypatch.setattr(VMwareManager, 'connect', lambda self: inside(self))
    return inside


@pytest.fixture
def esx(api, seed, esx_connect):
    seed.tenant('tenant_ab', clusters=['cluster_1', 'cluster_2'])
    seed.tenant('tenant_c', clusters=['cluster_3'])
    ppglobals.vmware_managers.pop(SID, None)
    save_vmware_server(SID, dict(STORED))
    ppglobals.vmware_managers[SID] = VMwareManager(SID, dict(STORED))
    try:
        yield
    finally:
        ppglobals.vmware_managers.pop(SID, None)


@pytest.fixture
def mallory(api, seed, esx):
    """Holds both linked clusters unconfined, and the ESXi rights: may change the server."""
    return api.as_user(seed.user('mallory', role='user', tenant_id='tenant_ab', permissions=PERMS))


@pytest.fixture
def boss(api, seed, esx):
    return api.as_user(seed.user('boss', role='admin'))


def test_a_second_update_sends_no_stored_password_to_the_host_the_first_one_set(mallory, seed, esx_connect):
    esx_connect.first = lambda m: m.host == NEW_HOST
    esx_connect.during = lambda: mallory.put(f'/api/vmware/{SID}', json={'notes': '.'})

    r = mallory.put(f'/api/vmware/{SID}', json={'host': NEW_HOST, 'password': 'made-up'})

    assert r.status_code == 200, r.get_json()
    assert esx_connect.answer is not None and esx_connect.answer.status_code == 200
    assert (NEW_HOST, 443, 'stored-pw') not in esx_connect.seen, esx_connect.seen
    assert [pw for host, _, pw in esx_connect.seen if host == NEW_HOST] == ['made-up', 'made-up']
    row = _vrow(seed)
    assert (row['host'], row['password']) == (NEW_HOST, 'made-up')
    assert ppglobals.vmware_managers[SID].password == 'made-up'


def test_a_tenant_being_unlinked_cannot_write_its_links_back_meanwhile(boss, mallory, seed, esx_connect):
    esx_connect.during = lambda: mallory.put(
        f'/api/vmware/{SID}', json={'notes': 'mine', 'linked_clusters': ['cluster_1', 'cluster_2']})

    r = boss.put(f'/api/vmware/{SID}', json={'linked_clusters': ['cluster_3']})

    assert r.status_code == 200, r.get_json()
    assert esx_connect.answer.status_code == 403, esx_connect.answer.get_json()
    assert _vrow(seed)['linked_clusters'] == ['cluster_3']
    assert ppglobals.vmware_managers[SID].linked_clusters == ['cluster_3']


def test_a_slower_older_save_does_not_register_the_old_links_last(boss, mallory, seed, esx_connect):
    esx_connect.during = lambda: boss.put(f'/api/vmware/{SID}', json={'linked_clusters': ['cluster_3']})

    r = mallory.put(f'/api/vmware/{SID}', json={'notes': 'mine'})

    assert r.status_code == 200, r.get_json()
    assert esx_connect.answer.status_code == 200, esx_connect.answer.get_json()
    assert _vrow(seed)['linked_clusters'] == ['cluster_3']
    assert ppglobals.vmware_managers[SID].linked_clusters == ['cluster_3']


def test_a_server_deleted_meanwhile_stays_deleted(boss, seed, esx_connect):
    esx_connect.during = lambda: boss.delete(f'/api/vmware/{SID}')

    r = boss.put(f'/api/vmware/{SID}', json={'notes': 'edited'})

    assert r.status_code == 200, r.get_json()
    assert esx_connect.answer.status_code == 200
    assert SID not in ppglobals.vmware_managers
    assert _vrow(seed) is None


def test_the_live_password_is_still_used_for_the_host_it_logs_in_to(boss, seed, esx_connect):
    """A row whose password no longer decrypts keeps working on its own host."""
    seed.db.conn.execute("UPDATE vmware_servers SET pass_encrypted = 'not-a-ciphertext' WHERE id = ?", (SID,))
    seed.db.conn.commit()

    r = boss.put(f'/api/vmware/{SID}', json={'notes': 'edited'})

    assert r.status_code == 200, r.get_json()
    assert esx_connect.seen == [(OLD_HOST, 443, 'stored-pw')]


# --- the PBS twin -----------------------------------------------------------------------------

PBS_ID = 'pbs-race'
PBS = {'name': 'Shared', 'host': 'pbs.example.com', 'port': 8007, 'user': 'root@pam',
       'password': 'REAL-PASSWORD', 'fingerprint': ':'.join(['AB'] * 32), 'ssl_verify': True,
       'linked_clusters': ['cluster_1', 'cluster_2'], 'notes': ''}


@pytest.fixture
def pbs_connect(monkeypatch):
    inside = _Inside()
    monkeypatch.setattr(corepbs.PBSManager, 'connect', lambda self: inside(self))
    return inside


@pytest.fixture
def pbs(api, seed, pbs_connect):
    seed.tenant('tenant_ab', clusters=['cluster_1', 'cluster_2'])
    seed.tenant('tenant_c', clusters=['cluster_3'])
    ppglobals.pbs_managers.pop(PBS_ID, None)
    corepbs.save_pbs_server(PBS_ID, dict(PBS))
    ppglobals.pbs_managers[PBS_ID] = corepbs.PBSManager(PBS_ID, dict(PBS))
    owner = api.as_user(seed.user('ab_admin', role='user', tenant_id='tenant_ab',
                                  permissions=['pbs.config', 'pbs.view']))
    admin = api.as_user(seed.user('boss', role='admin'))
    try:
        yield owner, admin
    finally:
        ppglobals.pbs_managers.pop(PBS_ID, None)


def _prow(seed):
    r = seed.db.conn.execute('SELECT * FROM pbs_servers WHERE id = ?', (PBS_ID,)).fetchone()
    return None if r is None else dict(r)


def test_a_pbs_tenant_being_unlinked_cannot_write_its_links_back_meanwhile(pbs, seed, pbs_connect):
    owner, admin = pbs
    pbs_connect.during = lambda: owner.put(f'/api/pbs/{PBS_ID}', json={
        'notes': 'mine', 'linked_clusters': ['cluster_1', 'cluster_2']})

    r = admin.put(f'/api/pbs/{PBS_ID}', json={'linked_clusters': ['cluster_3']})

    assert r.status_code == 200, r.get_json()
    assert pbs_connect.answer.status_code == 403, pbs_connect.answer.get_json()
    assert json.loads(_prow(seed)['linked_clusters']) == ['cluster_3']
    assert ppglobals.pbs_managers[PBS_ID].linked_clusters == ['cluster_3']


def test_a_slower_older_pbs_save_does_not_register_the_old_links_last(pbs, seed, pbs_connect):
    owner, admin = pbs
    pbs_connect.during = lambda: admin.put(f'/api/pbs/{PBS_ID}', json={'linked_clusters': ['cluster_3']})

    r = owner.put(f'/api/pbs/{PBS_ID}', json={'notes': 'mine'})

    assert r.status_code == 200, r.get_json()
    assert pbs_connect.answer.status_code == 200, pbs_connect.answer.get_json()
    assert json.loads(_prow(seed)['linked_clusters']) == ['cluster_3']
    assert ppglobals.pbs_managers[PBS_ID].linked_clusters == ['cluster_3']


def test_a_pbs_server_deleted_meanwhile_stays_deleted(pbs, seed, pbs_connect):
    _, admin = pbs
    pbs_connect.during = lambda: admin.delete(f'/api/pbs/{PBS_ID}')

    r = admin.put(f'/api/pbs/{PBS_ID}', json={'notes': 'edited'})

    assert r.status_code == 200, r.get_json()
    assert pbs_connect.answer.status_code == 200
    assert PBS_ID not in ppglobals.pbs_managers
    assert _prow(seed) is None
