"""Notes, Pool and a column picker for the guest lists (#1225): the server side.

The Notes column of All Guests (GET /api/inventory/guests/page?notes=1) and of a cluster's
Resources list (GET /api/clusters/<id>/guest-notes) is served from the guest search index,
which reads the guest configs in the background: never one read per guest and request, and
a guest whose config was not read yet says so ('pending') instead of showing no notes. What
each account picks in the column picker is kept on the server (/api/user/list-columns), per
list and view. A pool-, VM-ACL- or tenant-confined caller, by session or by token, gets the
notes of their own guests only. The clusters are faked at the manager calls the routes make;
the browser side is in tests/test_guest_notes_and_columns_1225_ui.py.
MK Dec 2026
"""
import json
import time

import pytest

from pegaprox.background import guest_index
from pegaprox.utils.auth import create_api_token

from test_global_guest_table import C1, XEN, _Cluster, _vm
from test_audit_bola_high_2026_09 import _seed_pool_membership

PAGE = '/api/inventory/guests/page'
COLS = '/api/user/list-columns'


def _notes_url(cid='c1', **q):
    return f'/api/clusters/{cid}/guest-notes?' + '&'.join(f'{k}={v}' for k, v in q.items())


def _read(cid, vmid, name, notes, vm_type='qemu', status='running', node='pve1'):
    """A config the index took, as the drift sweep or an opened config hands it one: in the
    state and on the node the guest list shows the guest in at the read."""
    cfg = {'name' if vm_type == 'qemu' else 'hostname': name} if name is not None else {}
    if notes is not None:
        cfg['description'] = notes
    guest_index.ingest(cid, vm_type, vmid, cfg, status, node)


def _row(vmid, name, vm_type='qemu', status='running', node='pve1', uptime=3600):
    """A row of the guest list as /cluster/resources has it."""
    return {'vmid': vmid, 'name': name, 'type': vm_type, 'status': status, 'node': node,
            'uptime': uptime if status == 'running' else 0}


@pytest.fixture
def estate(api, seed):
    c1 = api.set_manager('c1', _Cluster('Testi', C1))
    x1 = api.set_manager('x1', _Cluster('Xen', XEN, cluster_type='xcpng'))
    # 101 web01 has notes, 102 db01 (a container) has none, 103 lab was never read, 104 was
    # read from the guest that had the id before, under another name
    _read('c1', 101, 'web01', 'Owner: team A\nMaintenance: sundays 02:00')
    _read('c1', 102, 'db01', '', vm_type='lxc', node='pve2')
    _read('c1', 104, 'someone-else', 'notes of a deleted guest', status='paused')
    return type('Estate', (), {'api': api, 'seed': seed, 'c1': c1, 'x1': x1})


def _admin(estate):
    return estate.api.as_user(estate.seed.user('root', role='admin'))


def _notes(body):
    return {g['vmid']: (g['notes_state'], g['notes'], g['notes_cut']) for g in body['guests']}


# --- the guest search index -------------------------------------------------------------------

def test_not_read_yet_is_told_apart_from_no_notes():
    guest_index.clear()
    assert guest_index.notes_of(None, _row(100, 'web01')) == ('pending', None, False)
    # a read that failed leaves an entry without a read
    guest_index._mark_tried('c9', ('qemu', 100))
    assert guest_index.notes_of(guest_index.snapshot('c9')[('qemu', 100)], _row(100, 'web01')) == ('pending', None, False)
    _read('c9', 101, 'web01', '')
    _read('c9', 102, 'db01', 'backup at night')
    got = guest_index.snapshot('c9')
    assert guest_index.notes_of(got[('qemu', 101)], _row(101, 'web01')) == ('ok', '', False)
    assert guest_index.notes_of(got[('qemu', 102)], _row(102, 'DB01 ')) == ('ok', 'backup at night', False)
    # read from a guest of another name: the id went to a new guest, its notes are not these
    assert guest_index.notes_of(got[('qemu', 102)], _row(102, 'web02')) == ('pending', None, False)
    # a read that fails after a good one keeps what was read
    guest_index._mark_tried('c9', ('qemu', 102))
    assert guest_index.notes_of(guest_index.snapshot('c9')[('qemu', 102)], _row(102, 'db01')) == ('ok', 'backup at night', False)
    guest_index.clear()


def test_the_notes_of_the_guest_that_had_the_id_before_go_to_no_new_one():
    # MK Dec 2026 - the id of a deleted guest goes to the next new one. Its notes stay in the
    # index until the refresher reads the id again, and are not the new guest's to show
    guest_index.clear()
    old = 'OLD_GUEST_NOTE: prior tenant backup location'
    # the guest before set no name: its entry used to pass for any name on the id
    _read('c9', 101, None, old)
    entry = guest_index.snapshot('c9')[('qemu', 101)]
    assert guest_index.notes_of(entry, _row(101, 'new-guest')) == ('pending', None, False)
    # still the guest it was (the list shows a guest without a name as 'VM 101')
    assert guest_index.notes_of(entry, _row(101, 'VM 101')) == ('ok', old, False)
    # the same name, but started after the read: a guest made anew on the id
    _read('c9', 102, 'web', old)
    later = guest_index.snapshot('c9')[('qemu', 102)]['read'] + 3600
    assert guest_index.notes_of(guest_index.snapshot('c9')[('qemu', 102)], _row(102, 'web', uptime=60),
                                listed_at=later) == ('pending', None, False)
    assert guest_index.notes_of(guest_index.snapshot('c9')[('qemu', 102)], _row(102, 'web', uptime=7200),
                                listed_at=later) == ('ok', old, False)
    # stopped since the read, or on another node now
    entry = guest_index.snapshot('c9')[('qemu', 102)]
    assert guest_index.notes_of(entry, _row(102, 'web', status='stopped'))[0] == 'pending'
    assert guest_index.notes_of(entry, _row(102, 'web', node='pve7'))[0] == 'pending'
    guest_index.clear()


def test_the_drift_sweep_keeps_the_node_it_read_a_guest_on():
    # MK Dec 2026 - the drift sweep reads each config on the node the list shows the guest on, and
    # its read says so: a guest made anew on the id on another node gets none of these notes
    from pegaprox.api import drift
    from test_guest_search_index import CONFIGS, VMS, _Pve
    guest_index.clear()
    drift._fetch_state(_Pve([dict(v) for v in VMS], CONFIGS), 'c9')
    got = guest_index.snapshot('c9')
    assert {k: v.get('node') for k, v in got.items()} == {('qemu', 100): 'n1', ('qemu', 101): 'n1', ('lxc', 900): 'n2'}
    web = dict(VMS[0], uptime=3600)
    assert guest_index.notes_of(got[('qemu', 100)], web)[0] == 'ok'
    assert guest_index.notes_of(got[('qemu', 100)], dict(web, node='n3')) == ('pending', None, False)
    guest_index.clear()


def test_long_notes_are_kept_to_their_start_and_say_so():
    guest_index.clear()
    _read('c9', 101, 'web01', 'x' * 5000)
    _read('c9', 102, 'db01', 'y' * guest_index.NOTES_MAX)
    got = guest_index.snapshot('c9')
    state, text, cut = guest_index.notes_of(got[('qemu', 101)], _row(101, 'web01'))
    assert (state, len(text), cut) == ('ok', guest_index.NOTES_MAX, True)
    assert guest_index.notes_of(got[('qemu', 102)], _row(102, 'db01'))[2] is False
    guest_index.clear()


# --- All Guests: GET /api/inventory/guests/page?notes=1 ----------------------------------------

def test_the_page_carries_no_notes_unless_it_asks(estate):
    r = _admin(estate).get(PAGE)
    assert r.status_code == 200
    assert all('notes' not in g and 'notes_state' not in g for g in r.get_json()['guests'])


def test_the_notes_of_a_page_come_from_the_index(estate):
    r = _admin(estate).get(PAGE + '?notes=1')
    assert r.status_code == 200, r.get_json()
    got = _notes(r.get_json())
    assert got[101] == ('ok', 'Owner: team A\nMaintenance: sundays 02:00', False)
    assert got[102] == ('ok', '', False)
    assert got[103] == ('pending', None, False)
    assert got[104] == ('pending', None, False)
    assert got[900] == ('pending', None, False)
    # an XCP-ng pool: the index reads Proxmox configs only
    assert got[301] == ('unsupported', None, False)
    # nothing per guest: the fake managers raise on any call of their own (_api_get)
    assert estate.c1.reads == [6] and estate.x1.reads == [60]


def test_notes_true_is_the_same_and_another_word_is_a_400(estate):
    c = _admin(estate)
    assert _notes(c.get(PAGE + '?notes=true').get_json())[101][0] == 'ok'
    assert all('notes' not in g for g in c.get(PAGE + '?notes=0').get_json()['guests'])
    r = c.get(PAGE + '?notes=yes')
    assert r.status_code == 400 and 'notes' in r.get_json()['error']


def test_the_notes_are_of_the_page_only(estate):
    body = _admin(estate).get(PAGE + '?notes=1&limit=2&sort=vmid').get_json()
    assert [g['vmid'] for g in body['guests']] == [101, 102] and set(_notes(body)) == {101, 102}


def test_the_pool_column_sorts(estate):
    body = _admin(estate).get(PAGE + '?sort=pool&dir=desc').get_json()
    assert [g['pool'] for g in body['guests']][:1] == ['prod']
    assert body['guests'][0]['vmid'] == 101


def test_notes_search_still_finds_by_the_notes(estate):
    body = _admin(estate).get(PAGE + '?q=notes:sundays&notes=1').get_json()
    assert [g['vmid'] for g in body['guests']] == [101]
    # the notes of the guest that had 104 before are nobody's now
    assert _admin(estate).get(PAGE + '?q=notes:deleted').get_json()['guests'] == []


def test_a_pool_confined_user_gets_the_notes_of_their_guest_only(estate):
    _read('c1', 103, 'lab', 'team A lab box', status='stopped', node='pve2')
    estate.seed.tenant('t_confined', [])
    estate.seed.pool('c1', 'pool1', 'pooled', ['vm.view'])
    _seed_pool_membership('c1', {103: ('qemu', 'pool1'), 101: ('qemu', 'other')})
    c = estate.api.as_user(estate.seed.user('pooled', role='user', tenant_id='t_confined'))
    body = c.get(PAGE + '?notes=1').get_json()
    assert _notes(body) == {103: ('ok', 'team A lab box', False)}
    # the notes of a guest outside the grant find nothing either
    assert c.get(PAGE + '?q=notes:sundays&notes=1').get_json()['guests'] == []


# --- a cluster's Resources list: GET /api/clusters/<id>/guest-notes ---------------------------

def test_the_notes_of_the_guests_asked_for(estate):
    r = _admin(estate).get(_notes_url(vmids='101,102,103,104,999'))
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body['supported'] is True and 'matches' not in body
    assert body['notes'] == {
        '101': {'state': 'ok', 'text': 'Owner: team A\nMaintenance: sundays 02:00', 'cut': False},
        '102': {'state': 'ok', 'text': '', 'cut': False},
        '103': {'state': 'pending', 'text': None, 'cut': False},
        '104': {'state': 'pending', 'text': None, 'cut': False},
    }
    # one read of the guest list the loop keeps fresh, nothing per guest
    assert estate.c1.reads == [6]


def test_notes_text_finds_the_guests_and_counts_the_unread(estate):
    body = _admin(estate).get(_notes_url(q='TEAM%20a')).get_json()
    # 103, 104 and the template 900 are not read yet: they may hold it unseen
    assert body == {'supported': True, 'matches': [101], 'pending': 3, 'cut': 0}
    body = _admin(estate).get(_notes_url(q='zzz', vmids='101')).get_json()
    assert body['matches'] == [] and body['notes']['101']['state'] == 'ok'


def test_notes_searched_in_their_start_only_are_counted(estate):
    # MK Dec 2026 - the index keeps the first 2048 characters of the notes: a text further on
    # is not found, and the answer says how many guests that may be
    _read('c1', 101, 'web01', 'a' * 3000 + ' customer x')
    _read('c1', 102, 'db01', 'customer x ' + 'b' * 3000, vm_type='lxc', node='pve2')
    body = _admin(estate).get(_notes_url(q='customer')).get_json()
    assert body['matches'] == [102] and body['cut'] == 1, body
    # notes cut but holding the text in their start are found, not counted
    body = _admin(estate).get(_notes_url(q='aaaa')).get_json()
    assert body['matches'] == [101] and body['cut'] == 1, body


def test_a_guest_made_anew_on_an_id_gets_none_of_the_old_notes(estate):
    # MK Dec 2026 - the guest that had 101 before set no name, so its entry would pass for any
    # name: neither list hands its notes to whoever may see the guest on the id now
    _read('c1', 101, None, 'OLD_GUEST_NOTE: prior tenant backup location')
    c = _admin(estate)
    assert c.get(_notes_url(vmids='101')).get_json()['notes']['101'] == {'state': 'pending', 'text': None, 'cut': False}
    body = c.get(_notes_url(q='old_guest_note')).get_json()
    assert body['matches'] == [] and body['pending'] == 4
    assert _notes(c.get(PAGE + '?notes=1').get_json())[101] == ('pending', None, False)
    # nor those of a guest that ran on the id and stopped since: 103 is stopped now
    _read('c1', 103, 'lab', 'notes of the running one', node='pve2')
    assert c.get(_notes_url(vmids='103')).get_json()['notes']['103']['state'] == 'pending'
    assert _notes(c.get(PAGE + '?notes=1').get_json())[103] == ('pending', None, False)


@pytest.mark.parametrize('query, why', [
    ('', 'vmids or q'), ('vmids=abc', 'vmids'), ('vmids=1,,2', 'vmids'), ('vmids=' + ','.join(['1'] * 501), 'vmids'),
    ('q=' + 'x' * 201, 'q is at most'),
])
def test_a_malformed_query_is_a_400(estate, query, why):
    r = _admin(estate).get('/api/clusters/c1/guest-notes?' + query)
    assert r.status_code == 400 and why in r.get_json()['error'], r.get_json()


def test_an_xcpng_pool_has_no_notes_here(estate):
    body = _admin(estate).get(_notes_url('x1', vmids='301', q='a')).get_json()
    assert body == {'supported': False, 'notes': {}, 'matches': [], 'pending': 0, 'cut': 0}


def test_an_unreadable_guest_list_hands_out_nothing(api, seed):
    api.set_manager('c4', _Cluster('Locked', unread=True))
    r = api.as_user(seed.user('root', role='admin')).get(_notes_url('c4', vmids='101'))
    assert r.status_code == 503 and 'notes' not in r.get_json()


def test_an_offline_cluster_and_an_unknown_one(api, seed):
    api.set_manager('c3', _Cluster('Cold', C1, connected=False)).connection_error = 'timed out'
    c = api.as_user(seed.user('root', role='admin'))
    assert c.get(_notes_url('c3', vmids='101')).status_code == 503
    assert c.get(_notes_url('nope', vmids='101')).status_code == 404


def test_the_route_is_get_only_and_wants_a_session(api):
    rules = [r for r in api.app.url_map.iter_rules() if r.rule == '/api/clusters/<cluster_id>/guest-notes']
    assert [sorted(r.methods - {'HEAD', 'OPTIONS'}) for r in rules] == [['GET']]
    assert api.anon().get(_notes_url(vmids='101')).status_code == 401


def _pooled(estate, name='pooled'):
    _read('c1', 103, 'lab', 'team A lab box', status='stopped', node='pve2')
    estate.seed.tenant('t_confined', [])
    estate.seed.pool('c1', 'pool1', name, ['vm.view'])
    _seed_pool_membership('c1', {103: ('qemu', 'pool1'), 101: ('qemu', 'other')})
    return estate.seed.user(name, role='user', tenant_id='t_confined')


def test_a_pool_confined_user_gets_no_notes_outside_the_pool(estate):
    c = estate.api.as_user(_pooled(estate))
    body = c.get(_notes_url(vmids='101,102,103')).get_json()
    assert body['notes'] == {'103': {'state': 'ok', 'text': 'team A lab box', 'cut': False}}
    # web01 holds "team A" too: not found, not counted
    assert c.get(_notes_url(q='team')).get_json() == {'supported': True, 'matches': [103], 'pending': 0, 'cut': 0}


def test_a_token_of_a_pool_confined_user_gets_no_more_than_the_user(estate):
    _pooled(estate, 'otto')
    res = create_api_token('otto', 'ci', role='viewer')
    assert res.get('token'), res
    r = estate.api.anon().get(_notes_url(vmids='101,103', q='team'),
                              headers={'Authorization': f"Bearer {res['token']}"})
    assert r.status_code == 200, r.get_json()
    assert list(r.get_json()['notes']) == ['103'] and r.get_json()['matches'] == [103]


def test_a_vm_acl_confined_user_gets_their_guest_only(estate):
    estate.seed.tenant('acme', ['c1'])
    estate.seed.vm_acl('c1', 102, users=['portal'])
    estate.seed.vm_acl('c1', 101, users=['someone'])
    c = estate.api.as_user(estate.seed.user('portal', role='user', tenant_id='t_none'))
    estate.seed.tenant('t_none', [])
    body = c.get(_notes_url(vmids='101,102', q='team')).get_json()
    assert list(body['notes']) == ['102'] and body['matches'] == []


def test_without_vm_view_no_notes_at_all(estate):
    estate.seed.tenant('acme', ['c1'])
    c = estate.api.as_user(estate.seed.user('nov', role='user', tenant_id='acme', denied=['vm.view']))
    body = c.get(_notes_url(vmids='101,102', q='team')).get_json()
    assert body == {'supported': True, 'notes': {}, 'matches': [], 'pending': 0, 'cut': 0}


def test_another_tenant_gets_a_403(estate):
    estate.seed.tenant('acme', ['c1'])
    estate.seed.tenant('initech', [])
    c = estate.api.as_user(estate.seed.user('milton', role='user', tenant_id='initech'))
    assert c.get(_notes_url(vmids='101', q='team')).status_code == 403


def test_ten_thousand_guests_are_searched_by_their_notes_without_a_read_each(api, seed):
    fleet = [_vm(1000 + i, f'g{i:05d}', f'n{i % 50:02d}') for i in range(10000)]
    api.set_manager('a', _Cluster('Alpha', fleet))
    for i in range(0, 10000, 2):
        _read('a', 1000 + i, f'g{i:05d}', f'customer {i % 7}', node=f'n{i % 50:02d}')
    c = api.as_user(seed.user('root', role='admin'))
    t0 = time.monotonic()
    body = c.get(_notes_url('a', q='customer%203')).get_json()
    spent = time.monotonic() - t0
    assert body['matches'] == [1000 + i for i in range(0, 10000, 2) if i % 7 == 3]
    assert body['pending'] == 5000 and spent < 5, spent
    page = c.get(_notes_url('a', vmids=','.join(str(1000 + i) for i in range(500)))).get_json()['notes']
    assert len(page) == 500 and page['1000']['state'] == 'ok' and page['1001']['state'] == 'pending'


# --- the column picker: /api/user/list-columns --------------------------------------------------

def test_a_new_account_has_no_choice_and_learns_the_columns(api, seed):
    r = api.as_user(seed.user('alice', role='user')).get(COLS)
    assert r.status_code == 200
    body = r.get_json()
    assert body['lists'] == {} and body['views'] == ['all', 'qemu', 'lxc']
    assert 'notes' in body['columns']['all_guests'] and 'pool' in body['columns']['resources']


def test_a_choice_is_kept_per_list_and_view_and_audited(api, seed, db):
    c = api.as_user(seed.user('alice', role='user'))
    r = c.put(COLS, json={'list': 'all_guests', 'view': 'all', 'columns': {'notes': True, 'pool': True, 'tags': False}})
    assert r.status_code == 200, r.get_json()
    r = c.put(COLS, json={'list': 'resources', 'view': 'lxc', 'columns': {'pool': True, 'agent': False}})
    assert r.get_json()['lists'] == {
        'all_guests': {'all': {'tags': False, 'pool': True, 'notes': True}},
        'resources': {'lxc': {'agent': False, 'pool': True}},
    }
    assert c.get(COLS).get_json()['lists']['resources'] == {'lxc': {'agent': False, 'pool': True}}
    audit = db.conn.execute("SELECT user, details FROM audit_log WHERE action = 'user.list_columns_updated' "
                            "ORDER BY id").fetchall()
    assert [(a['user'], a['details']) for a in audit] == [
        ('alice', 'Guest list columns all_guests/all: pool, notes'),
        ('alice', 'Guest list columns resources/lxc: pool')]
    # a reset drops the view's own choice
    assert c.put(COLS, json={'list': 'resources', 'view': 'lxc', 'reset': True}).get_json()['lists'] == {
        'all_guests': {'all': {'tags': False, 'pool': True, 'notes': True}}}


def test_one_account_never_sees_or_changes_the_choice_of_another(api, seed):
    a = api.as_user(seed.user('alice', role='admin'))
    b = api.as_user(seed.user('bob', role='viewer'))
    a.put(COLS, json={'list': 'all_guests', 'columns': {'notes': True}})
    assert b.get(COLS).get_json()['lists'] == {}
    # the body names no account: bob's write is bob's
    b.put(COLS, json={'list': 'all_guests', 'columns': {'notes': False}, 'username': 'alice'})
    assert a.get(COLS).get_json()['lists'] == {'all_guests': {'all': {'notes': True}}}
    assert b.get(COLS).get_json()['lists'] == {'all_guests': {'all': {'notes': False}}}


@pytest.mark.parametrize('body, why', [
    (None, 'JSON object'), ([], 'JSON object'), ({'list': 'nodes', 'columns': {'a': True}}, 'list is one of'),
    ({'list': 'all_guests', 'view': 'tpl', 'columns': {'notes': True}}, 'view is one of'),
    ({'list': 'all_guests', 'columns': {}}, 'columns is an object'),
    ({'list': 'all_guests', 'columns': ['notes']}, 'columns is an object'),
    ({'list': 'all_guests', 'columns': {'agent': True}}, 'not a column of all_guests: agent'),
    ({'list': 'resources', 'columns': {'notes': 'yes'}}, 'true (shown) or false'),
    ({'list': 'resources', 'reset': True, 'columns': {'notes': True}}, 'reset takes no columns'),
    # a list or an object where a name belongs
    ({'list': [], 'columns': {'notes': True}}, 'list is one of'),
    ({'list': {'all_guests': 1}, 'columns': {'notes': True}}, 'list is one of'),
    ({'list': 'all_guests', 'view': ['all'], 'columns': {'notes': True}}, 'view is one of'),
    ({'list': 'all_guests', 'view': {'all': 1}, 'columns': {'notes': True}}, 'view is one of'),
])
def test_a_body_it_does_not_know_is_a_400_and_stores_nothing(api, seed, db, body, why):
    c = api.as_user(seed.user('alice', role='user'))
    r = c.put(COLS, data=json.dumps(body), headers={'Content-Type': 'application/json'})
    assert r.status_code == 400 and why in r.get_json()['error'], r.get_json()
    assert db.conn.execute('SELECT COUNT(*) FROM user_list_columns').fetchone()[0] == 0


class _CommitFails:
    """The connection of the store, with a commit the database turns down."""

    def __init__(self, real):
        self.real = real

    def execute(self, *a):
        return self.real.execute(*a)

    def commit(self):
        import sqlite3
        raise sqlite3.OperationalError('database is locked')

    def rollback(self):
        return self.real.rollback()


def test_a_choice_the_database_turns_down_leaves_nothing_open(api, seed, db, monkeypatch):
    # MK Dec 2026 - the store shares the connection with everything else: a write that failed
    # is rolled back, so the next commit of anything does not keep it after all
    from types import SimpleNamespace
    from pegaprox.core import list_columns
    c = api.as_user(seed.user('alice', role='user'))
    monkeypatch.setattr(list_columns, 'get_db', lambda: SimpleNamespace(conn=_CommitFails(db.conn)))
    r = c.put(COLS, json={'list': 'all_guests', 'columns': {'notes': True}})
    assert r.status_code == 500 and 'could not be saved' in r.get_json()['error']
    assert not db.conn.in_transaction
    db.conn.commit()
    assert db.conn.execute('SELECT COUNT(*) FROM user_list_columns').fetchone()[0] == 0
    monkeypatch.undo()
    assert c.get(COLS).get_json()['lists'] == {}


def test_the_routes_want_a_session_and_the_write_its_csrf_headers(api):
    assert api.anon().get(COLS).status_code == 401
    assert api.anon().put(COLS, json={'list': 'all_guests', 'columns': {'notes': True}}).status_code == 401


def test_the_choice_survives_a_new_connection_and_goes_with_the_account(api, seed):
    import pegaprox.core.db as dbmod
    c = api.as_user(seed.user('alice', role='user'))
    c.put(COLS, json={'list': 'all_guests', 'columns': {'notes': True}})
    # a sign-in writes the whole user row: the choice is not in it and stays
    db = dbmod.get_db()
    db.save_user('alice', db.get_user('alice'))
    dbmod._db = None
    dbmod.PegaProxDB._instance = None
    from pegaprox.core import list_columns
    assert list_columns.load('alice') == {'all_guests': {'all': {'notes': True}}}
    dbmod.get_db().delete_user('alice')
    assert list_columns.load('alice') == {}


def test_the_accounts_of_a_member_that_left_take_their_choice_along_in_one_commit(seed, db, monkeypatch):
    # MK Dec 2026 - once the mirrored accounts are gone no sweep finds their names again: their
    # column choice and favorites go in the same commit, not after it, so a purge that fails
    # afterwards leaves nothing the next account under the name would get
    import pegaprox.core.db as dbmod
    from pegaprox.core import federation, list_columns
    seed.user('mira', role='user')
    db.conn.execute("UPDATE users SET fed_home = 'peer-gone' WHERE username = 'mira'")
    db.conn.execute("INSERT INTO user_favorites (username, cluster_id, vmid, vm_type) VALUES ('mira', 'c1', 100, 'qemu')")
    db.conn.commit()
    list_columns.save('mira', 'all_guests', 'all', {'notes': True})

    def interrupted(self, *a, **kw):
        raise RuntimeError('interrupted')
    monkeypatch.setattr(dbmod.PegaProxDB, 'purge_user_grants', interrupted)
    federation.drop_mirror_rows('peer-gone')
    count = lambda sql: db.conn.execute(sql).fetchone()[0]
    assert count("SELECT COUNT(*) FROM users WHERE username = 'mira'") == 0
    assert list_columns.load('mira') == {}
    assert count("SELECT COUNT(*) FROM user_favorites WHERE username = 'mira'") == 0


def test_a_stored_choice_that_no_longer_reads_falls_back_to_the_defaults(db):
    from pegaprox.core import list_columns
    db.conn.executemany('INSERT INTO user_list_columns (username, list, view, columns) VALUES (?, ?, ?, ?)', [
        ('alice', 'all_guests', 'all', '{"notes": true, "gone": true}'),
        ('alice', 'resources', 'all', 'not json'),
        ('alice', 'resources', 'qemu', '["notes"]'),
        ('alice', 'old_list', 'all', '{"notes": true}'),
    ])
    db.conn.commit()
    assert list_columns.load('alice') == {'all_guests': {'all': {'notes': True}}}


def test_the_table_is_shared_with_the_group_and_the_ui_offers_the_same_columns():
    import os
    import re
    from pegaprox.core import ha, list_columns
    assert 'user_list_columns' in ha.SYNC_TABLES and 'user_list_columns' not in ha.LOCAL_TABLES
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, 'web', 'src', 'tables.js'), encoding='utf-8') as fh:
        src = fh.read()
    block = src[src.index('const GUEST_LIST_COLUMNS = {'):]
    block = block[:block.index('\n        };')]
    for list_id, cols in list_columns.LISTS.items():
        m = re.search(list_id + r": \[(.*?)\],", block, re.S)
        assert m, list_id
        assert tuple(re.findall(r"id: '([a-z]+)'", m.group(1))) == cols, list_id
