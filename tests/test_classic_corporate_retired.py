"""Classic Corporate is gone with 1.6: its accounts and its lock move to Corporate Redesigned.

Corporate Redesigned is a skin over the Corporate code, and classic Corporate was frozen since
1.5.0. The server side of the retirement:

  a) a start moves every account whose ui_layout is 'corporate' to 'corporate-redesigned' and
     an interface lock on 'corporate' (stored as JSON or as the bare word of a hand-made row)
     to the redesign. The next start finds nothing; other layouts and other settings stay.
  b) not on an HA standby: its rows are the active's, and a change made there would be kept
     as one not carried over at the next sync (sealed copy, banner, audit line). It reads
     them as the redesign until the active hands out its own. main() runs the step after the
     boot checks, only where ha.is_active() right before it writes; without that guard the
     copy is kept, so the guard is what keeps it away. The schema steps of the database do
     not ask the HA state, which the boot checks read afterwards.
  c) a row that still says 'corporate' (a backup restored later) reads as the redesign
     wherever the user record is read: get_user, get_all_users, /api/auth/check and the
     preferences read.
  d) the lock: a save that names 'corporate' (an older page, a script) stores the redesign,
     from JSON and from the form, and is audited as that. A stored 'corporate' pins the
     redesign on the public route and in the settings read.
  e) the preferences: a request for 'corporate' stores and answers the redesign, also under
     a lock on the redesign; under a lock on another layout it is refused like any other.

MK Dec 2026
"""
import ast
import inspect
import json

import pytest

import pegaprox.core.db as dbmod
from pegaprox.core import ha
from tests.conftest import _seed_user
from test_ha_core import env, _wire, B  # noqa: F401  (env is a fixture)
from test_ha_api import _audit
from test_ha_orphans import _leader, _member, _next_from_leader, _moves_on, _copies

REDESIGN = 'corporate-redesigned'


def _reopen():
    """The next start on the same file: __init__ runs the schema steps again."""
    dbmod._db = None
    dbmod.PegaProxDB._instance = None
    return dbmod.get_db()


def _start():
    """The next start as main() runs it: the schema steps, then the move where it may act."""
    db = _reopen()
    if ha.is_active():
        db.retire_classic_corporate()
    return db


def _person(db, name, layout, role='user'):
    _seed_user(db, name, role=role)
    row = db.get_user(name)
    row.update({'ui_layout': layout, 'language': 'en', 'theme': 'corporateDark', 'layout_chosen': True})
    db.save_user(name, row)
    out = db.get_user(name)
    out['username'] = name
    return out


def _raw_layouts(db):
    return {r[0]: r[1] for r in db.conn.execute('SELECT username, ui_layout FROM users')}


def _raw_lock(db):
    row = db.conn.execute("SELECT value FROM server_settings WHERE key = 'ui_layout_lock'").fetchone()
    return row[0] if row else None


def _pin_raw(db, value):
    """A lock row as a restore or a hand edit leaves it, past save_server_setting."""
    db.conn.execute("INSERT OR REPLACE INTO server_settings (key, value) VALUES ('ui_layout_lock', ?)", (value,))
    db.conn.commit()


@pytest.fixture
def admin(api, db):
    return api.as_user(_seed_user(db, 'root', role='admin'))


# --- a) the move at start ----------------------------------------------------------------------

def test_a_start_moves_the_classic_accounts_and_nothing_else(db):
    for name, layout in (('alice', 'corporate'), ('bob', 'modern'), ('carol', 'cloud'),
                         ('dave', 'classic'), ('erin', REDESIGN), ('frank', 'corporate')):
        _person(db, name, layout)
    assert _raw_layouts(db)['alice'] == 'corporate'

    reopened = _start()

    assert _raw_layouts(reopened) == {'alice': REDESIGN, 'bob': 'modern', 'carol': 'cloud',
                                      'dave': 'classic', 'erin': REDESIGN, 'frank': REDESIGN}
    # the theme and the rest of the row stay as they were
    assert reopened.get_user('alice')['theme'] == 'corporateDark'
    assert reopened.get_user('alice')['layout_chosen'] is True


@pytest.mark.parametrize('stored', [json.dumps('corporate'), 'corporate'], ids=['json', 'bare'])
def test_a_start_moves_a_lock_on_classic_corporate(db, stored):
    _pin_raw(db, stored)
    reopened = _start()
    assert _raw_lock(reopened) == json.dumps(REDESIGN)
    assert reopened.get_server_setting('ui_layout_lock') == REDESIGN


@pytest.mark.parametrize('value', ['modern', 'cloud', '', REDESIGN])
def test_another_lock_stays_as_it_is(db, value):
    db.save_server_setting('ui_layout_lock', value)
    db.save_server_setting('ui_language_lock', 'corporate')   # not the layout key: not touched
    reopened = _start()
    assert reopened.get_server_setting('ui_layout_lock') == value
    assert reopened.get_server_setting('ui_language_lock') == 'corporate'


def test_the_second_start_finds_nothing(db):
    _person(db, 'alice', 'corporate')
    _pin_raw(db, json.dumps('corporate'))
    first = _start()
    changes = first.conn.total_changes
    first.retire_classic_corporate()
    assert first.conn.total_changes == changes
    assert _raw_layouts(first) == {'alice': REDESIGN} and _raw_lock(first) == json.dumps(REDESIGN)


def test_a_move_writes_no_audit_entry(db):
    """The schema steps of a start write none, this one follows them."""
    _person(db, 'alice', 'corporate')
    before = db.conn.execute('SELECT COUNT(*) FROM audit_log').fetchone()[0]
    reopened = _start()
    assert reopened.conn.execute('SELECT COUNT(*) FROM audit_log').fetchone()[0] == before


# --- b) not on an HA standby --------------------------------------------------------------------

def _standby_in_step(env, db, seed):
    """A standby that took the active's users (alice on classic Corporate) and holds nothing
    else, as the upgrade finds it. Returns the snapshot it took."""
    for name in ('alice', 'bob', 'carol'):
        seed.user(name)
    db.conn.execute("UPDATE users SET ui_layout = 'corporate' WHERE username = 'alice'")
    db.conn.commit()
    _leader(env)
    one = _wire(ha.build_snapshot())
    _member(env, B)
    ha.apply_snapshot(one)
    assert ha.apply_snapshot(one)['captured'] is None
    return one


def test_the_move_is_no_change_made_on_an_ha_standby(env, db, seed):
    """The standby is upgraded before its active. Its row stays, it reads as the redesign,
    and the next sync from the old active keeps no copy."""
    one = _standby_in_step(env, db, seed)
    assert ha.is_standby()

    reopened = _start()
    assert _raw_layouts(reopened)['alice'] == 'corporate'
    assert reopened.get_user('alice')['ui_layout'] == REDESIGN

    two = _next_from_leader(one, _moves_on)
    assert ha.apply_snapshot(two)['captured'] is None
    assert _copies() == [] and 'orphans' not in ha.banner()
    assert _audit('ha.changes_not_carried_over') == []


def test_without_the_standby_check_the_sync_keeps_a_copy(env, db, seed):
    """The counterproof: the same upgrade with the role check taken out moves the row on the
    standby, and the next sync keeps it as a change not carried over."""
    one = _standby_in_step(env, db, seed)
    env.mp.setattr(ha, 'is_active', lambda: True)
    reopened = _start()
    assert _raw_layouts(reopened)['alice'] == REDESIGN
    env.mp.undo()

    two = _next_from_leader(one, _moves_on)
    assert ha.apply_snapshot(two)['captured'] is not None
    assert _copies()


def test_main_moves_them_after_the_boot_checks_and_only_where_it_may_act():
    from pegaprox import app as app_mod
    fn = ast.parse(inspect.getsource(app_mod.main)).body[0]
    calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and getattr(n.func, 'attr', None) == 'retire_classic_corporate']
    assert len(calls) == 1
    guards = [ast.unparse(n.test) for n in ast.walk(fn) if isinstance(n, ast.If) and any(c in ast.walk(n) for c in calls)]
    assert guards == ['not standby', 'ha.is_active()'], guards
    marks = [n.lineno for n in ast.walk(fn) if isinstance(n, ast.Call)
             and getattr(n.func, 'attr', None) in ('check_markers_at_boot', 'check_peer_at_boot')]
    assert marks and max(marks) < calls[0].lineno


def test_the_schema_steps_leave_the_ha_state_unread(env, db):
    """The boot checks read the state file after the database opened: a role cached by the
    schema steps would hide a state file that turned out broken."""
    ha.reset_for_tests()
    _reopen()
    assert ha._state is None


# --- c) a row that still says corporate ----------------------------------------------------------

def test_a_row_restored_later_reads_as_the_redesign(api, db):
    alice = _person(db, 'alice', REDESIGN)
    # a backup from before 1.6, restored after the start that moved everyone
    db.conn.execute("UPDATE users SET ui_layout = 'corporate' WHERE username = 'alice'")
    db.conn.commit()
    assert db.get_user('alice')['ui_layout'] == REDESIGN
    assert db.get_all_users()['alice']['ui_layout'] == REDESIGN
    client = api.as_user(alice)
    assert client.get('/api/auth/check').get_json()['user']['ui_layout'] == REDESIGN
    assert client.get('/api/user/preferences').get_json()['ui_layout'] == REDESIGN


def test_the_other_layouts_read_as_stored(db):
    for name, layout in (('bob', 'modern'), ('carol', 'cloud'), ('dave', 'classic')):
        _person(db, name, layout)
    got = db.get_all_users()
    assert {n: got[n]['ui_layout'] for n in ('bob', 'carol', 'dave')} == \
        {'bob': 'modern', 'carol': 'cloud', 'dave': 'classic'}


def test_current_ui_layout():
    from pegaprox.core.db import current_ui_layout
    assert current_ui_layout('corporate') == REDESIGN
    for value in (REDESIGN, 'modern', 'cloud', 'classic', '', 'Corporate', 'corporate ', None, 5):
        assert current_ui_layout(value) == value


# --- d) the lock ------------------------------------------------------------------------------------

def _stored_lock():
    from pegaprox.api.helpers import load_server_settings
    return load_server_settings().get('ui_layout_lock')


@pytest.mark.parametrize('multipart', [False, True], ids=['json', 'form'])
def test_a_save_that_names_corporate_pins_the_redesign(api, admin, db, multipart):
    if multipart:
        r = admin.post('/api/settings/server', content_type='multipart/form-data',
                       data={'domain': '', 'port': '5000', 'ui_layout_lock': ' corporate ',
                             'ui_language_lock': '', 'ui_lock_admins': 'false'})
    else:
        r = admin.post('/api/settings/server', json={'ui_layout_lock': 'corporate'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _stored_lock() == REDESIGN
    assert admin.get('/api/settings/server').get_json()['ui_layout_lock'] == REDESIGN
    assert api.anon().get('/api/interface/lock').get_json()['layout'] == REDESIGN
    rows = [r[0] for r in db.conn.execute(
        "SELECT details FROM audit_log WHERE action = 'settings.interface_lock'")]
    assert rows == [f'Interface lock: layout users choose -> {REDESIGN}'], rows


def test_naming_corporate_over_a_redesign_lock_is_no_change(admin, db):
    db.save_server_setting('ui_layout_lock', REDESIGN)
    assert admin.post('/api/settings/server', json={'ui_layout_lock': 'corporate'}).status_code == 200
    assert not db.conn.execute("SELECT 1 FROM audit_log WHERE action = 'settings.interface_lock'").fetchall()


@pytest.mark.parametrize('value', ['Corporate', 'corporate2', 'classic-corporate', 'corp'])
def test_anything_near_it_is_still_refused(admin, db, value):
    db.save_server_setting('ui_layout_lock', 'modern')
    r = admin.post('/api/settings/server', json={'ui_layout_lock': value})
    assert r.status_code == 400
    assert 'corporate,' not in r.get_json()['error']
    assert _stored_lock() == 'modern'


@pytest.mark.parametrize('stored', [json.dumps('corporate'), 'corporate'], ids=['json', 'bare'])
def test_a_stored_corporate_lock_pins_the_redesign(api, admin, db, stored):
    _pin_raw(db, stored)
    assert api.anon().get('/api/interface/lock').get_json()['layout'] == REDESIGN
    assert admin.get('/api/settings/server').get_json()['ui_layout_lock'] == REDESIGN


def test_the_lock_list_names_no_classic_corporate():
    from pegaprox.api.helpers import UI_LAYOUT_LOCKS
    assert UI_LAYOUT_LOCKS == ('modern', REDESIGN, 'cloud')


# --- e) the preferences -------------------------------------------------------------------------------

def test_a_request_for_corporate_stores_the_redesign(api, db):
    alice = api.as_user(_person(db, 'alice', 'modern'))
    r = alice.put('/api/user/preferences', json={'ui_layout': 'corporate', 'layout_chosen': True})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()['ui_layout'] == REDESIGN
    assert _raw_layouts(db)['alice'] == REDESIGN


def test_under_a_redesign_lock_corporate_is_the_pinned_value(api, db):
    db.save_server_setting('ui_layout_lock', REDESIGN)
    alice = api.as_user(_person(db, 'alice', 'modern'))
    r = alice.put('/api/user/preferences', json={'ui_layout': 'corporate'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _raw_layouts(db)['alice'] == REDESIGN


@pytest.mark.parametrize('pinned', ['modern', 'cloud'])
def test_under_another_lock_corporate_is_refused(api, db, pinned):
    db.save_server_setting('ui_layout_lock', pinned)
    alice = api.as_user(_person(db, 'alice', pinned))
    r = alice.put('/api/user/preferences', json={'ui_layout': 'corporate'})
    assert (r.status_code, r.get_json().get('code')) == (403, 'UI_LOCKED')
    assert _raw_layouts(db)['alice'] == pinned
