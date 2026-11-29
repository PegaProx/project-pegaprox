"""The two OCFS2 switches: ocfs2_enabled and ocfs2_online_grow.

  a) Both are off on a new installation, in GET /api/settings/server and to the accessor
     the jobs will ask. The accessor never raises: a setting that is missing, cannot be
     read, or holds anything but true (the string "true", 1) is off. Online grow is on
     only while the main switch is on as well.
  b) POST /api/settings/server turns them over, JSON only, like the other switches of the
     form. A value that is not a clear yes or no is refused with 400 before anything of
     that save lands; the string "false" never switches one on.
  c) Turning one over is for admins whom no tenant or cluster list limits: a delegate
     holding admin.settings gets 403, so does an admin the tenant gate says is confined.
     A save that carries a switch without changing it goes through for anyone the route
     lets in. A caller without admin.settings never gets that far.
  d) Every change is audited where it lands, with who and which switch; a save that
     changes nothing writes no entry for them.
  e) Only that path writes them: the bulk save of the server settings leaves them out,
     so a form or the ACME request saving back what they read earlier cannot turn one
     on again, and a config restore leaves them as they are here.

MK Nov 2026
"""
import pytest

from pegaprox.core import ocfs2_state as st
from tests.conftest import _seed_tenant, _seed_user

SETTINGS = '/api/settings/server'
KEYS = ('ocfs2_enabled', 'ocfs2_online_grow')


@pytest.fixture
def admin(api, db):
    return api.as_user(_seed_user(db, 'root', role='admin'))


@pytest.fixture
def delegate(api, db):
    """admin.settings without the admin role"""
    return api.as_user(_seed_user(db, 'ops', role='user', permissions=['admin.settings']))


def _stored(db):
    return {k: db.get_server_setting(k, 'missing') for k in KEYS}


def _audit(db):
    return [(e['user'], e['details']) for e in db.get_audit_log(limit=50, action='settings.ocfs2')]


# --- a) off by default ---------------------------------------------------------------------

def test_both_are_off_on_a_new_installation(admin, db):
    r = admin.get(SETTINGS)
    assert r.status_code == 200
    body = r.get_json()
    assert body['ocfs2_enabled'] is False and body['ocfs2_online_grow'] is False
    assert st.datastores_enabled() is False and st.online_grow_enabled() is False
    assert st.switches() == {'enabled': False, 'online_grow': False}


@pytest.mark.parametrize('stored', ['true', 1, 'yes', [True], {'on': True}])
def test_anything_but_a_stored_true_is_off(db, stored):
    db.save_server_setting('ocfs2_enabled', stored)
    assert st.datastores_enabled() is False


def test_a_setting_that_cannot_be_read_is_off_and_does_not_raise(db, monkeypatch):
    db.save_server_setting('ocfs2_enabled', True)
    assert st.datastores_enabled() is True

    def broken(*a, **kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(type(db), 'get_server_setting', broken)
    assert st.datastores_enabled() is False and st.online_grow_enabled() is False


def test_an_unknown_switch_is_off(db):
    db.save_server_setting('ocfs2_something', True)
    assert st.switch_on('ocfs2_something') is False


def test_online_grow_needs_the_main_switch_as_well(db):
    db.save_server_setting('ocfs2_online_grow', True)
    assert st.online_grow_enabled() is False
    db.save_server_setting('ocfs2_enabled', True)
    assert st.online_grow_enabled() is True
    assert st.switches() == {'enabled': True, 'online_grow': True}


# --- b) saving them ------------------------------------------------------------------------

def test_an_admin_turns_them_on_and_off(admin, db):
    r = admin.post(SETTINGS, json={'ocfs2_enabled': True, 'ocfs2_online_grow': True})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _stored(db) == {'ocfs2_enabled': True, 'ocfs2_online_grow': True}
    assert st.online_grow_enabled() is True
    assert admin.get(SETTINGS).get_json()['ocfs2_enabled'] is True

    r = admin.post(SETTINGS, json={'ocfs2_enabled': False})
    assert r.status_code == 200
    assert _stored(db)['ocfs2_enabled'] is False
    assert st.datastores_enabled() is False and st.online_grow_enabled() is False


@pytest.mark.parametrize('value', ['false', 'False', '0', 'no', 'off', '', 0, False])
def test_false_in_any_spelling_never_switches_one_on(admin, db, value):
    r = admin.post(SETTINGS, json={'ocfs2_enabled': value})
    assert r.status_code == 200
    assert _stored(db)['ocfs2_enabled'] in (False, 'missing')
    assert st.datastores_enabled() is False


@pytest.mark.parametrize('value', ['true', '1', 'yes', 1])
def test_the_strings_a_form_sends_for_a_ticked_box_switch_it_on(admin, db, value):
    assert admin.post(SETTINGS, json={'ocfs2_enabled': value}).status_code == 200
    assert st.datastores_enabled() is True


@pytest.mark.parametrize('key', KEYS)
@pytest.mark.parametrize('value', ['maybe', None, 2, [], {}])
def test_a_value_that_is_no_clear_yes_or_no_is_refused_before_anything_lands(admin, db, key, value):
    r = admin.post(SETTINGS, json={key: value, 'smtp_from_name': 'Renamed', 'ocfs2_enabled' if key != 'ocfs2_enabled'
                                   else 'ocfs2_online_grow': True})
    assert r.status_code == 400
    assert r.get_json()['code'] == 'INVALID_FIELD' and r.get_json()['field'] == key
    assert _stored(db) == {'ocfs2_enabled': 'missing', 'ocfs2_online_grow': 'missing'}
    assert db.get_server_setting('smtp_from_name') != 'Renamed'
    assert _audit(db) == []


# --- c) who may ----------------------------------------------------------------------------

def test_a_delegate_with_admin_settings_cannot_turn_one_over(api, db, delegate):
    r = delegate.post(SETTINGS, json={'ocfs2_enabled': True, 'smtp_from_name': 'Renamed'})
    assert r.status_code == 403
    assert r.get_json()['code'] == 'OCFS2_ADMIN_ONLY'
    assert _stored(db)['ocfs2_enabled'] == 'missing'
    assert db.get_server_setting('smtp_from_name') != 'Renamed'


def test_a_delegate_may_save_the_form_that_carries_them_unchanged(api, db, delegate):
    db.save_server_setting('ocfs2_enabled', True)
    r = delegate.post(SETTINGS, json={'ocfs2_enabled': True, 'ocfs2_online_grow': False,
                                      'smtp_from_name': 'Renamed'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert db.get_server_setting('smtp_from_name') == 'Renamed'
    assert _audit(db) == []


def test_a_delegate_of_another_tenant_is_refused_too(api, db):
    _seed_tenant(db, 'globex', ['cluster_globex'])
    client = api.as_user(_seed_user(db, 'gx', role='user', tenant_id='globex', permissions=['admin.settings']))
    assert client.post(SETTINGS, json={'ocfs2_online_grow': True}).status_code == 403
    assert _stored(db)['ocfs2_online_grow'] == 'missing'


def test_an_admin_the_tenant_gate_confines_is_refused(admin, db, monkeypatch):
    import pegaprox.api.ha as ha_api
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: False)
    r = admin.post(SETTINGS, json={'ocfs2_enabled': True})
    assert r.status_code == 403 and 'not limited to a tenant' in r.get_json()['error']
    assert _stored(db)['ocfs2_enabled'] == 'missing'
    # the counter-check: the same admin, the gate open
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: True)
    assert admin.post(SETTINGS, json={'ocfs2_enabled': True}).status_code == 200


def test_a_gate_that_cannot_tell_refuses(admin, db, monkeypatch):
    import pegaprox.api.ha as ha_api

    def broken(user):
        raise RuntimeError('tenants unreadable')
    monkeypatch.setattr(ha_api, '_unconfined', broken)
    assert admin.post(SETTINGS, json={'ocfs2_enabled': True}).status_code == 403
    assert _stored(db)['ocfs2_enabled'] == 'missing'


def test_a_caller_without_admin_settings_never_gets_there(api, db):
    client = api.as_user(_seed_user(db, 'viewer1', role='viewer'))
    assert client.post(SETTINGS, json={'ocfs2_enabled': True}).status_code == 403
    assert client.get(SETTINGS).status_code == 403
    assert _stored(db)['ocfs2_enabled'] == 'missing'


# --- d) audited ----------------------------------------------------------------------------

def test_each_change_is_audited_with_who_and_which(admin, db):
    admin.post(SETTINGS, json={'ocfs2_enabled': True})
    admin.post(SETTINGS, json={'ocfs2_enabled': True, 'ocfs2_online_grow': True})
    admin.post(SETTINGS, json={'ocfs2_enabled': False})
    assert sorted(_audit(db)) == sorted([('root', 'OCFS2 datastores switched on'),
                                         ('root', 'OCFS2 online grow switched on'),
                                         ('root', 'OCFS2 datastores switched off')])


def test_a_save_that_changes_neither_writes_no_entry_for_them(admin, db):
    admin.post(SETTINGS, json={'ocfs2_enabled': False, 'ocfs2_online_grow': False, 'smtp_from_name': 'X'})
    assert _audit(db) == []


# --- e) nobody else writes them ------------------------------------------------------------

def test_a_save_of_settings_read_earlier_cannot_turn_one_on_again(admin, db):
    from pegaprox.api.helpers import load_server_settings, save_server_settings
    admin.post(SETTINGS, json={'ocfs2_enabled': True})
    stale = load_server_settings()
    assert stale['ocfs2_enabled'] is True
    admin.post(SETTINGS, json={'ocfs2_enabled': False})
    stale['smtp_from_name'] = 'saved back late'
    assert save_server_settings(stale) is True
    assert db.get_server_setting('smtp_from_name') == 'saved back late'
    assert _stored(db)['ocfs2_enabled'] is False and st.datastores_enabled() is False


def test_a_config_restore_leaves_them_as_they_are_here(api, seed, db):
    import io
    import json
    import pegaprox.api.settings as settings_api
    from test_sec_low_migrations import _ADMIN_PW, _BACKUP_PW, _admin_with_password
    client = _admin_with_password(api, seed)
    backup = {'version': 'test', 'export_date': '2026-11-20T10:00:00',
              'server_settings': {'ocfs2_enabled': True, 'ocfs2_online_grow': True, 'smtp_from_name': 'Restored'}}
    blob = settings_api._encrypt_backup(json.dumps(backup), _BACKUP_PW)
    for mode in ('merge', 'overwrite'):
        r = client.post('/api/config/restore', content_type='multipart/form-data',
                        data={'user_password': _ADMIN_PW, 'backup_password': _BACKUP_PW, 'mode': mode,
                              'backup_file': (io.BytesIO(blob), 'x.pegabackup')})
        assert r.status_code == 200, r.get_data(as_text=True)
        assert db.get_server_setting('smtp_from_name') == 'Restored'
        assert _stored(db) == {'ocfs2_enabled': 'missing', 'ocfs2_online_grow': 'missing'}
        assert st.datastores_enabled() is False


def test_save_switch_takes_a_switch_and_a_bool_only(db):
    with pytest.raises(st.Ocfs2StateError):
        st.save_switch('ocfs2_enabled', 'true')
    with pytest.raises(st.Ocfs2StateError):
        st.save_switch('air_gap_mode', True)
    assert _stored(db)['ocfs2_enabled'] == 'missing'
    st.save_switch('ocfs2_enabled', True)
    assert st.datastores_enabled() is True
