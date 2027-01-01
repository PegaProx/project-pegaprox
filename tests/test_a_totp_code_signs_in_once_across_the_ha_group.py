"""One TOTP code, one sign-in: counted over the HA group, not per member.

RFC 6238 5.2 wants a code taken a single time. The record of taken codes is api/auth.py
_totp_used, a dict of the process that handled the sign-in. In an HA group the TOTP
secrets are synced to every member and a standby answers /api/auth/login itself, so a
code the leader had accepted (and turned down on a second try) was accepted again by
each standby while it was valid, and one a standby had accepted by the leader. The
password and a code seen over a shoulder were enough for a session.

A standby now hands the code to the leader before it relies on it (ha.totp_used_at_leader,
/api/ha/peer/totp-used), and what the leader has on record holds for all members. With no
answer from the leader the standby goes by its own record alone: a standby has to stay
open to the admin who comes to promote it.

The group is the in-process one of tests/test_ha_members.py. Its instances are one
process and would share the dict, which no real group does; the fixture below gives
every instance its own record and swaps it in along with the state file.

MK Jan 2027
"""
import json
import time

import pyotp
import pytest

from test_ha_members import (group, _built, _send, _watch, IDS, NAMES,  # noqa: F401
                             V2_ACTIVE, V2_STANDBY, V2_STANDBY_PRESENTS)
from test_ha_signed_peers import _sign_as
from test_ha_forward import _stepped_down
from test_ha_api import _Wire

TOTP_USED = '/api/ha/peer/totp-used'
PASSWORD = 'Vict0r!Passw0rd#'
SECRET = pyotp.random_base32()


@pytest.fixture
def members(group, seed, monkeypatch):
    """The group with a as its active and b, c as standbys, plus the account victor
    with a password and a TOTP secret."""
    import pegaprox.api.auth as api_auth
    from pegaprox.globals import login_attempts_by_ip, login_attempts_by_user
    from pegaprox.utils.auth import hash_password
    g = group
    records = {n: {} for n in NAMES}
    switch = g._switch

    def with_its_record(path):
        switch(path)
        api_auth._totp_used = records[g.name()]
    monkeypatch.setattr(api_auth, '_totp_used', records['a'])
    monkeypatch.setattr(g, '_switch', with_its_record)
    g.records = records

    seed.user('victor', role='user')
    salt, pw_hash = hash_password(PASSWORD)
    row = seed.db.get_user('victor')
    row.update(password_salt=salt, password_hash=pw_hash, totp_enabled=True, totp_secret=SECRET)
    seed.db.save_user('victor', row)
    _built(g, seed, 'bc')
    g.calls.clear()
    login_attempts_by_ip.clear()
    login_attempts_by_user.clear()
    yield g
    login_attempts_by_ip.clear()
    login_attempts_by_user.clear()


def _code(step=0):
    """victor's code for the current 30 seconds; step=1 is the one after it, which a
    login accepts too (valid_window=1)."""
    return pyotp.TOTP(SECRET).at(time.time() + 30 * step)


def _sign_in(g, n, code=None):
    body = {'username': 'victor', 'password': PASSWORD}
    if code is not None:
        body['totp_code'] = code
    with g.at(n):
        return g.api.anon().post('/api/auth/login', json=body)


def _asked(g):
    return [c for c in g.calls if c[3] == TOTP_USED]


def _ask(g, n, body, to='a', headers=None):
    """Post `body` to the totp-used route of `to`, signed by hand as member `n`."""
    raw = g.ha._wire_body(body)
    return _send(g, to, headers or _sign_as(g, n, to, 'POST', TOTP_USED, raw),
                 method='POST', path=TOTP_USED, body=raw)


# --- one sign-in per code, whichever member takes it ------------------------------------

def test_a_code_the_leader_took_signs_in_on_no_standby(members):
    g = members
    code = _code()
    r = _sign_in(g, 'a', code)
    assert r.status_code == 200 and r.get_json()['success'] is True, r.data
    # no peer call from the leader: its own record is the last word
    assert _asked(g) == []
    assert _sign_in(g, 'a', code).status_code == 401

    # a standby wants the second factor as well; the code matches, but it is used up
    assert _sign_in(g, 'b').get_json()['requires_2fa'] is True
    for n in 'bc':
        r = _sign_in(g, n, code)
        assert r.status_code == 401 and r.get_json() == {'error': 'Invalid 2FA code'}, (n, r.data)
    assert _asked(g) == [('b', 'a', 'POST', TOTP_USED), ('c', 'a', 'POST', TOTP_USED)]
    # and a standby is not simply closed: the following code gets in
    r = _sign_in(g, 'b', _code(1))
    assert r.status_code == 200 and r.get_json()['success'] is True, r.data


def test_a_code_a_standby_took_signs_in_nowhere_else(members):
    g = members
    code = _code()
    r = _sign_in(g, 'b', code)
    assert r.status_code == 200 and r.get_json()['success'] is True, r.data
    assert _asked(g) == [('b', 'a', 'POST', TOTP_USED)]
    # refused by the leader, by the second standby, and by b itself - b knows from its
    # own record and makes no further call
    assert _sign_in(g, 'a', code).status_code == 401
    assert _sign_in(g, 'c', code).status_code == 401
    assert _sign_in(g, 'b', code).status_code == 401
    assert _asked(g) == [('b', 'a', 'POST', TOTP_USED), ('c', 'a', 'POST', TOTP_USED)]


def test_each_instance_alone_would_take_the_code_again(members, monkeypatch):
    """The reason for the call: take it away and no member knows what another one
    accepted."""
    g = members
    monkeypatch.setattr(g.ha, 'totp_used_at_leader', lambda username, code: False)
    code = _code()
    assert _sign_in(g, 'a', code).status_code == 200
    assert _sign_in(g, 'a', code).status_code == 401
    assert _sign_in(g, 'b', code).status_code == 200


# --- no answer to be had from the leader ------------------------------------------------

def test_without_the_leader_a_standby_goes_by_its_own_record(members):
    """Promoting a standby starts with a sign-in on it."""
    g = members
    g.down.add('a')
    code = _code()
    r = _sign_in(g, 'b', code)
    assert r.status_code == 200 and r.get_json()['success'] is True, r.data
    assert _sign_in(g, 'b', code).status_code == 401
    # one call only: a leader known to be silent does not hold up the next sign-in
    assert _asked(g) == [('b', 'a', 'POST', TOTP_USED)]
    with g.at('b') as ha:
        assert ha.leader_reachable() is False
    assert _sign_in(g, 'b', _code(1)).status_code == 200
    assert _asked(g) == [('b', 'a', 'POST', TOTP_USED)]

    # once the leader is heard again, codes go to it as before
    g.down.discard('a')
    _watch(g, 'b')
    g.calls.clear()
    with g.at('b') as ha:
        assert ha.totp_used_at_leader('victor', '123456') is False
        assert ha.totp_used_at_leader('victor', '123456') is True
    assert _asked(g) == [('b', 'a', 'POST', TOTP_USED)] * 2


@pytest.mark.parametrize('status, body', [
    (404, {'error': 'Not found'}),                      # a leader from before the route
    (503, {'error': 'busy'}),
    (200, {}), (200, {'used': 'yes'}), (200, ['used']),
])
def test_an_answer_that_says_nothing_refuses_nobody(members, monkeypatch, status, body):
    import flask
    g = members
    plain = g._serve

    def serve(to, method, path, raw, headers):
        if path != TOTP_USED:
            return plain(to, method, path, raw, headers)
        return _Wire(flask.Response(json.dumps(body), status=status, mimetype='application/json'))
    monkeypatch.setattr(g, '_serve', serve)
    code = _code()
    assert _sign_in(g, 'b', code).status_code == 200
    assert _sign_in(g, 'b', code).status_code == 401
    with g.at('b') as ha:
        # it did answer, however uselessly, so it is not marked silent
        assert ha.leader_reachable() is True


def test_a_leader_that_stepped_down_leaves_it_to_the_standby(members):
    g = members
    _stepped_down(g)
    r = _ask(g, 'b', {'user': 'victor', 'code': '123456'})
    assert r.status_code == 409, r.data
    assert r.get_json() == {'code': 'HA_STANDBY', 'error': 'This instance is not active'}
    assert g.records['a'] == {}
    assert _sign_in(g, 'b', _code()).status_code == 200


def test_no_other_instance_asks_anybody(members):
    g = members
    for n in 'ad':                                  # a leads the group, d is in none
        with g.at(n) as ha:
            assert ha.totp_used_at_leader('victor', '123456') is False
    assert _asked(g) == []


# --- the route on the leader ------------------------------------------------------------

def test_the_leader_says_used_from_the_second_time_on(members):
    g = members
    r = _ask(g, 'b', {'user': 'victor', 'code': '123456'})
    assert r.status_code == 200 and r.get_json() == {'used': False}, r.data
    r = _ask(g, 'c', {'user': 'victor', 'code': '123456'})
    assert r.status_code == 200 and r.get_json() == {'used': True}, r.data
    # another code of the account, and the same code of another account, are new
    assert _ask(g, 'b', {'user': 'victor', 'code': '654321'}).get_json() == {'used': False}
    assert _ask(g, 'b', {'user': 'wanda', 'code': '123456'}).get_json() == {'used': False}
    assert set(g.records['a']) == {('victor', '123456'), ('victor', '654321'), ('wanda', '123456')}
    assert g.records['b'] == {} and g.records['c'] == {}


@pytest.mark.parametrize('body', [
    {}, {'user': 'victor'}, {'code': '123456'}, {'user': '', 'code': '123456'},
    {'user': 'victor', 'code': ''}, {'user': 'victor', 'code': 123456},
    {'user': ['victor'], 'code': '123456'}, {'user': 'v' * 257, 'code': '123456'},
    {'user': 'victor', 'code': '1' * 17},
])
def test_the_leader_notes_only_a_name_and_a_code(members, body):
    g = members
    r = _ask(g, 'b', body)
    assert r.status_code == 400, r.data
    assert g.records['a'] == {}


def test_only_a_member_that_signs_its_calls_spends_a_code(members):
    g = members
    ha = g.ha
    body = {'user': 'victor', 'code': '123456'}
    raw = ha._wire_body(body)
    # no credentials at all, a member's signature over a different body, and a
    # signature of an instance the group does not know
    assert _send(g, 'a', {}, method='POST', path=TOTP_USED, body=raw).status_code == 401
    other = _sign_as(g, 'b', 'a', 'POST', TOTP_USED, ha._wire_body(dict(body, user='wanda')))
    assert _ask(g, 'b', body, headers=other).status_code == 401
    stranger = _sign_as(g, 'd', 'a', 'POST', TOTP_USED, raw, key_of='c')
    assert _ask(g, 'd', body, headers=stranger).status_code == 401
    assert g.records['a'] == {}

    # a pair that predates the keys: its shared secret proves the member, not the body
    g.write('a', json.loads(json.dumps(V2_ACTIVE)))
    g.write('b', json.loads(json.dumps(V2_STANDBY)))
    r = _ask(g, 'b', body, headers={ha.PEER_HEADER: f"{IDS['b']}:{V2_STANDBY_PRESENTS}"})
    assert r.status_code == 401 and r.get_json()['code'] == 'HA_TOTP_UNSIGNED', r.data
    assert g.records['a'] == {}
