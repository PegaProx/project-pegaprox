"""A member the group took out has no say at the witness any more (#625).

The members keep a tombstone of a removed member and answer its calls with 410. The
witness holds the voter config it paired under, and in manual mode a removal does not
change that config, so the removed member's key still signed for a data voter there: it
could tell the witness to leave the group, or to update from an address of its choosing
with a code bundle it signed itself, which the witness unpacks and starts into. Saying
it leads at a later epoch, as a member promoted by hand does, made its word the
leader's.

Now the leader names the members that are out of the group, with their keys, in a call
of its own: right after the removal, and with every look at the group until the witness
took the list. The witness keeps them by id and key and refuses their calls and any
bundle they signed; a member paired again under a new key is not refused. A member that
leaves by itself goes on the list as well. A witness of an earlier release answers the
call with 404: the removal goes through on the leader all the same, and the checks on its
HA page say what the witness still takes.

The group is the one of tests/_ha_lease_harness.py, the witness that of
tests/test_ha_witness_group.py.

MK Dec 2026 (#625)
"""
import base64
import hashlib
import os
import time

import pytest

from pegaprox import witness as wm
from pegaprox import witness_boot as wb
from pegaprox.core import ha_vote as hv
from pegaprox.core import ha_wire
from _ha_lease_harness import auto  # noqa: F401  (the fixture)
from test_ha_api import ADMIN_PW, _audit
from test_ha_members import IDS, group  # noqa: F401  (the fixture)
from test_ha_witness_group import Host, _form, _pair, _wid
from test_ha_witness_delivery import _entries, _tree

ELSEWHERE = 'https://elsewhere.example:8443'
MARK = b'# code of the removed member c\n'


class _UpdHost(Host):
    """The witness as witness_boot starts it, from a code tree it names, updates on."""
    code_dir = None

    def make(self):
        w = super().make()
        w.code_dir, w.auto_update, w.install = self.code_dir, True, 'systemd'
        return w


@pytest.fixture
def host(auto, tmp_path, monkeypatch):
    return _UpdHost(auto, tmp_path, monkeypatch)


def _remove(auto, n, shut_down=True):
    r = auto.post('a', f"/api/ha/members/{IDS[n]}/remove",
                  {'confirm': 'REMOVE', 'user_password': ADMIN_PW, 'shut_down': shut_down})
    assert r.status_code == 200, r.data
    return r


def _manual_group_then_remove_c(auto, host, seed):
    """a leads b and c in manual mode, the witness paired while c was a member: the config
    it holds names c as a data voter. Then the admin removes c on a. Returns c's private
    key as c held it, and the witness's id."""
    auto.pair(seed, 'bc')
    _pair(auto, host)
    assert IDS['c'] in host.node.view.data and host.node.view.mode == hv.MODE_MANUAL
    c_key = ha_wire.private_key(auto.file('c')['signing_key'])
    _remove(auto, 'c')
    assert IDS['c'] not in auto.file('a')['members'] and IDS['c'] in auto.file('a')['tombstones']
    # the config the witness holds still names c: manual mode leaves it alone
    assert IDS['c'] in host.node.view.data
    return c_key, _wid(host)


def _signed(key, sender, receiver, path, body):
    raw = ha_wire.wire_body(body)
    return ha_wire.signed_headers(key, sender, receiver, 'POST', path, raw, time.time()), raw


def _order(host, key, sender, path, body):
    headers, raw = _signed(key, sender, _wid(host), path, body)
    return host.w.handle('POST', path, headers, raw, remote='203.0.113.9')


def _bundle(key, by, release='99.0.0'):
    """A bundle of witness code that `by` signs with `key`, MARK at the top of witness.py."""
    from pegaprox.core import ha
    src = open(os.path.join(os.path.dirname(wm.__file__), 'witness.py'), 'rb').read()
    entries = _entries(release=release, replace={'pegaprox/witness.py': MARK + src})
    archive = ha.pack_bundle(entries)
    digest = hashlib.sha256(archive).hexdigest()
    manifest = {'release': release, 'wire': ha_wire.WITNESS_WIRE, 'sha256': digest, 'size': len(archive),
                'files': sorted(entries), 'by': by, 'name': wb.bundle_name(release, digest)}
    return {'manifest': manifest, 'archive': base64.b64encode(archive).decode(),
            'sig': base64.b64encode(key.sign(ha_wire.bundle_message(manifest))).decode()}


def _updatable(host, tmp_path, monkeypatch):
    """The witness runs from an installed code tree of release 1.1.0, its updates on."""
    base = _tree(tmp_path / 'opt', '1.1.0')
    wb.switch(str(tmp_path / 'opt'), os.path.basename(base))
    host.code_dir = base
    host.w.code_dir, host.w.auto_update, host.w.install = base, True, 'systemd'
    monkeypatch.setattr(wm, 'RELEASE', '1.1.0')


class _Rested(Exception):
    pass


def _upkeep_once(w):
    """One pass of Witness.upkeep: [True] when it stopped for the start into an update,
    [] when it rested, which ends the pass here."""
    stopped = []

    def rest(_s):
        raise _Rested
    try:
        w.upkeep(lambda: stopped.append(True), lambda: True, sleep=rest)
    except _Rested:
        pass
    return stopped


def _installed(host):
    current = os.path.join(host.dir, wb.UPDATES, 'current')
    if not os.path.islink(current):
        return b''
    with open(os.path.join(os.path.realpath(current), 'pegaprox', 'witness.py'), 'rb') as fh:
        return fh.read()[:len(MARK)]


def _key(auto, n):
    with auto.at(n) as ha:
        return ha.own_public_key()


# --- the removed member ---------------------------------------------------------------------------

def test_a_removed_member_cannot_make_the_witness_leave_the_group(auto, host, seed):
    c_key = _manual_group_then_remove_c(auto, host, seed)[0]
    assert host.w.paired()
    # it says it leads at a later epoch, as a member promoted by hand would
    status, payload = _order(host, c_key, IDS['c'], wm.UNPAIRED_PATH, {'removed': True, 'epoch': 99})
    assert host.w.paired(), f'the witness let go of the group on the word of the removed member c: {payload}'
    assert status == 401 and payload.get('left_group') is not True
    assert host.w.leader() == IDS['a']


def test_a_removed_member_cannot_push_its_own_code_onto_the_witness(auto, host, seed, tmp_path, monkeypatch):
    c_key, wid = _manual_group_then_remove_c(auto, host, seed)
    _updatable(host, tmp_path, monkeypatch)
    bundle = _bundle(c_key, IDS['c'])
    fetched = []

    def its_own_server(method, url, fingerprint, path, raw, headers, timeout=15):
        fetched.append(url)
        if url.startswith(ELSEWHERE) and path == wm.BUNDLE_PATH:
            return 200, bundle
        return 404, {'error': 'not here'}
    host.w.call = its_own_server
    status, payload = _order(host, c_key, IDS['c'], wm.UPDATE_PATH,
                             {'release': '99.0.0', 'wire': ha_wire.WITNESS_WIRE, 'update': True,
                              'url': ELSEWHERE, 'fingerprint': '', 'voters': [], 'epoch': 99,
                              'name': bundle['manifest']['name']})
    _upkeep_once(host.w)
    assert _installed(host) != MARK, (
        f'the witness took the update order of the removed member c ({status} {payload}), fetched from '
        f'{fetched} and switched to the code c signed: the next start runs it')
    assert status == 401 and host.w.job is None and not fetched
    # nor does a bundle it signed count, whoever serves it and whatever name goes with it
    with pytest.raises(wm.WitnessError, match='not signed by a data voter'):
        host.w.verify_bundle(bundle, named=bundle['manifest']['name'])


def test_a_removed_member_gets_no_answer_from_the_witness(auto, host, seed):
    c_key, wid = _manual_group_then_remove_c(auto, host, seed)
    st = host.file()
    assert [(r['instance_id'], r['public_key']) for r in st['removed_members']] == [(IDS['c'], _pub_of(c_key))]
    assert st['removed_members'][0]['by'] == IDS['a']
    raw = b''
    headers = ha_wire.signed_headers(c_key, IDS['c'], wid, 'GET', wm.STATUS_PATH, raw, time.time())
    # neither the server's look at the head nor the answer itself takes it
    assert host.w.precheck('GET', wm.STATUS_PATH, headers) == ''
    assert host.w.handle('GET', wm.STATUS_PATH, headers, raw, remote='203.0.113.9')[0] == 401
    # the leader is answered as before
    with auto.at('a') as ha:
        ha._ask_witness()
        assert (ha._rt().seen.get(wid) or {}).get('mark') == ha.LEASE_MARK
    # the admin's row says the witness was told
    assert [r for r in _audit('ha.member_removed') if 'the witness told' in r['details']]


def _pub_of(private):
    return ha_wire.public_of(private)


def test_the_leader_still_gives_its_orders_after_the_removal(auto, host, seed, tmp_path, monkeypatch):
    _manual_group_then_remove_c(auto, host, seed)
    _updatable(host, tmp_path, monkeypatch)
    with auto.at('a') as ha:
        ha._ask_witness()
        said = ha._witness_update_check()
        assert said['answer'] == {'accepted': True}, said
        # the list again: taken, nothing new
        assert ha.tell_witness_removed(force=True) == 'told'
    assert len(host.file()['removed_members']) == 1


def test_only_the_leader_says_who_is_out_of_the_group(auto, host, seed):
    """A standby that names the leader as removed would take the group's third vote from it."""
    auto.pair(seed, 'bc')
    _pair(auto, host)
    b_key = ha_wire.private_key(auto.file('b')['signing_key'])
    status, ans = _order(host, b_key, IDS['b'], wm.REMOVED_PATH,
                         {'epoch': 0, 'removed': [{'instance_id': IDS['a'], 'public_key': _key(auto, 'a')}]})
    assert (status, ans) == (200, {'success': False, 'reason': 'NOT_LEADER'})
    assert 'removed_members' not in host.file() and host.w.leader() == IDS['a']


# --- when the witness hears it ---------------------------------------------------------------------

def test_a_witness_that_missed_the_removal_hears_it_with_the_next_look(auto, host, seed):
    auto.pair(seed, 'bc')
    _pair(auto, host)
    c_key = ha_wire.private_key(auto.file('c')['signing_key'])
    host.down = True
    _remove(auto, 'c')
    assert 'the witness not told yet' in _audit('ha.member_removed')[-1]['details']
    assert 'removed_members' not in host.file()
    host.down = False
    with auto.at('a') as ha:
        ha._ask_witness()
        assert ha.tell_witness_removed() == 'told'
        # once it took the list, the next looks say nothing
        assert ha.tell_witness_removed() is None
    assert host.w._removed(IDS['c'], _pub_of(c_key))
    status, _ans = _order(host, c_key, IDS['c'], wm.UNPAIRED_PATH, {'removed': True, 'epoch': 99})
    assert status == 401 and host.w.paired() and host.w.leader() == IDS['a']


def test_a_member_that_leaves_by_itself_loses_its_say_too(auto, host, seed):
    auto.pair(seed, 'bc')
    _pair(auto, host)
    c_key = ha_wire.private_key(auto.file('c')['signing_key'])
    c_pub = _pub_of(c_key)
    r = auto.post('c', '/api/ha/unpair', {'confirm': 'UNPAIR', 'user_password': ADMIN_PW})
    assert r.status_code == 200, r.data
    assert IDS['c'] not in auto.file('a')['members'] and IDS['c'] not in auto.file('a').get('tombstones', {})
    # no tombstone, and the manual config the witness holds still names it under that key
    assert auto.file('a')['departed'][IDS['c']]['public_key'] == c_pub
    assert host.node.view.records[IDS['c']]['public_key'] == c_pub
    with auto.at('a') as ha:
        ha._ask_witness()
        assert ha.tell_witness_removed() == 'told'
    status, _ans = _order(host, c_key, IDS['c'], wm.UNPAIRED_PATH, {'removed': True, 'epoch': 99})
    assert status == 401 and host.w.paired()


def test_a_removal_in_automatic_mode_reaches_the_witness_too(auto, host, seed):
    _form(auto, host, seed, standbys='bc', accept=['EVEN_VOTERS'])
    auto.run(10)
    c_key = ha_wire.private_key(auto.file('c')['signing_key'])
    _remove(auto, 'c')
    assert 'the witness told' in _audit('ha.member_removed')[-1]['details']
    assert host.w._removed(IDS['c'], _pub_of(c_key))
    auto.run(10)
    assert IDS['c'] not in host.node.view.records and auto.leader() == 'a'
    assert host.node.promise_to == IDS['a']


# --- a member paired again ---------------------------------------------------------------------------

def test_a_member_paired_again_under_a_new_key_is_not_refused(tmp_path, monkeypatch):
    """The record is the id with the key it had: the same instance paired again holds
    another key, and a config that names it with that one is taken as it is."""
    import test_ha_witness
    from test_ha_witness import KEYS, Box, A, B, C, body, sign_as
    monkeypatch.setitem(test_ha_witness.PATHS, 'removed', wm.REMOVED_PATH)
    old_key = KEYS[C]
    new_key = ha_wire.new_signing_key()
    b = body(data=(A, B, C))
    box = Box(tmp_path / 'w', hv.make_cfg(None, 1, A, b, sign_as(A)))
    status, ans = box.call(A, 'removed', {'epoch': 1, 'removed': [
        {'instance_id': C, 'public_key': ha_wire.public_of(ha_wire.private_key(old_key))}]})
    assert (status, ans) == (200, {'success': True, 'held': 1})
    assert box.call(C, 'status')[0] == 401
    # the witness pairs again into a config that names C with its new key
    nb = body(data=(A, B, C))
    nb['voters'][2]['public_key'] = ha_wire.public_of(ha_wire.private_key(new_key))
    st = dict(box.w.st, cfg=hv.make_cfg(None, 2, A, nb, sign_as(A)), cfg_chain=[], epoch=2)
    box.w.write(st)
    box.restart()
    assert box.w.st['removed_members'][0]['instance_id'] == C
    monkeypatch.setitem(KEYS, C, new_key)
    assert box.call(C, 'status')[0] == 200


def test_a_removed_member_the_held_config_names_stays_refused_past_the_newest_kept(tmp_path, monkeypatch):
    """MK Dec 2026 - the witness kept only the newest REMOVED_KEEP removals: enough later ones
    dropped a member the voter config it holds still names, and that key counted again.
    Those stay; the ones no config names are still capped."""
    import test_ha_witness
    from test_ha_witness import KEYS, Box, A, B, C, body, sign_as
    monkeypatch.setitem(test_ha_witness.PATHS, 'removed', wm.REMOVED_PATH)
    box = Box(tmp_path / 'w', hv.make_cfg(None, 1, A, body(data=(A, B, C)), sign_as(A)))
    c_pub = ha_wire.public_of(ha_wire.private_key(KEYS[C]))
    assert box.call(A, 'removed', {'epoch': 1, 'removed': [{'instance_id': C, 'public_key': c_pub}]})[0] == 200
    assert box.call(C, 'status')[0] == 401
    later = [{'instance_id': os.urandom(16).hex(),
              'public_key': ha_wire.public_of(ha_wire.private_key(ha_wire.new_signing_key()))}
             for _ in range(wm.REMOVED_KEEP + 8)]
    status, ans = box.call(A, 'removed', {'epoch': 1, 'removed': later})
    assert status == 200 and ans['success'] is True
    held = box.file()['removed_members']
    assert (C, c_pub) in {(r['instance_id'], r['public_key']) for r in held}
    assert len(held) == wm.REMOVED_KEEP + 1
    assert box.call(C, 'status')[0] == 401, 'the removed member C got its say back'
    # and after a restart, from the file
    box.restart()
    assert box.call(C, 'status')[0] == 401


# --- releases side by side ---------------------------------------------------------------------------

def test_a_witness_of_an_earlier_release_leaves_the_removal_to_the_leader_which_says_so(auto, host, seed,
                                                                                         monkeypatch):
    """An earlier witness does not know the call and answers 404. The removal goes through
    on the leader, and the checks of the group say what the witness still takes."""
    monkeypatch.setattr(wm, 'ROUTES', {k: v for k, v in wm.ROUTES.items() if k[0] != wm.REMOVED_PATH})
    auto.pair(seed, 'bc')
    _pair(auto, host)
    wid = _wid(host)
    r = _remove(auto, 'c')
    assert r.get_json()['success'] is True and IDS['c'] in auto.file('a')['tombstones']
    assert 'does not know about removed members' in _audit('ha.member_removed')[-1]['details']
    assert 'removed_members' not in host.file()
    with auto.at('a') as ha:
        ha._ask_witness()
        f = next(f for f in ha.auto_findings() if f['code'] == 'WITNESS_KEEPS_REMOVED')
        assert f['level'] == 'warn' and f['member'] == wid and 'does not know about removed members' in f['text']
    assert host.w.paired() and host.w.leader() == IDS['a']


def test_a_witness_of_this_release_with_a_leader_that_sends_no_list_goes_on_as_before(auto, host, seed,
                                                                                      tmp_path, monkeypatch):
    from pegaprox.core import ha as ha_mod
    monkeypatch.setattr(ha_mod, 'tell_witness_removed', lambda force=False: None)
    auto.pair(seed, 'bc')
    _pair(auto, host)
    _remove(auto, 'c')
    assert 'removed_members' not in host.file()
    _updatable(host, tmp_path, monkeypatch)
    with auto.at('a') as ha:
        ha._ask_witness()
        assert ha._witness_update_check()['answer'] == {'accepted': True}
    assert host.w.leader() == IDS['a']
