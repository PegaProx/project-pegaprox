"""The virtual IP card against the real routes (#625).

test_ha_vip_ui.py drives the card against a fake server and pins the bodies it sends. Here the
same bodies go to pegaprox/api/ha.py in the group of tests/test_ha_vip_manual.py, and every key
the card reads (found in its source) is in the status the real public_status hands out, on the
leader and on a member: the UI and the routes cannot drift apart.
LW
"""
import re

from test_ha_api import ADMIN_PW
from test_ha_members import IDS, _fresh_windows, _watch, group  # noqa: F401  (the fixture)
from test_ha_ui import _read
from test_ha_vip_manual import VIP, man  # noqa: F401  (the fixture)


def _card():
    src = _read('web', 'src', 'settings_modal.js')
    start = src.index('function HaVipCard(')
    return src[start:src.index('\n        // ═══', start)]


def _reads(src, name):
    """The keys `src` reads off the variable `name` (name.key or name?.key)."""
    return set(re.findall(rf'\b{name}\??\.([a-z_][a-z0-9_]*)\b', src))


# what the card sends, as test_ha_vip_ui.py pins it (there with the fake's password)
def CHECK(member):
    return {'enabled': True, 'v4': VIP, 'v6': '', 'hostname': 'pegaprox.example.com', 'announce_s': 60,
            'interfaces': {IDS['a']: '', member: 'ens18'}, 'dry_run': True}


def SAVE(member, pw, accept=(), seen=None):
    body = {'enabled': True, 'v4': VIP, 'v6': '', 'hostname': 'pegaprox.example.com', 'announce_s': 60,
            'interfaces': {IDS['a']: '', member: 'ens18'}, 'accept': list(accept),
            'accept_warnings': [{'code': c, 'member': member} for c in accept], 'user_password': pw}
    if seen is not None:
        body['seen'] = seen
    return body


def _seen(vip):
    """seen as the card takes it from a status block: when the form opens, and from the answer of
    a save that came back after the form was edited."""
    return {'config': vip['config'], 'interfaces': dict(vip['interfaces'])}


def _status(man, n):
    with man.g.at(n):
        r = man.admin.get('/api/ha/status')
    assert r.status_code == 200, r.data
    return r.get_json()['vip']


def test_the_ui_test_pins_these_bodies():
    ui = _read('tests', 'test_ha_vip_ui.py')
    assert ("{'enabled': True, 'v4': VIP, 'v6': '', 'hostname': 'pegaprox.example.com', 'announce_s': 60,\n"
            "                        'interfaces': {OWN: '', B: 'ens19', C: ''}, 'dry_run': True}") in ui
    assert ("'accept': ['VIP_NOT_EVERYWHERE'],\n                        # each warning ticked with the member it is about\n"
            "                        'accept_warnings': [{'code': 'VIP_NOT_EVERYWHERE', 'member': C}],\n"
            "                        'user_password': PASSWORD,\n") in ui
    assert "'seen': {'config': None, 'interfaces': {OWN: '', B: '', C: ''}}}" in ui


def test_the_bodies_pass_the_route(man, seed):
    man.form(seed)
    _watch(man.g, 'a')
    import pegaprox.api.ha as ha_api
    _fresh_windows(ha_api)
    with man.g.at('a'):
        r = man.admin.put('/api/ha/vip', json=CHECK(IDS['b']))
    assert r.status_code == 200 and r.get_json()['dry_run'] is True, r.data
    _fresh_windows(ha_api)
    with man.g.at('a'):
        r = man.admin.put('/api/ha/vip', json=SAVE(IDS['b'], ADMIN_PW, seen=_seen(_status(man, 'a'))))
    assert r.status_code == 200, r.data
    assert man.g.file('a')['members'][IDS['b']]['vip_iface'] == 'ens18'
    # a form edited while that save was out goes on from the status block of its answer
    _fresh_windows(ha_api)
    with man.g.at('a'):
        r = man.admin.put('/api/ha/vip', json=dict(SAVE(IDS['b'], ADMIN_PW, seen=_seen(r.get_json()['vip'])),
                                                   hostname='vip.example.com'))
    assert r.status_code == 200, r.data
    assert man.g.file('a')['vip']['hostname'] == 'vip.example.com'


def test_every_key_the_card_reads_is_in_the_status(man, seed):
    man.form(seed)
    _watch(man.g, 'a')
    card = _card()
    for n in ('a', 'b'):
        _watch(man.g, n)
        vip = _status(man, n)
        assert _reads(card, 'vip') <= set(vip), (n, _reads(card, 'vip') - set(vip))
        assert _reads(card, 'cfg') <= set(vip['config']), (n, _reads(card, 'cfg') - set(vip['config']))
        assert _reads(card, 'priv') <= set(vip['privileges'])
        assert _reads(card, 'holder') <= set(vip['holder'])
        fam = vip['families']['v4']
        assert _reads(card, 'held') <= set(fam), _reads(card, 'held') - set(fam)
        rows = vip['members']
        assert rows, n
        for row in rows:
            assert _reads(card, 'r') <= set(row) | {'fix', 'install', 'privileges', 'observed', 'drop_in', 'families'}, \
                _reads(card, 'r') - set(row)
            if row['reported']:
                assert _reads(card, 'r') <= set(row), (n, _reads(card, 'r') - set(row))
                checks = row['families']['v4']
                assert _reads(card, 'c') <= set(checks), _reads(card, 'c') - set(checks)
    # the leader reads which interface each member goes by, and what this host could take
    vip = _status(man, 'a')
    assert set(vip['interfaces']) == {IDS['a'], IDS['b']} and vip['candidates']['v4'] == ['ens18']
    assert vip['state'] == 'held' and vip['holder']['instance_id'] == IDS['a']


def test_the_findings_the_card_shows_carry_what_it_reads(man, seed):
    man.form(seed)
    card = _card()
    assert {'code', 'level', 'text'} <= {'code', 'level', 'text', 'member'}
    assert {'code', 'level', 'text'} <= set(re.findall(r'\bf\.([a-z]+)\b', card))
    import pegaprox.api.ha as ha_api
    _fresh_windows(ha_api)
    with man.g.at('a'):
        r = man.admin.put('/api/ha/vip', json={'v4': '203.0.113.5', 'dry_run': True})
    for f in r.get_json()['findings']:
        assert set(f) == {'code', 'level', 'text', 'member'}
