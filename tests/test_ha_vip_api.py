"""PUT /api/ha/vip, and the virtual IP in the status, the peer status, the snapshot and the
member list (#625). On the group of tests/test_ha_members.py with the fake segment of
tests/_ha_vip_fake_net.py (the fixture `man` of tests/test_ha_vip_manual.py).

MK Dec 2026 (#625)
"""
import pytest

from pegaprox.core import ha, ha_vip
from test_ha_api import ADMIN_PW, _audit
from test_ha_members import IDS, URLS, _built, _fresh_windows, _pair, _post, _sync, _watch, group  # noqa: F401
from test_ha_vip_manual import NAME, VIP, Manual, man  # noqa: F401 - the fixture
from _ha_vip_fake_net import IFINDEX, ip_of, mac_of

VIP6 = '2001:db8::100'
STATUS_KEYS = {'supported', 'config', 'guarantee', 'state', 'text', 'families', 'holder', 'members', 'findings',
               'manual_note', 'privileges', 'interfaces', 'alerts', 'candidates', 'nets'}
PEER_KEYS = {'v', 'supported', 'state', 'families', 'privileges', 'install', 'lxc', 'drop_in', 'port', 'listens',
             'cert_names', 'nets', 'vips', 'gateways', 'gateways_ok', 'observed', 'observed_at', 'observed_addr'}


def _group(man, seed, standbys='b'):
    man.admin = _built(man.g, seed, standbys)
    man.members = 'a' + standbys
    _watch(man.g, 'a')
    return man


def _put(man, body, at='a', password=True, client=None, headers=None):
    import pegaprox.api.ha as ha_api
    _fresh_windows(ha_api)
    if password:
        body = dict(body, user_password=ADMIN_PW)
    with man.g.at(at):
        return (client or man.admin).put('/api/ha/vip', json=body, headers=headers)


def _codes(r):
    return {(f['code'], f['level'], f['member']) for f in r.get_json()['findings']}


# --- who may set it, and where ---------------------------------------------------------------

def test_a_dry_run_wants_no_password_and_saves_nothing(man, seed):
    _group(man, seed)
    r = _put(man, {'enabled': True, 'v4': VIP, 'dry_run': True}, password=False)
    assert r.status_code == 200 and r.get_json()['dry_run'] is True and r.get_json()['changed'] is False, r.data
    assert 'vip' not in man.g.file('a')
    # the probe of this instance ran
    assert ('a', VIP, []) in man.seg.probes


def test_saving_wants_the_password_from_a_browser_session(man, seed):
    _group(man, seed)
    r = _put(man, {'enabled': True, 'v4': VIP}, password=False)
    assert r.status_code == 403 and r.get_json()['code'] == 'HA_REAUTH'
    import pegaprox.api.ha as ha_api
    _fresh_windows(ha_api)
    with man.g.at('a'):
        r = man.admin.put('/api/ha/vip', json={'enabled': True, 'v4': VIP, 'user_password': 'wrong'})
    assert r.status_code == 403 and r.get_json()['code'] == 'HA_REAUTH'
    assert any('changing the virtual IP' in a['details'] for a in _audit('ha.reauth_failed'))
    assert 'vip' not in man.g.file('a')


def test_an_api_token_cannot_set_it(man, seed):
    _group(man, seed)
    from pegaprox.utils.auth import create_api_token
    res = create_api_token('root', 'automation', role='admin')
    assert res.get('success'), res
    r = _put(man, {'enabled': True, 'v4': VIP}, client=man.g.api.anon(),
             headers={'Authorization': f"Bearer {res['token']}"})
    assert r.status_code == 403 and r.get_json()['code'] == 'HA_REAUTH'


def test_the_password_budget_holds(man, seed):
    _group(man, seed)
    import pegaprox.api.ha as ha_api
    _fresh_windows(ha_api)
    codes = []
    with man.g.at('a'):
        for _ in range(6):
            codes.append(man.admin.put('/api/ha/vip', json={'enabled': True, 'v4': VIP,
                                                            'user_password': 'wrong'}).status_code)
    assert codes == [403] * 5 + [429]


def test_only_the_leader_sets_it(man, seed):
    _group(man, seed)
    r = _put(man, {'enabled': True, 'v4': VIP}, at='b')
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_STANDBY'
    assert r.get_json()['error'] == ha.VIP_LEADER_ERROR


def test_not_while_a_switch_is_pending(man, seed, monkeypatch):
    _group(man, seed)
    monkeypatch.setattr(ha, 'mode', lambda st=None: 'auto_pending')
    r = _put(man, {'enabled': True, 'v4': VIP})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_AUTO_MODE'


def test_not_on_a_leader_without_its_lease(man, seed, monkeypatch):
    _group(man, seed)
    monkeypatch.setattr(ha, 'no_lease', lambda: {'error': ha.NO_LEASE_ERROR, 'retry_after': None})
    r = _put(man, {'enabled': True, 'v4': VIP})
    assert r.status_code == 503 and r.get_json()['code'] == 'HA_NO_LEASE'


@pytest.mark.parametrize('body,code,status', [
    ({'v4': '127.0.0.1'}, 'VIP_BAD_ADDRESS', 400), ({'v4': 'x'}, 'VIP_BAD_ADDRESS', 400),
    ({'v6': '192.0.2.5'}, 'VIP_BAD_ADDRESS', 400), ({'v4': 5}, 'VIP_BAD_ADDRESS', 400),
    ({'v6': '2001:db8::100%eth0'}, 'VIP_BAD_ADDRESS', 400), ({'v6': 'fe80::1%eth0'}, 'VIP_BAD_ADDRESS', 400),
    ({'v4': VIP, 'announce_s': 5}, 'VIP_BAD_INTERVAL', 400), ({'v4': VIP, 'announce_s': True}, 'VIP_BAD_INTERVAL', 400),
    ({'v4': VIP, 'hostname': 'not a name'}, 'VIP_BAD_HOSTNAME', 400),
    ({'v4': VIP, 'enabled': 'yes'}, 'VIP_BAD_REQUEST', 400),
    ({'v4': VIP, 'interfaces': {'f' * 32: 'ens18'}}, 'VIP_UNKNOWN_MEMBER', 404),
    ({'v4': VIP, 'interfaces': {IDS['b']: 'a/b'}}, 'VIP_BAD_IFACE', 400),
    ({'v4': VIP, 'interfaces': ['ens18']}, 'VIP_BAD_IFACE', 400)])
def test_what_is_not_well_formed_is_refused_before_anything(man, seed, body, code, status):
    _group(man, seed)
    r = _put(man, body)
    assert r.status_code == status and r.get_json()['code'] == code, r.data
    assert 'vip' not in man.g.file('a')


# --- the findings ---------------------------------------------------------------------------------

def test_set_it_and_the_group_has_it(man, seed):
    _group(man, seed)
    r = _put(man, {'enabled': True, 'v4': VIP, 'v6': VIP6, 'hostname': 'PegaProx.example.com',
                   'interfaces': {IDS['b']: 'ens18'}})
    assert r.status_code == 200 and r.get_json()['changed'] is True, r.data
    st = man.g.file('a')
    assert {k: st['vip'][k] for k in ('enabled', 'v4', 'v6', 'hostname', 'announce_s')} == \
        {'enabled': True, 'v4': VIP, 'v6': VIP6, 'hostname': 'pegaprox.example.com', 'announce_s': 60}
    assert st['vip']['changed_at'] and st['members'][IDS['b']]['vip_iface'] == 'ens18'
    said = _audit('ha.vip_changed')
    assert said and 'none -> 192.0.2.100, 2001:db8::100 (pegaprox.example.com), on' in said[-1]['details']
    assert 'bbbbbbbb: ens18' in said[-1]['details']
    # unchanged the second time
    r = _put(man, {'enabled': True, 'v4': VIP})
    assert r.status_code == 200 and r.get_json()['changed'] is False
    # b takes it with its next sync, its own interface included
    _sync(man.g, man.admin, 'b')
    b = man.g.file('b')
    assert b['vip']['v4'] == VIP and b['vip_iface'] == 'ens18'


def test_an_address_configured_on_the_leader_is_refused(man, seed):
    _group(man, seed)
    man.seg.host('a').static.append((VIP, 24))
    r = _put(man, {'enabled': True, 'v4': VIP})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_VIP_REFUSED'
    assert ('VIP_IS_MEMBER', 'block', IDS['a']) in _codes(r)
    assert 'vip' not in man.g.file('a')


def test_an_address_another_host_answers_for_is_refused(man, seed):
    _group(man, seed)
    man.seg.foreign[VIP] = 'de:ad:be:ef:00:01'
    r = _put(man, {'enabled': True, 'v4': VIP})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_VIP_REFUSED'
    assert ('VIP_IN_USE', 'block', None) in _codes(r)
    assert 'de:ad:be:ef:00:01' in r.get_json()['findings'][0]['text'] or \
        any('de:ad:be:ef:00:01' in f['text'] for f in r.get_json()['findings'])


def test_an_address_in_no_subnet_of_anyone_is_refused(man, seed):
    _group(man, seed)
    r = _put(man, {'enabled': True, 'v4': '203.0.113.5'})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_VIP_REFUSED'
    codes = _codes(r)
    assert ('VIP_NOWHERE', 'block', None) in codes and ('VIP_NOT_HERE', 'warn', IDS['a']) in codes


def test_warnings_want_their_codes_accepted(man, seed):
    # capabilities are what the process started with: set before the first report
    man.seg.host('b').priv.update(net_admin=False)
    _group(man, seed, 'bc')
    # c still holds it (an old active in manual mode), and has said so since
    man.seg.host('c').vips[VIP] = {'ifindex': IFINDEX, 'expires': man.t + 1e6, 'cstamp': 9}
    man.t += ha_vip.FACTS_FRESH
    _watch(man.g, 'a')
    r = _put(man, {'enabled': True, 'v4': VIP})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_VIP_CONFIRM', r.data
    codes = _codes(r)
    assert ('VIP_NOT_EVERYWHERE', 'warn', IDS['b']) in codes
    assert ('VIP_STALE_HOLDER', 'warn', IDS['c']) in codes
    not_b = {'code': 'VIP_NOT_EVERYWHERE', 'member': IDS['b']}
    stale_c = {'code': 'VIP_STALE_HOLDER', 'member': IDS['c']}
    r = _put(man, {'enabled': True, 'v4': VIP, 'accept_warnings': [not_b]})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_VIP_CONFIRM'
    # MK Dec 2026 - a tick goes with the member it was given for: the same codes about other
    # members, or by the code alone, are warnings nobody has read
    for said in ({'accept_warnings': [dict(not_b, member=IDS['c']), dict(stale_c, member=IDS['b'])]},
                 {'accept': ['VIP_NOT_EVERYWHERE', 'VIP_STALE_HOLDER']},
                 {'accept_warnings': ['VIP_NOT_EVERYWHERE', 'VIP_STALE_HOLDER']}):
        r = _put(man, dict({'enabled': True, 'v4': VIP}, **said))
        assert r.status_code == 409 and r.get_json()['code'] == 'HA_VIP_CONFIRM', said
    assert 'vip' not in man.g.file('a')
    r = _put(man, {'enabled': True, 'v4': VIP, 'accept_warnings': [not_b, stale_c]})
    assert r.status_code == 200, r.data


def test_a_member_that_has_not_said_is_an_older_release(man, seed):
    _group(man, seed)
    with man.g.at('a'):
        ha_vip.runtime().seen.clear()
    r = _put(man, {'enabled': True, 'v4': VIP})
    assert r.status_code == 409 and ('VIP_OLD_RELEASE', 'warn', IDS['b']) in _codes(r)


def test_a_member_that_has_not_said_is_named_once_for_both_families(man, seed):
    _group(man, seed)
    with man.g.at('a'):
        ha_vip.runtime().seen.clear()
    r = _put(man, {'enabled': True, 'v4': VIP, 'v6': VIP6, 'dry_run': True}, password=False)
    old = [f for f in r.get_json()['findings'] if f['code'] == 'VIP_OLD_RELEASE']
    assert len(old) == 1 and old[0]['member'] == IDS['b']


def test_a_members_own_address_is_refused_whatever_its_url_names(man, seed):
    """b is reached by its name, and its kernel answers for its own address: that is no
    stale holder to confirm but b's address, which the leader would take while b is down."""
    _group(man, seed)
    man.seg.foreign[ip_of('b')] = mac_of('b')
    r = _put(man, {'enabled': True, 'v4': ip_of('b'), 'dry_run': True}, password=False)
    codes = _codes(r)
    assert ('VIP_IS_MEMBER', 'block', IDS['b']) in codes, codes
    assert 'is an address of https://standby.example:5000 on ens18' in str(r.get_json()['findings'])
    assert not [c for c in codes if c[0] == 'VIP_STALE_HOLDER']
    r = _put(man, {'enabled': True, 'v4': ip_of('b'), 'accept_warnings': [{'code': 'VIP_STALE_HOLDER',
                                                                             'member': IDS['b']}]})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_VIP_REFUSED'
    assert 'vip' not in man.g.file('a')
    # the same for IPv6, and with nobody answering (b is down)
    del man.seg.foreign[ip_of('b')]
    r = _put(man, {'enabled': True, 'v6': ip_of('b', 'v6'), 'dry_run': True}, password=False)
    assert ('VIP_IS_MEMBER', 'block', IDS['b']) in _codes(r)


def test_an_address_a_member_answers_for_without_holding_it_is_refused(man, seed):
    """On b's host but on none of the interfaces it reports (a dummy, lo): its kernel
    answers for it with b's MAC all the same. Only an address b reports it holds as a
    virtual IP is a stale holder."""
    _group(man, seed)
    man.seg.foreign[VIP] = mac_of('b')
    r = _put(man, {'enabled': True, 'v4': VIP, 'dry_run': True}, password=False)
    assert ('VIP_IS_MEMBER', 'block', IDS['b']) in _codes(r)
    assert 'as an address of its own host' in str(r.get_json()['findings'])


def test_a_member_url_with_an_address_written_long_still_names_it(man, seed):
    _group(man, seed)
    with man.g.at('a'):
        st = ha._load()
        st['members'][IDS['b']]['url'] = 'https://[2001:0db8:0:0::7]:5000'
        found = ha_vip.check(st, ha_vip.clean_config({'enabled': True, 'v6': '2001:db8::7'}), {}, live_probe=False)
    assert ('VIP_IS_MEMBER', 'block', IDS['b']) in {(f['code'], f['level'], f['member']) for f in found}


def test_a_default_gateway_is_refused(man, seed):
    man.seg.host('b').gateways = ['192.0.2.254']
    _group(man, seed)
    r = _put(man, {'enabled': True, 'v4': '192.0.2.254', 'dry_run': True}, password=False)
    assert ('VIP_IN_USE', 'block', IDS['b']) in _codes(r)
    assert 'is the default gateway of https://standby.example:5000' in str(r.get_json()['findings'])
    # the leader's own as well
    man.seg.host('a').gateways = ['192.0.2.253']
    man.t += ha_vip.FACTS_FRESH
    r = _put(man, {'enabled': True, 'v4': '192.0.2.253', 'dry_run': True}, password=False)
    assert ('VIP_IN_USE', 'block', IDS['a']) in _codes(r)


def test_other_interfaces_that_answer_arp_for_it_are_a_warning(man, seed):
    """A second interface with carrier and arp_ignore 0 answers ARP for the address with
    its own MAC, in whatever subnet it is: said, to be accepted."""
    man.seg.host('b').extra.append({'name': 'ens19', 'mac': '52:54:00:aa:01:11', 'addr': '198.51.100.2/24'})
    _group(man, seed)
    r = _put(man, {'enabled': True, 'v4': VIP})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_VIP_CONFIRM'
    assert ('VIP_ARP_FLUX', 'warn', IDS['b']) in _codes(r)
    assert 'ens19' in next(f['text'] for f in r.get_json()['findings'] if f['code'] == 'VIP_ARP_FLUX')
    # with arp_ignore 1 there it answers for its own addresses only: nothing to say
    man.seg.host('b').arp['ens19'] = 1
    man.t += ha_vip.FACTS_FRESH
    _watch(man.g, 'a')
    r = _put(man, {'enabled': True, 'v4': VIP})
    assert r.status_code == 200 and not [c for c in _codes(r) if c[0] == 'VIP_ARP_FLUX'], r.data


def test_the_leader_that_cannot_hold_it_says_so(man, seed):
    _group(man, seed)
    man.seg.host('a').priv.update(net_raw=False)
    r = _put(man, {'enabled': True, 'v4': VIP})
    assert r.status_code == 409 and ('VIP_NOT_HERE', 'warn', IDS['a']) in _codes(r)
    assert 'CAP_NET_RAW' in next(f['text'] for f in r.get_json()['findings'] if f['code'] == 'VIP_NOT_HERE')


def test_what_is_only_said(man, seed, monkeypatch):
    _group(man, seed)
    monkeypatch.setattr(ha_vip, '_port', lambda: 5000 if man.g.name() == 'a' else 8443)
    monkeypatch.setattr(ha_vip, '_listens', lambda: 'all' if man.g.name() == 'a' else 'specific')
    monkeypatch.setattr(ha_vip, 'cert_names', lambda: ['pegaprox.example.com'] if man.g.name() == 'a'
                        else ['other.example.com'])
    monkeypatch.setattr(ha_vip, '_resolve_host', lambda name: {'198.51.100.9'})
    _watch(man.g, 'a')
    r = _put(man, {'enabled': True, 'v4': VIP, 'hostname': 'pegaprox.example.com'})
    assert r.status_code == 200, r.data
    codes = _codes(r)
    assert ('VIP_PORTS_DIFFER', 'info', None) in codes
    assert ('VIP_NOT_LISTENING', 'info', IDS['b']) in codes
    assert ('VIP_CERT', 'info', IDS['b']) in codes and ('VIP_CERT', 'info', IDS['a']) not in codes
    assert ('VIP_DNS', 'info', None) in codes


def test_two_interfaces_in_the_subnet_is_said(man, seed):
    st = {'instance_id': IDS['a'], 'members': {}, 'own_url': URLS['a']}
    cfg = ha_vip.clean_config({'enabled': True, 'v4': VIP})

    def report(*nets):
        return {'v': 1, 'privileges': {'net_admin': True, 'net_raw': True}, 'nets': list(nets), 'port': 5000}
    one = {'iface': 'ens18', 'mac': '52:54:00:00:00:01', 'up': True, 'v4': ['192.0.2.1/24'], 'v6': []}
    two = dict(one, iface='ens19', mac='52:54:00:00:00:02', v4=['192.0.2.9/24'])
    import types
    seen = {}
    rt = types.SimpleNamespace(seen=seen)
    ok, why, iface = ha_vip._readiness(report(one, two), 'v4', VIP, '')
    assert not ok and 'several interfaces' in why and 'ens18, ens19' in why
    assert ha_vip._readiness(report(one, two), 'v4', VIP, 'ens19') == (True, '', 'ens19')
    assert ha_vip._readiness(report(one), 'v4', VIP, 'ens19')[0] is False
    assert ha_vip._readiness(report(one), 'v4', '192.0.2.255', '')[0] is False
    assert rt and st and cfg


# --- clearing, switching off -------------------------------------------------------------------------

def test_clearing_a_family_and_then_the_whole_address(man, seed):
    _group(man, seed)
    assert _put(man, {'enabled': True, 'v4': VIP, 'v6': VIP6}).status_code == 200
    r = _put(man, {'v6': ''})
    assert r.status_code == 200 and man.g.file('a')['vip']['v6'] == ''
    r = _put(man, {'v4': ''})
    assert r.status_code == 200 and 'vip' not in man.g.file('a')
    assert '-> none' in _audit('ha.vip_changed')[-1]['details']


def test_switching_it_off_releases_at_once_and_keeps_the_address(man, seed):
    man.form(seed)
    assert man.holders() == ['a']
    r = _put(man, {'enabled': False})
    assert r.status_code == 200, r.data
    assert man.holders() == [] and man.g.file('a')['vip'] == dict(man.g.file('a')['vip'], enabled=False, v4=VIP)
    assert any('switched off' in a['details'] for a in _audit('ha.vip_released'))
    man.run(10)
    assert man.holders() == []
    assert _put(man, {'enabled': True}).status_code == 200
    man.run(3)
    assert man.holders() == ['a']


def test_a_new_address_takes_the_place_of_the_old_one(man, seed):
    man.form(seed)
    assert _put(man, {'v4': '192.0.2.101'}).status_code == 200
    assert not man.seg.host('a').has(VIP)
    man.run(3)
    assert man.seg.holders('192.0.2.101') == ['a']


# --- the status, the peer status ---------------------------------------------------------------------

def test_the_status_says_what_the_page_shows(man, seed):
    man.form(seed)
    _watch(man.g, 'a')
    with man.g.at('a'):
        r = man.admin.get('/api/ha/status')
    vip = r.get_json()['vip']
    assert set(vip) == STATUS_KEYS
    assert vip['state'] == 'held' and vip['guarantee'] == 'probe' and vip['manual_note'] == ha_vip.MANUAL_NOTE
    assert vip['families']['v4']['iface'] == 'ens18' and vip['families']['v4']['mac'] == mac_of('a')
    assert vip['holder']['instance_id'] == IDS['a'] and vip['holder']['self'] is True
    assert vip['text'].startswith('Held on ens18 since ')
    row = vip['members'][0]
    assert row['instance_id'] == IDS['b'] and row['reported'] is True
    assert row['families']['v4'] == {'ready': True, 'why': '', 'iface': 'ens18', 'mac': mac_of('b'),
                                     'held': False, 'candidates': ['ens18']}
    assert row['fix'] == ha_vip.privilege_fix('source') and vip['privileges']['fix'] == row['fix']
    # on the member, the same address, and who holds it
    _watch(man.g, 'b')
    with man.g.at('b'):
        r = man.admin.get('/api/ha/status')
    vip = r.get_json()['vip']
    assert vip['state'] == 'standby' and vip['holder']['instance_id'] == IDS['a']


def test_the_status_of_a_release_without_a_group(man, seed):
    _group(man, seed)
    with man.g.at('c'):
        r = man.admin.get('/api/ha/status')
    vip = r.get_json()['vip']
    assert vip['config'] is None and vip['state'] == 'off' and vip['guarantee'] is None


def test_the_peer_status_says_what_the_leader_checks(man, seed):
    _group(man, seed)
    with man.g.at('a'):
        rec = ha.member(IDS['b'])
        resp = ha.call_member(rec, 'GET', '/api/ha/peer/status')
    block = resp.json()['vip']
    assert set(block) == PEER_KEYS and block['v'] == 1
    assert block['privileges'] == {'net_admin': True, 'net_raw': True} and block['install'] == 'source'
    assert block['nets'] == [{'iface': 'ens18', 'mac': mac_of('b'), 'up': True, 'carrier': True, 'arp_ignore': 0,
                              'v4': ['192.0.2.2/24'], 'v6': ['2001:db8::2/64']}]
    # what it holds that looks like a virtual IP, and the gateways it routes by
    assert block['vips'] == [] and block['gateways'] == [] and block['observed_at'] == {}


# --- the snapshot, the member list ---------------------------------------------------------------------

def test_a_group_without_a_virtual_ip_keeps_its_etag(man, seed):
    _group(man, seed)
    with man.g.at('a'):
        meta = ha.snapshot_meta()
        assert 'vip' in meta and meta['vip'] is None
        before = ha._group_etag('e' * 32, {k: v for k, v in meta.items() if k != 'vip'})
        assert ha._group_etag('e' * 32, meta) == before
    assert _put(man, {'enabled': True, 'v4': VIP}).status_code == 200
    with man.g.at('a'):
        meta = ha.snapshot_meta()
        assert meta['vip']['v4'] == VIP
        assert ha._group_etag('e' * 32, meta) != before
        with_vip = ha._group_etag('e' * 32, meta)
    # an interface the member has: saved, and the etag moves with it
    r = _put(man, {'interfaces': {IDS['b']: 'ens18'}})
    assert r.status_code == 200, r.data
    with man.g.at('a'):
        meta = ha.snapshot_meta()
        entry = next(e for e in meta['members'] if e['instance_id'] == IDS['b'])
        assert entry.get('vip_iface') == 'ens18'
        assert ha._group_etag('e' * 32, meta) != with_vip


def test_a_member_wakes_its_runtime_when_the_leader_moved_the_address(man, seed, monkeypatch):
    """The state that is compared after the commit is the one the commit wrote: the change
    is told before it."""
    _group(man, seed)
    assert _put(man, {'enabled': True, 'v4': VIP}).status_code == 200
    _sync(man.g, man.admin, 'b')
    woken = []
    monkeypatch.setattr(ha_vip, 'poke', lambda: woken.append(True))
    with man.g.at('b') as h:
        base = {'instance_id': IDS['a'], 'role': 'active', 'epoch': h.epoch(), 'members': None}
        h._adopt_group(dict(base))
        assert woken == []
        h._adopt_group(dict(base, vip=dict(h._load()['vip'], enabled=False)))
        assert woken == [True] and h._load()['vip']['enabled'] is False


def test_a_member_takes_the_leaders_word_and_only_that(man, seed):
    _group(man, seed)
    assert _put(man, {'enabled': True, 'v4': VIP}).status_code == 200
    _sync(man.g, man.admin, 'b')
    assert man.g.file('b')['vip']['v4'] == VIP
    with man.g.at('b') as h:
        src = IDS['a']
        base = {'instance_id': src, 'role': 'active', 'epoch': h.epoch(), 'members': None}
        # no key: nothing changes
        h._adopt_group(dict(base))
        assert h._load()['vip']['v4'] == VIP
        # not well formed: nothing of it is taken
        h._adopt_group(dict(base, vip={'enabled': True, 'v4': '127.0.0.1'}))
        assert h._load()['vip']['v4'] == VIP
        # None: the leader has none any more
        h._adopt_group(dict(base, vip=None))
        assert 'vip' not in h._load()


def test_the_interface_mark_travels_with_the_member_list():
    out = ha._member_marks({'site': 'dc1', 'vip_iface': ' ens19 '})
    assert out == {'site': 'dc1', 'vip_iface': 'ens19'}
    assert ha._member_marks({'vip_iface': ''}) == {} and ha._member_marks({'vip_iface': 'a/b'}) == {}
    assert 'vip_iface' in ha._MEMBER_MARKS and {'vip', 'vip_iface'} <= set(ha._GROUP_KEYS)


# --- pairing ------------------------------------------------------------------------------------------

def test_a_pairing_code_for_the_virtual_ip_is_refused(man, seed):
    _group(man, seed)
    assert _put(man, {'enabled': True, 'v4': VIP, 'hostname': 'pegaprox.example.com'}).status_code == 200
    for url in (f'https://{VIP}:5000', 'https://pegaprox.example.com:5000'):
        with man.g.at('a'):
            r = _post(man.admin, '/api/ha/pairing-code', {'url': url, 'user_password': ADMIN_PW})
        assert r.status_code == 400 and r.get_json()['code'] == 'HA_VIP_URL', r.data
    with man.g.at('a'):
        r = _post(man.admin, '/api/ha/pairing-code', {'url': URLS['a'], 'user_password': ADMIN_PW})
    assert r.status_code == 200


def test_a_witness_code_for_the_virtual_ip_is_refused(man, seed):
    """The witness keeps the URL of its code as the leader's address. The virtual IP moves with
    the lead, so after a failover it would reach the new leader under the old one's name."""
    _group(man, seed)
    assert _put(man, {'enabled': True, 'v4': VIP, 'hostname': 'pegaprox.example.com'}).status_code == 200
    for url in (f'https://{VIP}:5000', 'https://pegaprox.example.com:5000'):
        with man.g.at('a'):
            r = _post(man.admin, '/api/ha/witness/pairing-code', {'url': url, 'user_password': ADMIN_PW})
        assert r.status_code == 400 and r.get_json()['code'] == 'HA_VIP_URL', r.data
        # and where the code is made, for a virtual IP saved after the route looked
        with man.g.at('a'):
            with pytest.raises(ha.HaError) as e:
                ha.create_witness_code(url, '')
        assert ha.VIP_PAIR_ERROR in str(e.value)


def test_the_pairing_code_and_the_virtual_ip_are_told_apart_under_the_lock(man, seed):
    """The route looks before its password check and the confirm, which wait: what was saved
    meanwhile is seen where the code is made, and the other way round."""
    _group(man, seed)
    assert _put(man, {'enabled': True, 'v4': VIP, 'hostname': 'pegaprox.example.com'}).status_code == 200
    with man.g.at('a'):
        # the routes take no name with the root's trailing dot; where the code is made it is
        # the same name all the same
        for url in (f'https://{VIP}:5000', 'https://pegaprox.example.com:5000',
                    'https://PegaProx.example.com.:5000'):
            with pytest.raises(ha.HaError) as e:
                ha.create_pairing_code(url, '')
            assert ha.VIP_PAIR_ERROR in str(e.value)
        # a virtual IP by the name this instance or a member is reached at
        for host in ('active.example', 'standby.example'):
            cfg = ha_vip.clean_config({'enabled': True, 'v4': '192.0.2.120', 'hostname': host})
            with pytest.raises(ha.HaError):
                ha.set_vip(cfg, {})
        assert ha._load()['vip']['hostname'] == 'pegaprox.example.com'


def test_a_save_that_came_in_meanwhile_is_not_overwritten(man, seed, monkeypatch):
    """A body that names one key takes the rest from what the group held when it came in.
    Another admin's save during its checks (the password, the probe: seconds) is not
    undone by it: 409 HA_VIP_CHANGED, and nothing of it is saved."""
    _group(man, seed)
    assert _put(man, {'enabled': True, 'v4': VIP}).status_code == 200
    real = ha_vip.check
    done = []

    def check(st, cfg, interfaces, live_probe=True):
        if cfg and cfg.get('announce_s') == 30 and not done:
            done.append(True)
            assert ha.set_vip(dict(ha_vip.config(), enabled=False), {})
        return real(st, cfg, interfaces, live_probe)
    monkeypatch.setattr(ha_vip, 'check', check)
    r = _put(man, {'announce_s': 30})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_VIP_CHANGED', r.data
    vip = man.g.file('a')['vip']
    assert vip['enabled'] is False and vip['announce_s'] == 60
    assert not [a for a in _audit('ha.vip_changed') if 'announced every 30 s' in a['details']]


def test_a_save_from_a_form_opened_before_another_save_is_refused(man, seed):
    """A form sends the status it was opened on (seen). Another admin's save since then, in
    the same second as well, is not overwritten with the values the form still shows."""
    _group(man, seed)
    assert _put(man, {'enabled': True, 'v4': VIP}).status_code == 200

    def opened():
        with man.g.at('a'):
            block = ha_vip.status_block()
        return {'config': block['config'], 'interfaces': block['interfaces']}
    seen = opened()
    assert _put(man, {'announce_s': 30}).status_code == 200          # the other admin
    r = _put(man, {'enabled': True, 'v4': VIP, 'announce_s': 60, 'seen': seen})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_VIP_CHANGED', r.data
    assert man.g.file('a')['vip']['announce_s'] == 30
    # an interface set since counts the same
    seen = opened()
    with man.g.at('a'):
        assert ha.set_vip(ha_vip.config(), {ha.instance_id(): 'eth1'})
    r = _put(man, {'announce_s': 90, 'seen': seen})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_VIP_CHANGED', r.data
    with man.g.at('a'):
        assert ha.set_vip(ha_vip.config(), {ha.instance_id(): ''})
    # opened again, the same save goes through; a check (dry run) never asks
    r = _put(man, {'announce_s': 90, 'seen': opened()})
    assert r.status_code == 200, r.data
    assert man.g.file('a')['vip']['announce_s'] == 90
    r = _put(man, {'announce_s': 120, 'dry_run': True, 'seen': seen}, password=False)
    assert r.status_code == 200 and r.get_json()['dry_run'] is True, r.data


def test_counterproof_without_the_base_the_earlier_save_is_lost(man, seed, monkeypatch):
    _group(man, seed)
    assert _put(man, {'enabled': True, 'v4': VIP}).status_code == 200
    real, real_set = ha_vip.check, ha.set_vip
    done = []

    def check(st, cfg, interfaces, live_probe=True):
        if cfg and cfg.get('announce_s') == 30 and not done:
            done.append(True)
            real_set(dict(ha_vip.config(), enabled=False), {})
        return real(st, cfg, interfaces, live_probe)
    monkeypatch.setattr(ha_vip, 'check', check)
    monkeypatch.setattr(ha, 'set_vip', lambda cfg, ifaces, base=None: real_set(cfg, ifaces))
    assert _put(man, {'announce_s': 30}).status_code == 200
    assert man.g.file('a')['vip']['enabled'] is True


def test_a_standby_that_pairs_with_the_virtual_ip_as_its_address_is_refused(man, seed):
    _group(man, seed)
    assert _put(man, {'enabled': True, 'v4': VIP}).status_code == 200
    with man.g.at('a'):
        r = _post(man.admin, '/api/ha/pairing-code', {'url': URLS['a'], 'user_password': ADMIN_PW})
        code = r.get_json()['code']
    with man.g.at('c') as h:
        with pytest.raises(ha.HaError) as e:
            h.join(code, f'https://{VIP}:5000', '')
    assert ha.VIP_PAIR_ERROR in str(e.value)
    assert IDS['c'] not in man.g.file('a')['members']


# --- the metrics -------------------------------------------------------------------------------------------

def test_the_metrics_say_who_holds_it(man, seed, monkeypatch):
    import pegaprox.api.metrics_exporter as mx
    monkeypatch.setattr(mx, '_auth_ok', lambda: True)
    man.form(seed)
    with man.g.at('a'):
        body = man.g.api.anon().get('/api/metrics').get_data(as_text=True)
    assert 'pegaprox_ha_vip_held{family="v4"} 1' in body
    assert 'pegaprox_ha_vip_conflict{family="v4"} 0' in body
    with man.g.at('b'):
        body = man.g.api.anon().get('/api/metrics').get_data(as_text=True)
    assert 'pegaprox_ha_vip_held{family="v4"} 0' in body
    assert body.count('# TYPE pegaprox_ha_vip_held gauge') == 1


def test_an_anonymous_scrape_metrics_public_lets_in_does_not_learn_who_holds_it(man, seed, monkeypatch):
    """Who holds the virtual IP and whether another host answers for it is HA state of the
    instance, as the host series are: a scrape metrics_public lets in without a token gets
    the families and no series, one that named itself gets them."""
    import pegaprox.api.metrics_exporter as mx
    man.form(seed)
    monkeypatch.setattr(mx, '_auth_ok', lambda: 'public')
    with man.g.at('a'):
        body = man.g.api.anon().get('/api/metrics').get_data(as_text=True)
    assert '# TYPE pegaprox_ha_vip_held gauge' in body
    assert '# TYPE pegaprox_ha_vip_conflict gauge' in body
    assert 'pegaprox_ha_vip_held{' not in body and 'pegaprox_ha_vip_conflict{' not in body
    monkeypatch.setattr(mx, '_auth_ok', lambda: 'token')
    with man.g.at('a'):
        body = man.g.api.anon().get('/api/metrics').get_data(as_text=True)
    assert 'pegaprox_ha_vip_held{family="v4"} 1' in body
