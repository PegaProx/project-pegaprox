"""What a member said about the virtual IP counts while it answers (#625). Once the watch
cannot reach it, its last status answer is no longer read as what it says now: the
leader's check of a new address and the HA page treat it as a member that has not said,
as they do after a restart. A member that refuses us for its clock is there, and what it
said stands.

MK Dec 2026 (#625)
"""
from pegaprox.core import ha, ha_vip
from test_ha_members import IDS, _watch, group  # noqa: F401 - the fixture
from test_ha_vip_api import _codes, _group, _put
from test_ha_vip_manual import VIP, man  # noqa: F401 - the fixture


def _row(man, at, n):
    return next(m for m in man.status(at)['members'] if m['instance_id'] == IDS[n])


def test_a_member_gone_silent_no_longer_makes_an_address_holdable(man, seed):
    """a cannot hold the address, b could when it last answered. b is off now: the
    save is refused, as it is on a leader that started after b went down."""
    # capabilities are what the process started with: set before the first report
    man.seg.host('a').priv.update(net_raw=False)
    _group(man, seed)
    man.g.down.add('b')
    _watch(man.g, 'a')
    r = _put(man, {'enabled': True, 'v4': VIP})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_VIP_REFUSED', r.data
    codes = _codes(r)
    assert ('VIP_NOWHERE', 'block', None) in codes, codes
    assert ('VIP_OLD_RELEASE', 'warn', IDS['b']) in codes, codes
    assert 'vip' not in man.g.file('a')


def test_a_member_gone_silent_is_not_named_as_the_holder(man, seed):
    man.form(seed)
    _watch(man.g, 'b')
    assert man.status('b')['holder']['instance_id'] == IDS['a']
    man.g.down.add('a')
    _watch(man.g, 'b')
    st = man.status('b')
    assert st['holder'] is None, st['holder']
    row = _row(man, 'b', 'a')
    assert row['reported'] is False and 'families' not in row
    # it answers again: what it says counts again
    man.g.down.discard('a')
    _watch(man.g, 'b')
    assert man.status('b')['holder']['instance_id'] == IDS['a']


def test_a_member_that_refuses_us_for_its_clock_keeps_what_it_said(man, seed, monkeypatch):
    man.form(seed)
    _watch(man.g, 'b')
    real = ha._ask

    def ask(rec, signer, timeout):
        if rec['instance_id'] == IDS['a']:
            raise ha.PeerRefused('The member refused the status call: clocks differ', 401, 'HA_CLOCK', 'window')
        return real(rec, signer, timeout)
    monkeypatch.setattr(ha, '_ask', ask)
    _watch(man.g, 'b')
    holder = man.status('b')['holder']
    assert holder and holder['instance_id'] == IDS['a'], holder
    assert _row(man, 'b', 'a')['reported'] is True
    with man.g.at('b'):
        assert IDS['a'] in ha_vip.runtime().seen
