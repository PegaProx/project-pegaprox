"""The virtual IP of an HA group on a real link (#625), in unprivileged namespaces.

tests/_ha_vip_netns_helper.py runs under `unshare -rn`: a bridge, a namespace per member
with a veth into it, the runtime of ha_vip per member as a process with a scripted lease,
and an observer on the bridge that asks every 100 ms who answers for the address. The
checks of the kernel itself (lifetimes, flags, the interface choice, the source address,
TCP to a deprecated address) run in a namespace of their own. Skipped where the host has
no unprivileged network namespaces.

The scripted lease: a round every second, 7 s of lease per round, a margin of 3 s. A
leader whose rounds stop at T therefore holds until at most T - 1 + 7 - 3, and its kernel
lets go of the address KERNEL_LATE after that, whatever its process does.

MK Dec 2026 (#625)
"""
import json
import os
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
HELPER = os.path.join(HERE, '_ha_vip_netns_helper.py')
KERNEL_LATE = 1.3
SLACK = 0.6          # the observer's 100 ms, a tick of 250 ms, a loaded machine


def _namespaces():
    if not all(shutil.which(t) for t in ('unshare', 'nsenter', 'ip')):
        return False
    try:
        return subprocess.run(['unshare', '-rn', 'true'], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


pytestmark = pytest.mark.skipif(not _namespaces(), reason='no unprivileged network namespace on this host')


@pytest.fixture(scope='module')
def lab(tmp_path_factory):
    base = tmp_path_factory.mktemp('vipnet')
    out = subprocess.run(['unshare', '-rn', sys.executable, HELPER, 'driver', str(base)], capture_output=True,
                         text=True, timeout=600)
    assert out.returncode == 0 and out.stdout.strip(), out.stderr[-4000:]
    return json.loads(out.stdout.strip().splitlines()[-1])


def _who(sc):
    """[(t, [member names that answered])] of the observer."""
    names = {mac: h for h, mac in sc['macs'].items()}
    return [(t, sorted(names.get(m, m) for m in macs)) for t, macs in sc['observed']]


def _answers(sc, host):
    return [t for t, hs in _who(sc) if host in hs]


def _scenario(lab, name):
    sc = lab['scenarios'][name]
    assert 'error' not in sc, sc
    return sc


# --- the kernel ------------------------------------------------------------------------------

def test_the_address_goes_on_as_a_deprecated_host_address(lab):
    c = lab['checks']
    assert c['added'] == {'prefixlen': 32, 'deprecated': True, 'noprefixroute': True, 'valid': 2, 'preferred': 0}
    assert c['v6_flags'] == {'nodad': True, 'tentative': False, 'prefixlen': 128}
    assert c['eexist'] is True and c['deleted'] == [True, False]


def test_the_kernel_ends_the_address_with_its_lifetime_and_a_renewal_restarts_it(lab):
    c = lab['checks']
    assert 2.0 <= c['expired_after'] <= 2.0 + KERNEL_LATE
    assert 2.0 <= c['renewed_expired_after'] <= 2.0 + KERNEL_LATE


def test_the_privilege_probe_says_yes_where_the_namespace_allows_it(lab):
    assert lab['checks']['privileges'] == {'net_admin': True, 'net_raw': True}


def test_the_privilege_probe_says_no_without_the_capabilities():
    if os.geteuid() == 0:
        pytest.skip('runs as root')
    sys.path.insert(0, os.path.dirname(HERE))
    from pegaprox.core import ha_vip_net
    p = ha_vip_net.privileges()
    assert not p['net_admin'] and not p['net_raw']


def test_what_this_host_sends_still_leaves_from_its_real_address(lab):
    src = lab['checks']['sources']
    assert src['192.0.2.250'] not in ('192.0.2.200', '') and src['192.0.2.250'].startswith('192.0.2.')
    assert src['2001:db8::250'] not in ('2001:db8::200', '') and src['2001:db8::250'].startswith('2001:db8::')


def test_tcp_to_the_deprecated_addresses_is_accepted_from_the_link(lab):
    c = lab['checks']
    assert c['tcp_errors'] == []
    assert c['tcp_accepted_from'] == ['2001:db8::250', '::ffff:192.0.2.250']


def test_the_interface_is_found_by_its_subnet(lab):
    pick = lab['checks']['interfaces']
    assert pick['192.0.2.77'] == 'eth0'
    assert pick['203.0.113.77'] == 'eth0.20'      # a VLAN
    assert pick['100.64.0.77'] == 'brm'           # a bridge
    assert pick['198.51.100.77'] in ('nic1', 'nic2')   # two NICs in one subnet: the route decides
    assert pick['named'] == 'nic2'


def test_link_down_flushes_a_dynamic_ipv6_address(lab):
    assert lab['checks']['v6_after_link_down'] is False


def test_static_and_foreign_addresses_are_told_apart(lab):
    assert lab['checks']['present'] == {'192.0.2.210': 'static', '192.0.2.211': 'foreign'}


# --- automatic mode: never two --------------------------------------------------------------------

@pytest.mark.parametrize('name', ['takeover', 'stopped', 'killed'])
def test_automatic_mode_never_has_two_answers(lab, name):
    sc = _scenario(lab, name)
    two = [(t, hs) for t, hs in _who(sc) if len(hs) > 1]
    assert not two, two[:5]
    assert _answers(sc, 'a') and _answers(sc, 'b')


def test_takeover_the_old_leader_lets_go_before_its_lease_and_the_new_one_takes_over(lab):
    sc = _scenario(lab, 'takeover')
    # a's rounds stop at 8: the last one at 7, the address goes by 7 + 7 - 3, the kernel's by 1.3 more
    assert max(_answers(sc, 'a')) <= 11 + KERNEL_LATE + SLACK
    assert min(_answers(sc, 'b')) >= 16 - 0.15
    # b probed during its takeover wait and claimed right as it may act
    assert min(_answers(sc, 'b')) <= 16 + 1.5
    audit = [a[1] for a in sc['members']['a']['audit']]
    assert audit[:2] == ['ha.vip_claimed', 'ha.vip_released']
    assert 'the lease is ending' in sc['members']['a']['audit'][1][2]


@pytest.mark.parametrize('name', ['stopped', 'killed'])
def test_a_stopped_or_killed_leader_loses_the_address_to_its_kernel(lab, name):
    sc = _scenario(lab, name)
    # stopped or killed at 5, after a round at 4 or 5 at most: gone by 5 + 7 - 3 + 1.3
    assert max(_answers(sc, 'a')) <= 9 + KERNEL_LATE + SLACK
    assert min(_answers(sc, 'b')) >= 16 - 0.15


def test_a_leader_stopped_and_resumed_after_its_lease_does_not_take_it_back(lab):
    sc = _scenario(lab, 'stopped')
    a = sc['members']['a']
    assert [x[1] for x in a['audit']].count('ha.vip_claimed') == 1


# --- manual mode ---------------------------------------------------------------------------------------

def test_manual_a_promotion_waits_until_the_old_active_lets_go(lab):
    sc = _scenario(lab, 'promote')
    two = [(t, hs) for t, hs in _who(sc) if len(hs) > 1]
    assert not two, two[:5]
    b = sc['members']['b']
    assert any(s == 'in_use' for _t, s in b['states'])
    assert max(_answers(sc, 'a')) <= 12 + SLACK
    assert min(_answers(sc, 'b')) > max(_answers(sc, 'a'))
    assert 'no longer the active instance' in sc['members']['a']['audit'][-1][2]


def test_manual_two_actives_that_meet_again_both_say_so_and_neither_fights(lab):
    sc = _scenario(lab, 'split')
    # the documented limit: two actives made by hand that could not see each other both hold it
    assert any(hs == ['a', 'b'] for _t, hs in _who(sc))
    for h in ('a', 'b'):
        m = sc['members'][h]
        conflict_at = next(t for t, s in m['states'] if s == 'conflict')
        assert m['states'][-1][1] == 'conflict'
        assert not [t for t in m['announced'] if t > conflict_at], m['announced']
        assert m['sent'] == ['ha_vip_conflict'] and m['looks'] >= 1
        # found by the self-probe before the next announcement, once the parts met at 6
        assert conflict_at <= 6 + 10 + 3.5 + 3 + SLACK


def test_the_link_of_the_holder_goes_down_and_comes_back(lab):
    sc = _scenario(lab, 'link')
    a = _answers(sc, 'a')
    assert [t for t in a if t < 6] and [t for t in a if t > 11]
    assert not [t for t in a if 6.3 < t < 11]
    audit = [x[1] for x in sc['members']['a']['audit']]
    assert audit[:3] == ['ha.vip_claimed', 'ha.vip_released', 'ha.vip_claimed']


def test_an_address_another_host_has_is_never_taken(lab):
    sc = _scenario(lab, 'foreign')
    a = sc['members']['a']
    assert not _answers(sc, 'a') and _answers(sc, 'c')
    assert a['states'][-1][1] == 'in_use' and a['in_use'] == [sc['macs']['c']]
    assert 'ha.vip_claimed' not in [x[1] for x in a['audit']] and a['announced'] == []
