"""The takeover wait Make leader names (#625): the virtual IP moves with the lead once the new
leader acts, and a vote won waits by the longest lease still in the config chain. After the lease
was cut from 120 s to 20 s that is the wait of 120 s for a while, and the status says so: the line
of the Make leader form (web/src/settings_modal.js haVipLine) shows take_s where the status has
it, and works it out from lease_s where not.

MK Dec 2026 (#625)
"""
from pegaprox.core import ha_vote as hv
from _ha_lease_harness import auto  # noqa: F401  (the fixture)
from test_ha_api import ADMIN_PW
from test_ha_members import IDS, _sync, group  # noqa: F401  (the fixture)


def _line_says(st):
    """The seconds the Make leader line shows for this status."""
    if isinstance(st.get('take_s'), (int, float)):
        return round(st['take_s'])
    lease = st['lease_s'] if isinstance(st.get('lease_s'), int) else 20
    return round(1.1 * (lease + 2) + max(2, 0.05 * lease) + 5)


def test_after_a_shorter_lease_make_leader_names_the_wait_the_lead_takes(auto, seed):
    auto.form(seed, lease_s=120)
    auto.run(hv.Timings(120).hold_after_start + 1, dt=2.0)
    for n in 'bc':
        assert _sync(auto.g, auto.admin, n) == 'applied'
    r = auto.put('a', '/api/ha/mode', {'mode': 'auto', 'lease_s': 20, 'user_password': ADMIN_PW})
    assert r.status_code == 200, r.data
    auto.run(120, dt=1.0, until=lambda: all(auto.node(n).view.lease_s == 20 for n in 'abc'))
    assert {n: auto.node(n).view.lease_s for n in 'abc'} == {'a': 20, 'b': 20, 'c': 20}
    with auto.at('a') as ha:
        st = ha.lease_status()
    assert st['lease_s'] == 20
    shown = _line_says(st)

    start = auto.clock['b']
    r = auto.post('a', '/api/ha/make-leader', {'confirm': 'LEADER', 'target': IDS['b'], 'user_password': ADMIN_PW})
    assert r.status_code == 200 and r.get_json()['result'] == 'handed', r.data
    auto.run(400, dt=1.0, until=lambda: auto.leader() == 'b')
    assert auto.leader() == 'b'
    took = auto.clock['b'] - start
    assert abs(took - shown) <= 5, f'the line says about {shown} s, b acted after {took:.0f} s'
