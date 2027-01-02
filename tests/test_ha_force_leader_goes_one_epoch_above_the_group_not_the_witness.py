"""Force leader takes the lead one epoch above every epoch it sees (#625, design 7.3).
Those were the epochs every answer of its status call named, the witness's among them, and
the witness holds no data and backs that number with nothing. Whoever held the witness
answered 2^31-2, and the admin's own Force leader moved the group to the last epoch there
is: no election after it ever got a higher term. Answering 2^31-1 got Force leader refused
for good ("the highest epoch there is").

Now the witness's epoch counts only up to FORCE_WITNESS_AHEAD above the epochs this
member holds. An honest witness is ahead of it by the elections it missed, a few, and the
forced epoch still goes past that; what a data member names counts in full, as before.

a, b, c, d and the witness are five votes. a, c and d are gone, b and the witness are two
of them: no majority, so Force leader is offered on b with the witness answering.
"""
import pytest

from pegaprox import witness as wm
from pegaprox.core import ha_vote as hv
from _ha_lease_harness import T, auto  # noqa: F401  (the fixture)
from test_ha_api import ADMIN_PW
from test_ha_members import IDS, _sync, group  # noqa: F401  (the fixture)
from test_ha_witness_group import _pair, host  # noqa: F401  (the fixture)


def _lost_majority_with_the_witness(auto, host, seed):  # noqa: F811
    auto.pair(seed, 'bcd')
    _pair(auto, host)
    for n in 'bcd':
        assert _sync(auto.g, auto.admin, n) == 'applied'
    r = auto.switch_on()
    assert r.status_code == 200, r.data
    auto.past_the_hold()
    assert auto.leader() == 'a' and host.node.view.mode == hv.MODE_AUTO
    for n in 'acd':
        auto.crash(n)
    auto.members = 'b'
    auto.advance(T.P + T.L / 2 + 1)
    r = auto.post('b', '/api/ha/make-leader', {'confirm': 'LEADER', 'user_password': ADMIN_PW})
    assert r.status_code == 409 and 'no majority' in r.get_json()['error'], r.data


def _witness_names(host, monkeypatch, epoch):  # noqa: F811
    """The witness answers the status call with `epoch`, and everything else as it is."""
    real = host.w.handle

    def handle(method, path, headers, raw, remote=None):
        status, payload = real(method, path, headers, raw, remote=remote)
        if path == wm.STATUS_PATH and status == 200 and isinstance(payload, dict):
            payload = dict(payload, epoch=epoch)
        return status, payload
    monkeypatch.setattr(host.w, 'handle', handle)


def _held(st):
    lease = st['lease']
    return max([st.get('epoch') or 0, lease.get('epoch') or 0, lease['cfg']['id'][0],
                (lease.get('led') or {}).get('epoch') or 0]
               + [m.get('epoch_seen') or 0 for m in st['members'].values()])


def _force(auto):
    return auto.post('b', '/api/ha/force-leader', {
        'confirm': 'FORCE LEADER', 'user_password': ADMIN_PW, 'reason': 'site A burned down',
        'cut_out': [IDS['a'], IDS['c'], IDS['d']]})


@pytest.mark.parametrize('named', [hv.EPOCH_MAX - 1, hv.EPOCH_MAX])
def test_an_epoch_the_witness_makes_up_spends_no_epochs(auto, host, seed, monkeypatch, named):  # noqa: F811
    _lost_majority_with_the_witness(auto, host, seed)
    _witness_names(host, monkeypatch, named)
    held = _held(auto.state('b'))
    with auto.at('b') as ha:
        view = ha.force_leader_view(probe=True)
    # the witness answers, and still no majority does
    assert view['offered'] is True and view['case'] == 'auto', view
    assert [c['instance_id'] for c in view['cut_out']] == sorted([IDS['a'], IDS['c'], IDS['d']])

    r = _force(auto)

    assert r.status_code == 200, r.data
    epoch = r.get_json()['epoch']
    assert epoch == held + 1 and epoch < hv.EPOCH_MAX
    st = auto.state('b')
    assert st['role'] == 'active' and st['epoch'] == epoch and st['lease']['cfg']['id'][0] == epoch


def test_an_honest_witness_ahead_of_the_member_still_lifts_the_epoch(auto, host, seed, monkeypatch):  # noqa: F811
    """The witness voted in elections b missed: the forced epoch goes past them."""
    _lost_majority_with_the_witness(auto, host, seed)
    held = _held(auto.state('b'))
    _witness_names(host, monkeypatch, held + 5)

    r = _force(auto)

    assert r.status_code == 200, r.data
    assert r.get_json()['epoch'] == held + 6


def test_the_bound_is_counted_from_what_the_member_holds(auto, host, seed, monkeypatch):  # noqa: F811
    _lost_majority_with_the_witness(auto, host, seed)
    with auto.at('b') as ha:
        held = _held(auto.state('b'))
        _witness_names(host, monkeypatch, held + ha.FORCE_WITNESS_AHEAD)
        assert held + ha.FORCE_WITNESS_AHEAD in ha.force_leader_view(probe=True)['epochs']
        _witness_names(host, monkeypatch, held + ha.FORCE_WITNESS_AHEAD + 1)
        assert ha.force_leader_view(probe=True)['epochs'] == []
