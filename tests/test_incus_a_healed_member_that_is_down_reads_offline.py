"""A member Incus healed while it is still down reads as offline (#542, phase 3b).

Once Incus heals a member that stays down, its member list says Evacuated ("Unavailable due to
maintenance") instead of Offline, and asking for its state is a 503 "Cluster member "incus-3" is
offline" (both seen on Incus 7.0.2). PegaProx took a member for online when the list did not say
Offline and it had a state of it younger than STATE_MAX_AGE: the state from before the member went
down, kept while the list said Offline and nobody asked. So the healing status called the healed
member online for up to two minutes (about 25 s of a heal on Incus 7.0.2). Now a member the list
shows Offline keeps no state, and neither does one Incus answers is offline; such a member is
offline until its state comes again.

Against the protocol fake (tests/_incus_fake.py), with its clock. MK Dec 2026
"""
import pytest

from _incus_balance_env import Clock
from _incus_env import lab_fake, manager_from_db, store, trusted_identity

CID = 'inc0heal2'


@pytest.fixture
def fake():
    f = lab_fake(incus3='Online').start()
    f.clock = Clock()
    yield f
    f.settle()
    f.stop()


@pytest.fixture
def mgr(db, fake):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    m._mono = fake.clock
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    yield m
    m.stop()


def _node(mgr, name='incus-3'):
    return (mgr.get_node_status() or {}).get(name) or {}


def test_a_member_healed_while_it_is_down_is_offline_well_before_its_state_ages_out(mgr, fake):
    fake.server_config['cluster.healing_threshold'] = '30'
    assert _node(mgr)['status'] == 'online'
    fake.member_down('incus-3')
    fake.clock.advance(10)
    assert mgr.refresh_cache(force=True)
    assert _node(mgr)['status'] == 'offline'
    # the healing of Incus: the list says Evacuated from now on, the member is still down
    fake.clock.advance(fake.heal_every)
    fake.tick()
    fake.clock.advance(1)
    fake.tick()
    assert fake.members['incus-3']['status'] == 'Evacuated'
    assert mgr.refresh_cache(force=True)
    node = _node(mgr)
    # well inside STATE_MAX_AGE (120 s) of the last state read before it went down
    assert (node['status'], node['incus_status'], node['offline']) == ('offline', 'Evacuated', True), node
    mgr._ha_forget()
    got = mgr.get_ha_status()
    assert got['nodes']['incus-3']['status'] == 'offline', got['nodes']
    # back: its state comes again, and it is online (Evacuated until a restore)
    fake.member_up('incus-3', rebooted=False)
    assert mgr.refresh_cache(force=True)
    assert (_node(mgr)['status'], _node(mgr)['incus_status']) == ('online', 'Evacuated')


def test_incus_saying_a_member_is_offline_drops_what_was_kept_of_it(mgr, fake):
    """The list did not say Offline in between (PegaProx saw the member go straight to Evacuated,
    after a restart of PegaProx, or its member list read failed meanwhile): the 503 of its state
    is enough."""
    assert _node(mgr)['status'] == 'online'
    with fake.lock:
        m = fake.members['incus-3']
        m['_was'], m['status'], m['_down_at'] = m['status'], 'Evacuated', fake.now()
        m['message'] = 'Unavailable due to maintenance'
    fake.clock.advance(31)
    assert mgr.refresh_cache(force=True)
    node = _node(mgr)
    assert (node['status'], node['incus_status']) == ('offline', 'Evacuated'), node
