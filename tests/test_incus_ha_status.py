"""The healing of an Incus cluster (core/incus_ha.py) and its routes, on the fake seeded as
the lab: the status reads cluster.healing_threshold and cluster.offline_threshold of GET
/1.0, the remote pools of the cache and the guests whose root disk is on one of them (one
volume list per remote pool and guest type, no call per guest), and the members Incus
heals right now. Not read is an error, never the {} of "nothing set". The threshold goes
out as a PATCH /1.0 with the ETag of the read right before it, for an admin only; it is
refused without a remote pool unless accept_local, read again after a 412, and a lost
answer is read back, never sent twice. A Proxmox VE cluster answers its HA status as before.

A heal on local pools takes a member from Evacuating to Evacuated in one pass and moves no
guest, and its operation is listed while it runs plus 5 s: nothing is in progress, and healed
names the member until it is restored, from the cluster-member-healed event or, without the
event stream, from a heal operation seen in the list while the member was down.

MK Dec 2026 (#542)
"""
import json

import pytest

import pegaprox.globals as ppglobals
from _incus_balance_env import Clock, stateful_vm
from _incus_env import lab_fake, manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.core import incus_events as ev
from pegaprox.core import incus_ha as iha
from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config
from pegaprox.core.incus_client import IncusError
from pegaprox.core.manager import UnreadDict
from test_ha_api import _admin

CID = 'inc0heal1'
ADMIN = pol.Caller(pol.ADMIN, 'root', CID)
USER = pol.Caller(pol.USER, 'alice', CID)
ENDPOINTS = {'clusters.get_ha_status', 'clusters.get_ha_status_detailed', 'nodes.get_pool_ha_api',
             'incus_cluster.set_healing'}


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


def _ceph(fake, mgr, *names):
    """A remote pool and VMs on it (incus-1, incus-3) besides the lab's guests on local."""
    fake.add_pool('ceph', driver='ceph')
    for i, name in enumerate(names):
        inst = stateful_vm(fake, name, location=('incus-1', 'incus-3')[i % 2], cpu=0.1)
        inst['devices']['root'] = {'type': 'disk', 'path': '/', 'pool': 'ceph'}
    assert mgr.refresh_cache(force=True)
    return {r['name']: r['vmid'] for r in mgr.get_vm_resources()}


def _writes(fake):
    return [(c.method, c.path, c.headers.get('If-Match'), c.json) for c in fake.calls if c.method != 'GET']


# -- the status --------------------------------------------------------------------------------

def test_the_status_of_a_cluster_that_heals_nothing(mgr):
    got = mgr.get_ha_status()
    assert not getattr(got, 'unavailable', False)
    assert (got['enabled'], got['healing_threshold'], got['effective_threshold'], got['offline_threshold']) == \
        (False, 0, 0, 20)
    assert got['remote_pools'] == [] and got['protected_vms'] == [] and got['protected_error'] is None
    assert got['clustered'] is True and got['recovery_in_progress'] == [] and got['healing_operation'] is False
    assert set(got['nodes']) == {'incus-1', 'incus-2', 'incus-3'}
    assert got['nodes']['incus-2'] == {'status': 'online', 'incus_status': 'Online', 'message': 'Fully operational',
                                       'guests': 2, 'protected': 0}
    assert got['rebalance'] == {'interval': 0, 'threshold': 20, 'batch': 1, 'cooldown': '6H', 'active': False,
                                'threshold_set': False}
    assert got['warnings'] == []


def test_healing_on_with_a_remote_pool_names_the_guests_it_brings_back(mgr, fake):
    ids = _ceph(fake, mgr, 'db1', 'db2')
    fake.server_config.update({'cluster.healing_threshold': '120', 'cluster.offline_threshold': '30'})
    mgr._ha_forget()
    got = mgr.get_ha_status()
    assert (got['enabled'], got['healing_threshold'], got['effective_threshold'], got['offline_threshold']) == \
        (True, 120, 120, 30)
    assert got['remote_pools'] == ['ceph'] and got['warnings'] == []
    assert [(r['vmid'], r['name'], r['node'], r['pool'], r['type']) for r in got['protected_vms']] == \
        [(ids['db1'], 'db1', 'incus-1', 'ceph', 'qemu'), (ids['db2'], 'db2', 'incus-3', 'ceph', 'qemu')]
    assert got['nodes']['incus-1']['protected'] == 1 and got['nodes']['incus-2']['protected'] == 0


def test_healing_without_a_remote_pool_is_said(mgr, fake):
    fake.server_config['cluster.healing_threshold'] = '5'
    mgr._ha_forget()
    got = mgr.get_ha_status()
    assert got['enabled'] and got['effective_threshold'] == 20, got
    assert any('No storage pool of this cluster is remote' in w for w in got['warnings'])
    assert any('offline_threshold (20 s)' in w for w in got['warnings'])


def test_the_members_incus_heals_now(mgr, fake):
    _ceph(fake, mgr, 'db1', 'db2')
    fake.server_config['cluster.healing_threshold'] = '30'
    fake.member_down('incus-3')
    fake.plan_heal(hold=True)
    fake.clock.advance(fake.heal_every + 61)
    fake.tick()
    assert fake.members['incus-3']['status'] == 'Evacuating' and fake.heals
    assert mgr.refresh_cache(force=True)
    mgr._ha_forget()
    got = mgr.get_ha_status()
    assert got['recovery_in_progress'] == ['incus-3'] and got['healing_operation'] is True, got
    assert got['nodes']['incus-3']['status'] == 'offline'
    # an evacuation of an admin is no recovery: the member answers
    fake.member_up('incus-3', rebooted=False)
    for op in [o for o in fake.operations.values() if o.description == iha.HEAL_OP]:
        fake.finish_operation(op.id, outcome='failure', err='planned')
    fake.members['incus-1']['status'] = 'Evacuating'
    assert mgr.refresh_cache(force=True)
    assert mgr.get_ha_status()['recovery_in_progress'] == []


def _stream(mgr, fake):
    """What the event stream does with each message the fake sent (incus_events._events_read)."""
    for raw in [json.dumps(e) for e in fake.event_log]:
        event = ev.parse_event(raw)
        if event is not None:
            mgr._event_steps(event)


def _heal_done(fake, member='incus-3', hold=False):
    """A heal of `member` on the lab's dir pool, Incus' answer of R3 (h): Evacuated, nothing moved."""
    fake.server_config['cluster.healing_threshold'] = '30'
    fake.member_down(member)
    if hold:
        fake.plan_heal(hold=True)
    fake.clock.advance(fake.heal_every + 61)
    fake.tick()
    if not hold:
        assert fake.settle()
        assert fake.members[member]['status'] == 'Evacuated' and fake.heals


def _op_gone(fake):
    """The heal operation is listed 5 s after it ended, then it is gone."""
    fake.clock.advance(fake.op_linger + 1)
    fake.tick()
    assert not any(o.description == iha.HEAL_OP for o in fake.operations.values())


def test_a_heal_on_a_local_pool_is_said_once_it_is_done(mgr, fake):
    """(a) The event names the member: healed, and nothing in progress."""
    _heal_done(fake)
    _op_gone(fake)
    _stream(mgr, fake)
    assert mgr.refresh_cache(force=True)
    mgr._ha_forget()
    got = mgr.get_ha_status()
    assert got['healed'] == ['incus-3'] and got['recovery_in_progress'] == [], got
    assert got['healing_operation'] is False and got['nodes']['incus-3']['healed'] is True
    assert got['nodes']['incus-3']['incus_status'] == 'Evacuated' and 'healed' not in got['nodes']['incus-2']


def test_without_the_stream_a_heal_seen_in_the_list_names_the_member(mgr, fake):
    """(b) No event read: the heal operation in the list while the member was down."""
    _heal_done(fake, hold=True)
    assert mgr.refresh_cache(force=True)
    mgr._ha_forget()
    got = mgr.get_ha_status()
    assert got['recovery_in_progress'] == ['incus-3'] and got['healed'] == [], got
    for op in [o for o in fake.operations.values() if o.description == iha.HEAL_OP]:
        fake.finish_operation(op.id)
    assert fake.members['incus-3']['status'] == 'Evacuated'
    _op_gone(fake)
    assert mgr.refresh_cache(force=True)
    got = mgr.get_ha_status()
    assert got['healed'] == ['incus-3'] and got['recovery_in_progress'] == [], got
    # remembered while it waits for its restore, past the time a heal operation counts
    fake.clock.advance(iha.HEAL_SEEN_KEEP + 1)
    assert mgr.refresh_cache(force=True)
    assert mgr.get_ha_status()['healed'] == ['incus-3']


def test_an_admin_evacuation_of_a_member_that_goes_down_is_no_heal(mgr, fake):
    """(c) Evacuated by an admin, then down: Incus heals nothing and says Evacuated (the
    maintenance state wins over the heartbeat, internal/server/db/node.go)."""
    fake.server_config['cluster.healing_threshold'] = '30'
    fake.members['incus-3']['status'] = 'Evacuated'
    fake.member_down('incus-3')
    fake.members['incus-3']['status'] = 'Evacuated'
    fake.clock.advance(fake.heal_every + 61)
    fake.tick()
    assert fake.heals == []
    assert mgr.refresh_cache(force=True)
    _stream(mgr, fake)
    mgr._ha_forget()
    got = mgr.get_ha_status()
    assert got['nodes']['incus-3']['status'] == 'offline' and got['nodes']['incus-3']['incus_status'] == 'Evacuated'
    assert got['healed'] == [] and got['recovery_in_progress'] == [], got


def test_a_heal_seen_long_ago_names_no_member_that_goes_down_later(mgr, fake):
    """The heal operation of the list counts HEAL_SEEN_KEEP seconds: a member an admin
    evacuated that goes down after that is no heal, the one healed before stays said."""
    _heal_done(fake, hold=True)
    assert mgr.refresh_cache(force=True)
    for op in [o for o in fake.operations.values() if o.description == iha.HEAL_OP]:
        fake.finish_operation(op.id)
    _op_gone(fake)
    assert mgr.refresh_cache(force=True)
    assert mgr.get_ha_status()['healed'] == ['incus-3']
    fake.clock.advance(iha.HEAL_SEEN_KEEP + 1)
    fake.members['incus-2']['status'] = 'Evacuated'
    fake.member_down('incus-2', pingable=True)
    fake.members['incus-2']['status'] = 'Evacuated'
    assert mgr.refresh_cache(force=True)
    got = mgr.get_ha_status()
    assert got['nodes']['incus-2']['status'] == 'offline' and got['healed'] == ['incus-3'], got


def test_a_restore_ends_it(mgr, fake):
    """(d) Back and still Evacuated it is said; restored it is gone, and an admin evacuation
    after that is no heal."""
    _heal_done(fake)
    _op_gone(fake)
    _stream(mgr, fake)
    fake.member_up('incus-3')
    assert fake.members['incus-3']['status'] == 'Evacuated'
    assert mgr.refresh_cache(force=True)
    mgr._ha_forget()
    got = mgr.get_ha_status()
    assert got['healed'] == ['incus-3'] and got['nodes']['incus-3']['status'] == 'online', got
    fake.members['incus-3']['status'] = 'Online'           # incus cluster restore incus-3
    fake.clock.advance(1)
    assert mgr.refresh_cache(force=True)
    assert mgr.get_ha_status()['healed'] == [] and mgr._ha_healed == {}
    fake.members['incus-3']['status'] = 'Evacuated'
    fake.clock.advance(1)
    assert mgr.refresh_cache(force=True)
    assert mgr.get_ha_status()['healed'] == []


def test_an_event_that_came_before_the_member_list_is_kept_for_it(mgr, fake):
    """The event is read before the member list says Evacuated: the name waits for the list."""
    _heal_done(fake)
    _op_gone(fake)
    assert mgr._cache['members'] and {m['name']: m['status'] for m in mgr._cache['members']}['incus-3'] == 'Online'
    fake.clock.advance(1)
    _stream(mgr, fake)
    mgr._ha_forget()
    assert mgr.get_ha_status()['healed'] == [] and 'incus-3' in mgr._ha_healed
    assert mgr.refresh_cache(force=True)
    assert mgr.get_ha_status()['healed'] == ['incus-3']


@pytest.mark.parametrize('action, source, member', [
    ('cluster-member-healed', '/1.0/cluster/members/incus-3', 'incus-3'),
    # Incus renames a member to at most 64 characters (validate.IsAPIName)
    ('cluster-member-healed', '/1.0/cluster/members/' + 'm' * 64, 'm' * 64),
    ('cluster-member-healed', '/1.0/instances/x', ''),
    ('cluster-member-healed', '/1.0/cluster/members/../x', ''),
    ('cluster-member-healed', '/1.0/cluster/members/..', ''),
    ('cluster-member-healed', '/1.0/cluster/members/a%2Fb', ''),
    ('cluster-member-healed', '/1.0/cluster/members/incus-3/state', ''),
    ('cluster-member-healed', '/1.0/cluster/members/' + 'm' * 254, ''),
    ('cluster-member-healed', None, ''),
    ('instance-created', '/1.0/cluster/members/incus-3', ''),
])
def test_an_event_keeps_only_a_member_name(action, source, member):
    """(e)"""
    got = ev.parse_event(json.dumps({'type': 'lifecycle', 'metadata': {'action': action, 'source': source}}))
    assert got.member == member and got.action == action


def test_an_event_without_a_member_names_nobody_and_the_names_are_capped(mgr):
    mgr._event_steps(ev.parse_event(json.dumps({'type': 'lifecycle', 'metadata': {
        'action': 'cluster-member-healed', 'source': '/1.0/cluster/members/../x'}})))
    assert mgr._ha_healed == {}
    for i in range(iha.HEALED_MAX + 40):
        mgr._event_steps(ev.Event('lifecycle', action='cluster-member-healed', member=f'm{i}'))
    assert len(mgr._ha_healed) == iha.HEALED_MAX and 'm0' in mgr._ha_healed


def test_the_guests_are_read_without_a_call_per_guest_and_once_in_the_ttl(mgr, fake):
    _ceph(fake, mgr, *[f'db{i}' for i in range(8)])
    mgr._ha_forget()
    fake.clear_calls()
    assert len(mgr.get_ha_status()['protected_vms']) == 8
    paths = sorted(c.path for c in fake.calls)
    assert paths == ['/1.0', '/1.0/storage-pools/ceph/volumes/container',
                     '/1.0/storage-pools/ceph/volumes/virtual-machine'], paths
    fake.clear_calls()
    mgr.get_ha_status()
    assert fake.calls == []
    fake.clock.advance(iha.PROTECTED_TTL + 1)
    assert mgr.refresh_cache(force=True)
    fake.clear_calls()
    mgr.get_ha_status()
    assert len(fake.calls) == 3
    # a guest list that went stale reads no volumes: what it would count is not known
    fake.clock.advance(iha.PROTECTED_TTL + 1)
    fake.clear_calls()
    got = mgr.get_ha_status()
    assert got['protected_vms'] is None and got['protected_error'] and got['nodes']['incus-1']['guests'] is None
    assert [c.path for c in fake.calls] == ['/1.0']


def test_a_volume_list_that_failed_is_no_empty_list(mgr, fake, monkeypatch):
    _ceph(fake, mgr, 'db1')
    mgr._ha_forget()

    def broken(*a, **kw):
        raise IncusError('Storage pool is unavailable on this server', status=503)
    monkeypatch.setattr(mgr, '_st_volumes', broken)
    got = mgr.get_ha_status()
    assert got['protected_vms'] is None and 'unavailable' in got['protected_error']
    assert got['nodes']['incus-1']['protected'] is None


def test_not_read_is_an_unread_dict(mgr, fake, monkeypatch):
    mgr._step_ok.pop('storage')
    got = mgr.get_ha_status()
    assert isinstance(got, UnreadDict) and 'storage pools' in got.text
    mgr._step_ok['storage'] = mgr._mono()
    mgr._step_ok.pop('members')
    assert isinstance(mgr.get_ha_status(), UnreadDict)
    mgr.refresh_cache(force=True)
    fake.fail('/1.0', exact=True, method='GET', status=500)
    mgr._ha_forget()
    got = mgr.get_ha_status()
    assert isinstance(got, UnreadDict) and 'GET /1.0 failed' in got.text
    mgr.disconnect()
    got = mgr.get_ha_status()
    assert isinstance(got, UnreadDict) and got.offline


def test_a_certificate_incus_shows_no_cluster_settings(db, fake):
    """Restricted in Incus while PegaProx took it for a full one: no config and no ETag in
    GET /1.0, which is no "nothing is set"."""
    ident = trusted_identity(fake, restricted=True, projects=['default'])
    ident['restricted'] = False
    store(db, CID, fake, ident)
    m = manager_from_db(db, CID)
    try:
        assert m.connect(), m.connection_error
        assert m.refresh_cache(force=True)
        got = m.get_ha_status()
        assert isinstance(got, UnreadDict), got
        assert (got.status, got.code) == (409, 'INCUS_RESTRICTED'), got.text
        assert m.set_healing({'healing_threshold': 0}, caller=ADMIN)['code'] == 'INCUS_RESTRICTED'
        assert _writes(fake) == []
    finally:
        m.stop()


# -- the threshold -------------------------------------------------------------------------------

def test_the_threshold_goes_out_as_a_patch_with_the_etag_of_the_read_before(mgr, fake):
    _ceph(fake, mgr, 'db1')
    fake.clear_calls()
    tag = fake.server_etag()
    got = mgr.set_healing({'healing_threshold': 90}, caller=ADMIN)
    assert got['success'] and (got['healing_threshold'], got['previous'], got['changed']) == (90, 0, True), got
    assert _writes(fake) == [('PATCH', '/1.0', f'"{tag}"', {'config': {'cluster.healing_threshold': '90'}})]
    assert fake.server_value('cluster.healing_threshold') == '90'
    # the other keys and the member's address stay as they were
    assert fake.server_config == {'cluster.healing_threshold': '90'}
    assert got['local_only'] is False and mgr.get_ha_status()['healing_threshold'] == 90
    # the same again writes nothing
    fake.clear_calls()
    again = mgr.set_healing({'healing_threshold': 90}, caller=ADMIN)
    assert again['success'] and again['changed'] is False and _writes(fake) == []
    # 0 switches it off, and needs no remote pool
    fake.pools.pop('ceph')
    assert mgr.refresh_cache(force=True)
    off = mgr.set_healing({'healing_threshold': 0}, caller=ADMIN)
    assert off['success'] and off['healing_threshold'] == 0 and fake.server_value('cluster.healing_threshold') == '0'


def test_a_threshold_below_the_offline_threshold_is_said(mgr, fake):
    _ceph(fake, mgr, 'db1')
    got = mgr.set_healing({'healing_threshold': 5}, caller=ADMIN)
    assert got['effective_threshold'] == 20 and any('offline_threshold (20 s)' in w for w in got['warnings']), got


def test_no_remote_pool_is_refused_unless_accept_local(mgr, fake):
    got = mgr.set_healing({'healing_threshold': 60}, caller=ADMIN)
    assert (got['http_status'], got['code']) == (409, 'INCUS_NO_REMOTE_POOL'), got
    assert _writes(fake) == []
    got = mgr.set_healing({'healing_threshold': 60, 'accept_local': True}, caller=ADMIN)
    assert got['success'] and got['local_only'] is True and any('none of its' in w for w in got['warnings']), got
    assert fake.server_value('cluster.healing_threshold') == '60'


def test_pools_not_read_are_no_none(mgr, fake):
    mgr._step_ok.pop('storage')
    got = mgr.set_healing({'healing_threshold': 60, 'accept_local': True}, caller=ADMIN)
    assert (got['http_status'], got['code']) == (503, 'INCUS_UNREAD') and _writes(fake) == []


def test_changed_meanwhile_is_read_again_and_twice_is_a_409(mgr, fake, monkeypatch):
    _ceph(fake, mgr, 'db1')
    client = mgr._client
    real = client.patch
    sent, change = [], {'times': 1}

    def someone_else_first(*a, **kw):
        # another admin sets a key between our read and our write
        sent.append(kw.get('etag'))
        if change['times']:
            change['times'] -= 1
            fake.server_config['cluster.offline_threshold'] = str(30 + len(sent))
        return real(*a, **kw)
    monkeypatch.setattr(client, 'patch', someone_else_first)
    # once: read again and sent with the new ETag
    got = mgr.set_healing({'healing_threshold': 45}, caller=ADMIN)
    assert got['success'] and len(sent) == 2 and sent[0] != sent[1], (got, sent)
    assert fake.server_value('cluster.healing_threshold') == '45'
    assert fake.server_value('cluster.offline_threshold') == '31', 'the other admin keeps what they set'
    # twice: a 409, nothing more sent
    change['times'] = 5
    fake.clear_calls()
    got = mgr.set_healing({'healing_threshold': 50}, caller=ADMIN)
    assert (got['http_status'], got['code']) == (409, 'INCUS_CHANGED'), got
    assert [w[0] for w in _writes(fake)] == ['PATCH', 'PATCH']
    assert fake.server_value('cluster.healing_threshold') == '45'


@pytest.mark.parametrize('landed', [True, False])
def test_a_lost_answer_is_read_back_and_never_sent_again(mgr, fake, monkeypatch, landed):
    _ceph(fake, mgr, 'db1')
    client = mgr._client
    real = client.patch

    def lost(*a, **kw):
        if landed:
            real(*a, **kw)
        raise IncusError('Incus at the member did not answer in time (PATCH /1.0)', code='INCUS_TIMEOUT')
    monkeypatch.setattr(client, 'patch', lost)
    fake.clear_calls()
    got = mgr.set_healing({'healing_threshold': 75}, caller=ADMIN)
    assert len(_writes(fake)) == (1 if landed else 0)
    if landed:
        assert got['success'] and got['changed'] and got['healing_threshold'] == 75, got
    else:
        assert (got['success'], got.get('code'), got.get('http_status')) == (False, 'INCUS_LOST', 502), got
        assert fake.server_value('cluster.healing_threshold') == '0'


def test_a_lost_answer_says_the_offline_threshold_of_the_read_back(mgr, fake, monkeypatch):
    """The PATCH landed and its answer was lost; meanwhile another admin raised the offline
    threshold. The answer says the delay of the config it read back, not of the read before."""
    _ceph(fake, mgr, 'db1')
    client = mgr._client
    real = client.patch

    def lost(*a, **kw):
        real(*a, **kw)
        fake.server_config['cluster.offline_threshold'] = '120'
        raise IncusError('Incus at the member did not answer in time (PATCH /1.0)', code='INCUS_TIMEOUT')
    monkeypatch.setattr(client, 'patch', lost)
    got = mgr.set_healing({'healing_threshold': 30}, caller=ADMIN)
    assert got['success'] and got['effective_threshold'] == 120, got
    assert any('offline_threshold (120 s)' in w for w in got['warnings']), got


def test_a_status_read_a_threshold_write_overtook_is_not_kept(mgr, fake, monkeypatch):
    """A status read sends GET /1.0, and before its answer is in, a write sets the threshold
    and drops the cache. The read's own answer is of before; the next status read within
    SERVER_TTL says the new threshold."""
    _ceph(fake, mgr, 'db1')
    mgr._ha_forget()
    client = mgr._client
    real = client.get_etag
    held = {'once': True}

    def overtaken(path, *a, **kw):
        got = real(path, *a, **kw)
        if held['once'] and path == '/1.0':
            held['once'] = False
            # the write runs while this answer is on its way
            assert mgr.set_healing({'healing_threshold': 600}, caller=ADMIN)['success']
        return got
    monkeypatch.setattr(client, 'get_etag', overtaken)
    first = mgr.get_ha_status()
    assert first['healing_threshold'] == 0 and not held['once'], first
    assert fake.server_value('cluster.healing_threshold') == '600'
    assert mgr.get_ha_status()['healing_threshold'] == 600


def test_healing_on_asks_the_pools_of_now_not_the_last_read(mgr, fake, monkeypatch):
    """The last remote pool is gone after the last read of the pools: switching healing on
    reads them again, and without a remote pool it wants accept_local. When that read fails
    nothing is sent; switching healing off needs no pool read."""
    _ceph(fake, mgr, 'db1', 'db2')
    for name in ('db1', 'db2'):
        fake.instance(name)['devices']['root']['pool'] = 'default'
    fake.pools.pop('ceph')
    assert mgr._ha_remote_pools() == ['ceph'], 'the cache still has it'
    fake.clear_calls()
    got = mgr.set_healing({'healing_threshold': 60}, caller=ADMIN)
    assert (got.get('http_status'), got.get('code')) == (409, 'INCUS_NO_REMOTE_POOL'), got
    assert _writes(fake) == []
    # the refresh of the pools fails from now on: the read before that is no proof of a remote pool
    fake.add_pool('ceph', driver='ceph')
    assert mgr.refresh_now('storage') and mgr._ha_remote_pools() == ['ceph']
    fake.pools.pop('ceph')

    def broken(client):
        raise IncusError('Incus at the member did not answer in time (GET /1.0/storage-pools)', code='INCUS_TIMEOUT')
    monkeypatch.setattr(mgr, '_refresh_storage', broken)
    got = mgr.set_healing({'healing_threshold': 60}, caller=ADMIN)
    assert (got.get('http_status'), got.get('code')) == (503, 'INCUS_UNREAD'), got
    assert _writes(fake) == [] and fake.server_value('cluster.healing_threshold') == '0'
    off = mgr.set_healing({'healing_threshold': 0}, caller=ADMIN)
    assert off['success'] and off['changed'] is False, off


@pytest.mark.parametrize('settings,code', [
    ({'healing_threshold': True}, 'INCUS_BAD_REQUEST'), ({'healing_threshold': -1}, 'INCUS_BAD_REQUEST'),
    ({'healing_threshold': iha.HEALING_MAX + 1}, 'INCUS_BAD_REQUEST'), ({'healing_threshold': '60'}, 'INCUS_BAD_REQUEST'),
    ({}, 'INCUS_BAD_REQUEST'), ({'healing_threshold': 60, 'accept_local': 'yes'}, 'INCUS_BAD_REQUEST'),
    ({'healing_threshold': 60, 'cluster.offline_threshold': 11}, 'INCUS_BAD_REQUEST'), ([], 'INCUS_BAD_REQUEST'),
])
def test_a_bad_setting_is_refused_before_anything_is_read(mgr, fake, settings, code):
    fake.clear_calls()
    got = mgr.set_healing(settings, caller=ADMIN)
    assert (got['http_status'], got['code']) == (400, code), got
    assert fake.calls == []


def test_only_an_admin_sets_it_and_no_caller_is_a_403(mgr, fake):
    fake.clear_calls()
    assert mgr.set_healing({'healing_threshold': 60}, caller=None)['code'] == pol.NO_CALLER
    got = mgr.set_healing({'healing_threshold': 60}, caller=USER)
    assert (got['http_status'], got['code']) == (403, pol.ADMIN_ONLY)
    assert mgr.set_healing({'healing_threshold': 60},
                           caller=pol.Caller(pol.ADMIN, 'root', 'other-cluster'))['code'] == pol.NO_CALLER
    assert fake.calls == []


def test_a_standalone_server_does_not_heal(db):
    f = IncusFake(clustered=False).start()
    try:
        store(db, CID, f, trusted_identity(f))
        m = manager_from_db(db, CID)
        assert m.connect(), m.connection_error
        assert m.refresh_cache(force=True)
        got = m.get_ha_status()
        assert got['clustered'] is False and got['enabled'] is False and got['warnings'], got
        assert m.set_healing({'healing_threshold': 60}, caller=ADMIN)['code'] == 'INCUS_NOT_CLUSTERED'
        m.stop()
    finally:
        f.stop()


# -- the routes --------------------------------------------------------------------------------

@pytest.fixture
def served(api, seed, db, fake, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ENDPOINTS)
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    m._mono = fake.clock
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    api.set_manager(CID, m)
    save_config()
    yield api, m
    stop_incus_managers(ppglobals.cluster_managers)


def test_the_ha_routes_answer_the_healing_status_and_which_one_serves_ha(served, seed, fake):
    api, m = served
    adapter = api.app.url_map.bind('localhost')
    endpoint, _args = adapter.match(f'/api/clusters/{CID}/ha', method='GET')
    assert endpoint in ENDPOINTS, endpoint
    admin = _admin(api, seed)
    for path in ('/ha', '/ha/status'):
        r = admin.get(f'/api/clusters/{CID}{path}')
        body = r.get_json()
        assert r.status_code == 200 and body['healing_threshold'] == 0 and 'nodes' in body, (path, body)


def test_a_confined_caller_gets_the_members_and_guests_of_their_own(served, seed, fake):
    api, m = served
    ids = _ceph(fake, m, 'db1', 'db2')
    from pegaprox.utils.rbac import invalidate_vm_acls_cache
    narrow = api.as_user(seed.user('narrow', role='viewer'))
    seed.vm_acl(CID, ids['db1'], ['narrow'])
    invalidate_vm_acls_cache()
    body = narrow.get(f'/api/clusters/{CID}/ha').get_json()
    assert set(body['nodes']) == {'incus-1'}, body
    assert [r['vmid'] for r in body['protected_vms']] == [ids['db1']]
    assert 'healing_threshold' not in body and 'remote_pools' not in body


def test_a_confined_caller_is_told_the_protected_guests_were_not_read(served, seed, fake, monkeypatch):
    """A volume list that failed is unread for a confined caller too, with a reason that names
    no pool and no project of the cluster."""
    api, m = served
    ids = _ceph(fake, m, 'db1')
    from pegaprox.utils.rbac import invalidate_vm_acls_cache
    narrow = api.as_user(seed.user('narrow', role='viewer'))
    seed.vm_acl(CID, ids['db1'], ['narrow'])
    invalidate_vm_acls_cache()
    m._ha_forget()

    def broken(*a, **kw):
        raise IncusError('Storage pool "ceph" of project "tenant-b" is unavailable', status=503)
    monkeypatch.setattr(m, '_st_volumes', broken)
    body = narrow.get(f'/api/clusters/{CID}/ha').get_json()
    assert 'protected_vms' in body and body['protected_vms'] is None, body
    assert body['protected_error'] and 'ceph' not in body['protected_error'] and 'tenant-b' not in body['protected_error']


def test_a_confined_caller_counts_only_its_own_guests_on_a_member(served, seed, fake):
    """The guests and protected of a member count every guest on it: for a caller confined to
    one guest there they are that one, not the other tenants' as well."""
    api, m = served
    ids = _ceph(fake, m, 'db1', 'db2', 'db3')
    from pegaprox.utils.rbac import invalidate_vm_acls_cache
    narrow = api.as_user(seed.user('narrow', role='viewer'))
    seed.vm_acl(CID, ids['db1'], ['narrow'])
    invalidate_vm_acls_cache()
    whole = _admin(api, seed).get(f'/api/clusters/{CID}/ha').get_json()['nodes']['incus-1']
    # db1 and db3 on ceph there, besides the lab's guests on local
    assert whole['protected'] == 2 and whole['guests'] > 2, whole
    body = narrow.get(f'/api/clusters/{CID}/ha').get_json()
    assert body['nodes'] == {'incus-1': dict(whole, guests=1, protected=1)}, body


def test_a_confined_caller_is_told_of_the_members_of_its_guests_healed(served, seed, fake):
    """(f) healed is scoped like recovery_in_progress: the members the caller's guests are on."""
    api, m = served
    ids = {(r['project'], r['name']): r['vmid'] for r in m.get_vm_resources()}
    _heal_done(fake)
    _op_gone(fake)
    _stream(m, fake)
    assert m.refresh_cache(force=True)
    m._ha_forget()
    from pegaprox.utils.rbac import invalidate_vm_acls_cache
    there = api.as_user(seed.user('there', role='viewer'))
    seed.vm_acl(CID, ids[('default', 'alp1')], ['there'])           # on incus-3
    elsewhere = api.as_user(seed.user('elsewhere', role='viewer'))
    seed.vm_acl(CID, ids[('default', 'web1')], ['elsewhere'])       # on incus-1
    invalidate_vm_acls_cache()
    assert _admin(api, seed).get(f'/api/clusters/{CID}/ha').get_json()['healed'] == ['incus-3']
    body = there.get(f'/api/clusters/{CID}/ha').get_json()
    assert body['healed'] == ['incus-3'] and set(body['nodes']) == {'incus-3'}, body
    assert body['nodes']['incus-3']['healed'] is True
    body = elsewhere.get(f'/api/clusters/{CID}/ha').get_json()
    assert body['healed'] == [] and set(body['nodes']) == {'incus-1'}, body


def test_a_status_not_read_is_an_error_and_not_an_empty_answer(served, seed, fake):
    api, m = served
    m._step_ok.pop('storage')
    r = _admin(api, seed).get(f'/api/clusters/{CID}/ha')
    assert r.status_code == 502 and 'storage pools' in r.get_json()['error'], r.data


def test_the_ha_status_of_a_proxmox_cluster_is_answered_as_before(api, seed):
    status = {'enabled': True, 'check_interval': 10, 'failure_threshold': 3, 'nodes': {'pve1': {'status': 'online'}},
              'recovery_in_progress': [], 'fallback_hosts': []}
    pve = api.make_fake_manager('pvelab1', get_ha_status=dict(status))
    api.set_manager('pvelab1', pve)
    r = _admin(api, seed).get('/api/clusters/pvelab1/ha')
    assert r.status_code == 200 and r.get_json() == status
    # an empty answer of Proxmox VE stays one
    pve.get_ha_status.return_value = UnreadDict('nothing')
    r = _admin(api, seed).get('/api/clusters/pvelab1/ha/status')
    assert r.status_code == 200 and r.get_json() == {}


def test_the_healing_route_is_an_admins_with_ha_config(served, seed, fake):
    api, m = served
    _ceph(fake, m, 'db1')
    url = f'/api/clusters/{CID}/incus/healing'
    assert api.anon().put(url, json={'healing_threshold': 60}).status_code == 401
    viewer = api.as_user(seed.user('looker', role='viewer'))
    assert viewer.put(url, json={'healing_threshold': 60}).status_code == 403
    ops = api.as_user(seed.user('ops', role='user', permissions=['ha.config']))
    r = ops.put(url, json={'healing_threshold': 60})
    # refused by the route, not left to the manager's admin check
    assert r.status_code == 403 and r.get_json()['code'] == 'INSUFFICIENT_PERMISSIONS', r.data
    assert [c for c in fake.calls if c.method != 'GET'] == []
    admin = _admin(api, seed)
    assert admin.put(url, json=[]).status_code == 400
    assert admin.put(url, json={'healing_threshold': 'soon'}).status_code == 400
    r = admin.put(url, json={'healing_threshold': 60})
    body = r.get_json()
    assert r.status_code == 200 and body['success'] and body['healing_threshold'] == 60, body
    rows = seed.db.conn.execute("SELECT details FROM audit_log WHERE action = 'ha.healing_changed'").fetchall()
    assert len(rows) == 1 and '0 s -> 60 s' in rows[0][0]
    # refused by Incus' rules: said with its code
    fake.pools.pop('ceph')
    assert m.refresh_cache(force=True)
    r = admin.put(url, json={'healing_threshold': 120})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_NO_REMOTE_POOL'


def test_the_healing_route_asks_for_the_admin_role_ha_config_and_the_whole_cluster():
    """An admin who passes require_auth acts as one and is never confined: require_unconfined
    is the second line the design asks for, held here in its place."""
    import inspect
    from pegaprox.api import incus_cluster_api as route
    assert route.set_healing._pp_auth == {'roles': ['admin'], 'perms': ['ha.config']}
    src = inspect.getsource(route.set_healing)
    order = [src.index(x) for x in ('check_cluster_access(', 'require_unconfined(', 'get_connected_manager(',
                                    'fn(body')]
    assert order == sorted(order), order


def test_the_healing_route_is_refused_until_it_is_listed_and_off_incus(api, seed, db, fake, monkeypatch):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    # MK Dec 2026 - phase 3b integration: the route is listed now, so it is taken out for this case
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS - {'incus_cluster.set_healing'})
    try:
        assert m.connect()
        api.set_manager(CID, m)
        save_config()
        admin = _admin(api, seed)
        r = admin.put(f'/api/clusters/{CID}/incus/healing', json={'healing_threshold': 60})
        assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'
        pve = api.make_fake_manager('pvelab1')
        api.set_manager('pvelab1', pve)
        r = admin.put('/api/clusters/pvelab1/incus/healing', json={'healing_threshold': 60})
        assert r.status_code == 400 and r.get_json()['code'] == 'ONLY_ON_INCUS'
        assert not pve.set_healing.called
    finally:
        stop_incus_managers(ppglobals.cluster_managers)
