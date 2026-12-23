"""What an Incus cluster does when a part of it goes wrong while the rest works (#542): an
instance list that keeps failing is not shown as live, a big list is read less often, two
instances that share a uuid and an instance deleted behind PegaProx keep the vmids where they
belong, a member address PegaProx does not dial, a reconnect that meets another one, a manager
that stops while its operations run, the websocket secrets a client keeps, an enrolment that
fails after Incus took the certificate, and a power action whose name came to hold another
instance.

Against the protocol fake (tests/_incus_fake.py), nothing else.

MK Dec 2026
"""
import logging
import time

import gevent
import pytest

from _incus_env import manager_from_db, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.core import incus as incus_mod
from pegaprox.core import incus_client as ic
from pegaprox.core import incus_identity as idn

CID = 'inc0fail'


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def lab(clock):
    f = IncusFake()
    f.clock = clock
    f.start()
    f.add_member('incus2')
    f.add_project('tenant-a')
    f.add_instance('web1', location='incus1')
    f.add_instance('web1', project='tenant-a', location='incus2')
    f.add_instance('db1', location='incus2', status='Stopped')
    yield f
    f.stop()


def _manager(db, fake, clock):
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    mgr._mono = clock
    start = time.time() - clock.t
    mgr._wall = lambda: start + clock.t
    assert mgr.connect(), mgr.connection_error
    return mgr


@pytest.fixture
def mgr(db, lab, clock):
    m = _manager(db, lab, clock)
    assert m.refresh_cache(force=True)
    yield m
    m.stop()


def _rows(mgr):
    return {(r['project'], r['name']): r for r in mgr.get_vm_resources()}


# -- an instance list that keeps failing --------------------------------------------------------

def test_an_instance_list_that_keeps_failing_is_not_shown_as_live(mgr, lab, clock):
    before = _rows(mgr)
    lab.fail('/1.0/instances', status=500, times=100)
    lab.instance('web1')['status'] = 'Stopped'
    # a pass or two that fail keep what the cache had
    clock.t += 16
    assert mgr.refresh_cache(force=True)
    assert set(_rows(mgr)) == set(before) and mgr.get_cluster_status()['guests_unread'] is False
    # the members answer, the list does not: after a few of its intervals the rows are no live state
    for _ in range(3):
        clock.t += 16
        assert mgr.refresh_cache(force=True)
    assert mgr.is_connected and mgr._consecutive_failures == 0
    rows = mgr.get_vm_resources()
    assert getattr(rows, 'unavailable', False) and rows == [], rows
    assert 'the instance list was not read for' in rows.text and 'Internal server error' in rows.text
    assert getattr(mgr.get_vms(), 'unavailable', False)
    st = mgr.get_cluster_status()
    assert st['guests_unread'] is True and st['refresh_errors'] == {'instances': 'Internal server error'}
    # the nodes are still read
    assert mgr.get_node_status()['incus2']['status'] == 'online'
    # it answers again: live rows, the stopped guest stopped
    lab.clear_faults()
    clock.t += 16
    assert mgr.refresh_cache(force=True)
    assert _rows(mgr)[('default', 'web1')]['status'] == 'stopped'
    assert mgr.get_cluster_status()['refresh_errors'] == {}


def test_the_datacenter_status_says_what_failed(api, seed, mgr, lab, clock):
    from test_ha_api import _admin
    api.set_manager(CID, mgr)
    admin = _admin(api, seed)
    lab.fail('/1.0/instances', status=500, times=100)
    for _ in range(4):
        clock.t += 16
        mgr.refresh_cache(force=True)
    r = admin.get(f'/api/clusters/{CID}/datacenter/status')
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert body['guests_unread'] is True and body['refresh_errors'] == {'instances': 'Internal server error'}


def test_a_project_that_keeps_failing_is_said_and_its_guests_are_no_live_state(api, seed, db, lab, clock):
    """MK Dec 2026 - a restricted certificate lists project by project. One that keeps failing
    while the others answer kept its guests live for good, and neither refresh_errors nor
    guests_unread said which: it is said at once, and once stale its guests keep their vmids
    as status unknown. The others are read on."""
    from test_ha_api import _admin
    lab.add_project('tenant-b')
    lab.add_instance('db2', project='tenant-b', location='incus2')
    # a guest of a project that is read, beside it on the same member: its rate is fresh
    lab.add_instance('app2', project='tenant-a', location='incus2')
    store(db, CID, lab, trusted_identity(lab, restricted=True, projects=('tenant-a', 'tenant-b')))
    mgr = manager_from_db(db, CID)
    mgr._mono = clock
    assert mgr.connect(), mgr.connection_error
    try:
        assert mgr.refresh_cache(force=True)
        vmid = _rows(mgr)[('tenant-b', 'db2')]['vmid']
        assert _rows(mgr)[('tenant-b', 'db2')]['status'] == 'running'
        lab.fail('/1.0/instances', status=500, project='tenant-b', times=100)
        clock.t += 16
        assert mgr.refresh_cache(force=True)
        st = mgr.get_cluster_status()
        assert st['refresh_errors'] == {'instances:tenant-b': 'Internal server error'}
        # a failure or two keep what was known, as for the whole list
        assert st['guests_unread'] is False and _rows(mgr)[('tenant-b', 'db2')]['status'] == 'running'
        lab.instance('web1', 'tenant-a')['status'] = 'Stopped'
        for _ in range(3):
            clock.t += 16
            assert mgr.refresh_cache(force=True)
        rows = _rows(mgr)
        assert rows[('tenant-b', 'db2')]['vmid'] == vmid and rows[('tenant-b', 'db2')]['status'] == 'unknown'
        assert rows[('tenant-a', 'web1')]['status'] == 'stopped'
        st = mgr.get_cluster_status()
        assert st['guests_unread'] is True and st['guests_unread_projects'] == ['tenant-b']
        assert st['refresh_errors'] == {'instances:tenant-b': 'Internal server error'}
        # what db2 uses is not known, so neither is what its member's guests use together,
        # although app2 beside it was measured
        assert _rows(mgr)[('tenant-a', 'app2')]['status'] == 'running'
        nodes = mgr.get_node_status()
        assert nodes['incus2']['load_unread'] is True, nodes['incus2']
        assert mgr.get_node_summary('incus2')['load_unread'] is True
        api.set_manager(CID, mgr)
        body = _admin(api, seed).get(f'/api/clusters/{CID}/datacenter/status').get_json()
        assert body['guests_unread'] is True and body['guests_unread_projects'] == ['tenant-b']
        # it answers again
        lab.clear_faults()
        clock.t += 16
        assert mgr.refresh_cache(force=True)
        assert _rows(mgr)[('tenant-b', 'db2')]['status'] == 'running'
        st = mgr.get_cluster_status()
        assert st['refresh_errors'] == {} and st['guests_unread'] is False and st['guests_unread_projects'] == []
        assert mgr.get_node_status()['incus2']['load_unread'] is False
    finally:
        mgr.stop()


def test_a_big_instance_list_is_read_less_often(db, lab, clock, monkeypatch):
    """At 10k instances the list is parsed in one piece on the hub: the step runs no more often
    than STEP_DUTY times what it took. The other steps keep their own intervals."""
    mono = [5000.0]
    monkeypatch.setattr(incus_mod.time, 'monotonic', lambda: mono[0])
    m = _manager(db, lab, clock)
    try:
        real = m._refresh_instances

        def slow(client):
            real(client)
            mono[0] += 5.0          # as long as a list of 40 MB takes
        m._refresh_instances = slow
        assert m.refresh_cache(force=True)
        assert m.step_interval('instances') == 20.0 and m.step_interval('members') == 8
        lab.clear_calls()
        mono[0] += 9
        assert m.refresh_cache()
        paths = {c.path for c in lab.calls}
        assert '/1.0/cluster/members' in paths and '/1.0/instances' not in paths, paths
        lab.clear_calls()
        mono[0] += 12
        assert m.refresh_cache()
        assert '/1.0/instances' in {c.path for c in lab.calls}
        # the list stays fresh at its longer interval
        assert m.step_stale('instances') is None
    finally:
        m.stop()


# -- vmids ------------------------------------------------------------------------------------

def test_two_instances_with_one_uuid_get_one_vmid_and_it_stays_with_the_one_listed(db, lab, clock, caplog):
    from pegaprox.core.db import get_db
    m = _manager(db, lab, clock)
    try:
        assert m.refresh_cache(force=True)
        first = _rows(m)[('default', 'web1')]
        # a restore under another name in another project kept the uuid
        lab.add_instance('web1-restored', project='tenant-a', uuid_=first['uuid'], location='incus2')
        with caplog.at_level(logging.WARNING, logger=m.logger.name):
            m.logger.propagate = True
            for _ in range(3):
                clock.t += 16
                assert m.refresh_cache(force=True)
            m.logger.propagate = False
        rows = _rows(m)
        assert rows[('default', 'web1')]['vmid'] == first['vmid']
        assert ('tenant-a', 'web1-restored') not in rows
        said = [r.getMessage() for r in caplog.records if 'share the uuid' in r.getMessage()]
        assert len(said) == 1 and 'default/web1' in said[0] and 'tenant-a/web1-restored' in said[0], said
        ref = get_db().incus_resolve_vmid(CID, first['vmid'])
        assert (ref['project'], ref['name']) == ('default', 'web1')
        # whichever order Incus lists them in, after a restart too: the map row does not move
        lab.instances = dict(reversed(list(lab.instances.items())))
        m2 = manager_from_db(db, CID)
        m2._mono, m2._wall = m._mono, m._wall
        assert m2.connect() and m2.refresh_cache(force=True)
        assert _rows(m2)[('default', 'web1')]['vmid'] == first['vmid']
        ref = get_db().incus_resolve_vmid(CID, first['vmid'])
        assert (ref['project'], ref['name']) == ('default', 'web1')
        m2.stop()
        # the copy gets a uuid of its own: now it is listed, with a vmid of its own
        lab.instance('web1-restored', 'tenant-a')['config']['volatile.uuid'] = '0f0e0d0c-0000-4000-8000-0000000000aa'
        clock.t += 16
        assert m.refresh_cache(force=True)
        rows = _rows(m)
        assert rows[('tenant-a', 'web1-restored')]['vmid'] not in (first['vmid'], None)
    finally:
        m.stop()


def test_a_stub_of_a_name_whose_instance_was_seen_deleted_gets_no_old_vmid(mgr, lab, clock):
    """web1 is deleted behind PegaProx; a new web1 is made on a member that goes offline before
    PegaProx saw it with its config. The stub of that name is another instance: it does not get
    the vmid (and the ACLs) of the deleted one. Counterproof: a stub of a member that only went
    offline keeps its vmid."""
    rows = _rows(mgr)
    old = rows[('default', 'web1')]['vmid']
    kept = rows[('tenant-a', 'web1')]['vmid']
    lab.delete_instance('web1')
    clock.t += 16
    assert mgr.refresh_cache(force=True)
    assert ('default', 'web1') not in _rows(mgr)
    lab.add_instance('web1', location='incus2')
    lab.set_member('incus2', status='Offline', message='No heartbeat')
    clock.t += 16
    assert mgr.refresh_cache(force=True)
    rows = _rows(mgr)
    assert rows[('tenant-a', 'web1')]['vmid'] == kept and rows[('tenant-a', 'web1')]['status'] == 'unknown'
    assert ('default', 'web1') not in rows, rows.get(('default', 'web1'))
    assert old not in {r['vmid'] for r in rows.values()}
    # the member is back: the new web1 with a vmid of its own
    lab.set_member('incus2', status='Online', message='Fully operational')
    clock.t += 16
    assert mgr.refresh_cache(force=True)
    new = _rows(mgr)[('default', 'web1')]['vmid']
    assert new != old


def test_a_stub_after_a_restart_still_gets_its_vmid(db, mgr, lab, clock):
    """Counterproof of the one above: what this process did not see go is taken from the map."""
    kept = _rows(mgr)[('tenant-a', 'web1')]['vmid']
    mgr.stop()
    lab.set_member('incus2', status='Offline', message='No heartbeat')
    m2 = manager_from_db(db, CID)
    m2._mono, m2._wall = mgr._mono, mgr._wall
    try:
        assert m2.connect() and m2.refresh_cache(force=True)
        assert _rows(m2)[('tenant-a', 'web1')]['vmid'] == kept
    finally:
        m2.stop()


# -- member addresses -------------------------------------------------------------------------

@pytest.mark.parametrize('url,ok', [
    ('https://10.0.0.12:8443', True),
    ('https://[fd00::12]:8443', True),
    ('https://169.254.169.254:8443', False),
    ('https://[fe80::1]:8443', False),
    ('https://127.0.0.1:8443', False),
])
def test_a_member_address_is_one_pegaprox_dials(mgr, lab, clock, url, ok):
    """The shell and the node jobs take it for SSH: no metadata service, no link-local address,
    no loopback of a cluster that was not added at one."""
    lab.set_member('incus2', url=url, _url_set=True)
    clock.t += 16
    assert mgr.refresh_cache(force=True)
    mgr.config.host = '10.0.0.11'
    want = url.split('//')[1].rsplit(':', 1)[0].strip('[]')
    assert mgr.member_node_ip('incus2') == (want if ok else None)
    assert mgr.get_node_ip('incus2') == (want if ok else None)


def test_a_loopback_member_of_a_cluster_added_at_loopback(mgr):
    """The fake: every member at 127.0.0.1, the cluster added there by an admin."""
    assert mgr.config.host == '127.0.0.1' and mgr.member_node_ip('incus2') == '127.0.0.1'


# -- connection -------------------------------------------------------------------------------

def test_two_reconnects_at_once_dial_once(mgr, lab):
    """The loop and the broadcast reconnect a cluster that was down; the second one waits for
    the first and keeps its client instead of swapping it under a pass that uses it."""
    mgr.disconnect()
    lab.clear_calls()
    jobs = [gevent.spawn(mgr.connect_to_proxmox), gevent.spawn(mgr.connect_to_proxmox)]
    gevent.joinall(jobs, timeout=20)
    assert [j.value for j in jobs] == [True, True]
    assert len([c for c in lab.calls if c.path == '/1.0' and c.method == 'GET']) == 1
    client = mgr._client
    assert mgr.connect_to_proxmox() and mgr._client is client
    # a re-configure or a rotation still connects anew
    assert mgr.connect() and mgr._client is not client


def test_a_manager_that_stops_leaves_no_task_running(mgr, lab):
    """A pause keeps the stopped manager in the registry: its open operations end there as not
    seen, not as running until the cluster is resumed."""
    lab.plan_operation(hold=True)
    vmid = _rows(mgr)[('default', 'db1')]['vmid']
    upid = mgr.vm_action('incus2', vmid, 'lxc', 'start')['data']
    assert [t['status'] for t in mgr.get_tasks() if t['upid'] == upid] == ['running']
    mgr.stop()
    row = next(t for t in mgr.get_tasks() if t['upid'] == upid)
    assert row['status'] == 'failed' and 'outcome was not seen' in row['exitstatus'] and row['endtime']


# -- secrets of operations ----------------------------------------------------------------------

def test_a_client_keeps_the_newest_websocket_secrets_only(lab):
    ident = trusted_identity(lab)
    c = ic.IncusClient(lab.host, lab.port, ident['client_cert_pem'], ident['client_key_pem'], lab.cert_pem)
    try:
        for i in range(ic.OP_SECRETS_KEPT + 50):
            c._remember_op_secrets({'metadata': {'fds': {'0': f'sec{i:06d}aaaa', 'control': f'ctl{i:06d}bbbb'}}})
        assert len(c._op_secrets) == ic.OP_SECRETS_KEPT
        newest = f'sec{ic.OP_SECRETS_KEPT + 49:06d}aaaa'
        assert c.scrub(f'boom {newest}') == 'boom ***'
        # the key stays a secret whatever came after it
        assert ident['client_key_pem'].strip() in c._all_secrets()
    finally:
        c.close()


def test_the_secrets_a_server_names_are_kept_within_a_size(lab):
    """PEG-FD-44: a server that answers its operations with long strings in fds or secret
    does not fill the process: a string longer than any secret Incus makes is not kept, and
    all of them together stay within OP_SECRETS_BYTES."""
    ident = trusted_identity(lab)
    c = ic.IncusClient(lab.host, lab.port, ident['client_cert_pem'], ident['client_key_pem'], lab.cert_pem)
    try:
        c._remember_op_secrets({'metadata': {'secret': 'x' * 1_000_000, 'fds': {'0': 'y' * 100_000}}})
        assert len(c._op_secrets) == 0 and c._op_secrets_bytes == 0
        # longer than a secret of Incus, though within the bytes: not one either
        c._remember_op_secrets({'metadata': {'secret': 'w' * (ic.OP_SECRET_LEN_MAX + 1)}})
        assert len(c._op_secrets) == 0 and c._op_secrets_bytes == 0
        for i in range(ic.OP_SECRETS_KEPT):
            c._remember_op_secrets({'metadata': {'fds': {'0': f'{i:06d}'.ljust(ic.OP_SECRET_LEN_MAX, 'z')}}})
        assert sum(len(v) for v in c._op_secrets) == c._op_secrets_bytes <= ic.OP_SECRETS_BYTES
        assert 0 < len(c._op_secrets) < ic.OP_SECRETS_KEPT
        # the newest is kept and scrubbed, a 64-character one as Incus makes them as well
        newest = f'{ic.OP_SECRETS_KEPT - 1:06d}'.ljust(ic.OP_SECRET_LEN_MAX, 'z')
        assert c.scrub(f'boom {newest}') == 'boom ***'
        real = 'ab12' * 16
        c._remember_op_secrets({'metadata': {'secret': real}})
        assert c.scrub(f'boom {real}') == 'boom ***'
    finally:
        c.close()


# -- enrolment ----------------------------------------------------------------------------------

def test_an_enrolment_that_fails_after_the_certificate_was_taken_takes_it_back(lab):
    token = lab.issue_token(name='pegaprox')
    before = set(lab.trusted)
    lab.fail('/1.0', status=500, times=5, exact=True, method='GET')
    with pytest.raises(ic.IncusError):
        idn.enrol(lab.host, lab.port, token, cluster_id=CID)
    assert set(lab.trusted) == before, 'the certificate Incus took is out of the trust store again'
    assert lab.calls_to('/1.0/certificates', 'POST')


def _answer_lost(monkeypatch):
    """Incus stores the certificate, its answer to the POST never arrives."""
    real = ic.IncusClient.post

    def post(self, path, body=None, **kw):
        out = real(self, path, body, **kw)
        if path == '/1.0/certificates':
            raise ic.IncusError('The connection to Incus broke while reading POST /1.0/certificates',
                                code='INCUS_UNREACHABLE')
        return out
    monkeypatch.setattr(ic.IncusClient, 'post', post)


def test_an_enrolment_whose_post_was_not_answered_takes_the_certificate_back(lab, monkeypatch):
    """MK Dec 2026 - the POST went out, its answer did not come: Incus may have stored the
    certificate, so it is taken back as after a failure that came later."""
    before = set(lab.trusted)
    _answer_lost(monkeypatch)
    with pytest.raises(ic.IncusError) as e:
        idn.enrol(lab.host, lab.port, lab.issue_token(name='pegaprox'), cluster_id=CID)
    assert e.value.code == 'INCUS_UNREACHABLE'
    assert set(lab.trusted) == before, 'the certificate Incus took is out of the trust store again'
    assert lab.calls_to(None, 'DELETE')
    assert 'left in the trust store' not in e.value.message


def test_a_restricted_certificate_left_by_an_unanswered_post_is_named(lab, monkeypatch):
    """A restricted certificate may not remove itself (Incus 7.0.2: 403 "Certificate is
    restricted"): the error names its fingerprint for the admin to remove."""
    lab.add_project('tenant-b')
    before = set(lab.trusted)
    _answer_lost(monkeypatch)
    with pytest.raises(ic.IncusError) as e:
        idn.enrol(lab.host, lab.port, lab.issue_token(name='pegaprox', restricted=True, projects=['tenant-b']),
                  cluster_id=CID)
    left = set(lab.trusted) - before
    assert len(left) == 1
    fp = left.pop()
    assert fp in e.value.message and 'incus config trust remove' in e.value.message, e.value.message
    assert fp in str(e.value)


def test_a_refused_token_takes_nothing_back(lab):
    """Counterproof: a token Incus refused stored nothing, and nothing is deleted."""
    token = lab.issue_token(name='pegaprox')
    idn.enrol(lab.host, lab.port, token, cluster_id=CID)
    lab.clear_calls()
    with pytest.raises(idn.IncusEnrolError) as e:
        idn.enrol(lab.host, lab.port, token, cluster_id=CID)
    assert e.value.code == 'INCUS_TOKEN_REFUSED'
    assert not lab.calls_to(None, 'DELETE')


def test_the_add_route_takes_the_certificate_back_when_the_manager_cannot_be_built(api, seed, lab, monkeypatch):
    from test_ha_api import _admin
    import pegaprox.api.clusters as clusters_api
    admin = _admin(api, seed)
    before = set(lab.trusted)

    def broken(*a, **kw):
        raise RuntimeError('no manager today')
    monkeypatch.setattr(clusters_api, 'build_manager', broken)
    r = admin.post('/api/clusters', json={'name': 'lab', 'cluster_type': 'incus', 'host': lab.host,
                                          'api_port': lab.port, 'trust_token': lab.issue_token()})
    assert r.status_code == 500 and 'could not be set up' in r.get_json()['error'], r.data
    assert set(lab.trusted) == before


# -- a power action whose name came to hold another instance ------------------------------------

def test_an_action_whose_name_holds_another_instance_afterwards_is_said_and_audited(mgr, lab, monkeypatch):
    """The state call goes by name and takes no If-Match. When the operation ended and the name
    holds another instance, whether the call reached that one cannot be told: it is audited."""
    import pegaprox.utils.audit as audit
    audited = []
    monkeypatch.setattr(audit, 'log_audit', lambda user, action, details, *a, **kw: audited.append((user, action, details)))
    lab.plan_operation(hold=True)
    vmid = _rows(mgr)[('default', 'db1')]['vmid']
    upid = mgr.vm_action('incus2', vmid, 'lxc', 'start')['data']
    # deleted and made again under its name while the start ran
    lab.delete_instance('db1')
    lab.add_instance('db1', location='incus2', status='Stopped')
    lab.finish_operation(upid)
    end = time.time() + 10
    while time.time() < end and not audited:
        gevent.sleep(0.05)
    assert [a[1] for a in audited] == ['vm.target_changed'], audited
    assert f'vmid {vmid}' in audited[0][2] and upid in audited[0][2]
    # the row of the old guest is not patched with the state of the new one
    assert _rows(mgr)[('default', 'db1')]['vmid'] == vmid
