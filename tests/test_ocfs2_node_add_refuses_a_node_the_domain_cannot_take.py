"""What keeps a node out of an OCFS2 domain (the plan of node-add, core/ocfs2_members.py), each
condition alone on an otherwise sound cluster:

  * the domain: no free node slot or a datastore too full for another local alloc window, a
    held datastore, members whose kernel does not tell o2net peers or that run other node
    scripts, another change not finished, the firewall unread, the size limit
  * the node: not in the cluster, offline, a member already, packages missing without consent,
    multipath missing, an o2cb of this domain left from an earlier membership, an o2net
    address a member has, a path budget above the domain's threshold
  * the LUNs: fewer active paths or another size than the members read, a target that logs
    in with CHAP the node has no session to, a heartbeat slot of its number someone writes

Every refusal names its code; none has an override.

MK Dec 2026
"""
import pytest

import _ocfs2_fake_members as M
import _ocfs2_flows as FF
import _ocfs2_node as N
from _ocfs2_flows import CID, plan
from pegaprox.core import ocfs2_eval, ocfs2_files as F, ocfs2_members as MB, ocfs2_state

PARAMS = {'node': 'node4', 'packages': False}


@pytest.fixture
def e(db, monkeypatch):
    return M.env(monkeypatch)


def _codes(e, params=PARAMS):
    pub = plan(e, 'node-add', params).public()
    return {r['code'] for r in pub['refusals']}, pub


def test_a_sound_cluster_takes_the_node(e):
    refused, pub = _codes(e)
    assert not refused and pub['ok'], pub['refusals']


def test_a_datastore_without_a_free_slot(e):
    e.c.formatted[N.DATA]['slots'] = 3
    refused, _pub = _codes(e)
    assert refused == {'no_free_slot'}


def test_the_last_free_slot_is_a_warning(e):
    e.c.formatted[N.DATA]['slots'] = 4
    refused, pub = _codes(e)
    assert not refused and 'slots_last_free' in {w['code'] for w in pub['warnings']}


def test_a_datastore_too_full_for_another_window(e):
    # 4 GiB more for the node's window takes 87 of 100 GiB used over the limit of 90 %
    e.c.used.update({n: 87 * N.GIB for n in ('node1', 'node2', 'node3')})
    refused, _pub = _codes(e)
    assert refused == {'datastore_too_full_for_mount'}


def test_a_datastore_under_fsck(e):
    e.c.nodes['node2'].fsck_units = {'ocfsdata': 'active'}
    refused, _pub = _codes(e)
    assert 'fsck_running' in refused


def test_a_member_whose_kernel_does_not_tell_its_o2net_peers(e):
    e.c.net_unknown.add('node2')
    refused, pub = _codes(e)
    assert refused == {'o2net_state_unreadable'}
    assert [r['node'] for r in pub['refusals']] == ['node2']


def test_a_member_on_other_node_scripts(e):
    n = e.c.nodes['node1']
    stamp = dict(ln.split('=', 1) for ln in n.files[F.BUNDLE_CONF].splitlines() if '=' in ln)
    n.files[F.BUNDLE_CONF] = n.files[F.BUNDLE_CONF].replace(stamp['SHA256'], 'f' * 64)
    refused, _pub = _codes(e)
    assert 'scripts_outdated' in refused


def test_another_change_that_did_not_finish(e):
    d = M.domain()
    rows = [{'node': n['node'], 'number': n['number'], 'ip': n['ip']} for n in d['nodes']]
    after = F.with_nodes(d, [r for r in rows if r['node'] != 'node2'])
    assert ocfs2_state.set_pending(N.CLUSTER, CID, {
        'kind': 'remove', 'node': 'node2', 'number': 2, 'ip': '192.0.2.12', 'old_generation': F.generation(d),
        'new_generation': F.generation(after), 'job_id': 'a' * 16, 'at': '2026-12-01T10:00:00+00:00'})
    refused, pub = _codes(e)
    assert refused == {'domain_change_pending'}
    assert 'Removing node2' in pub['refusals'][0]['message']


def test_the_firewall_cannot_be_read(e):
    e.pve.fail.add('/cluster/firewall/ipset')
    refused, _pub = _codes(e)
    assert refused == {'firewall_unknown'}


def test_a_domain_at_its_size_limit(e, monkeypatch):
    monkeypatch.setattr(ocfs2_eval, 'MAX_NODES', 3)
    refused, _pub = _codes(e)
    assert refused == {'domain_too_large'}


def test_a_node_outside_the_cluster_offline_or_a_member_already(e):
    e.pve.data['/cluster/config/nodes'] = [x for x in e.pve.data['/cluster/config/nodes'] if x['node'] != 'node4']
    assert _codes(e)[0] == {'node_not_in_cluster'}
    e.pve.data['/cluster/config/nodes'] = M.cluster_nodes(['node1', 'node2', 'node3', 'node4'])
    e.pve.data['/nodes'] = [x if x['node'] != 'node4' else dict(x, status='offline') for x in e.pve.data['/nodes']]
    assert _codes(e)[0] == {'node_offline'}
    assert _codes(e, {'node': 'node2', 'packages': False})[0] == {'node_in_domain'}


def test_packages_need_consent(db, monkeypatch):
    e = M.env(monkeypatch, missing={'node4': ['ocfs2-tools']})
    refused, _pub = _codes(e)
    assert refused == {'packages_consent'}
    refused, pub = _codes(e, {'node': 'node4', 'packages': True})
    assert not refused and pub['facts']['packages'] == ['ocfs2-tools']
    assert 'packages' in [s['id'] for s in pub['steps']]


def test_a_node_without_multipath(e):
    e.c.nodes['node4'].section_rc['multipath'] = 2
    refused, _pub = _codes(e)
    assert 'multipath_missing' in refused


def test_a_node_that_still_runs_the_domain_from_an_earlier_membership(e):
    fourth = e.c.nodes['node4']
    fourth.files[F.CLUSTER_CONF] = e.c.nodes['node1'].files[F.CLUSTER_CONF]
    fourth.files[F.O2CB_DEFAULTS] = e.c.nodes['node1'].files[F.O2CB_DEFAULTS]
    fourth.online, fourth.registered = True, fourth.files[F.CLUSTER_CONF]
    refused, _pub = _codes(e)
    assert 'stale_member_running' in refused


def test_a_node_whose_link_0_is_a_members_o2net_address(e):
    e.pve.data['/cluster/config/nodes'] = [x if x['node'] != 'node4' else dict(x, ring0_addr='192.0.2.12')
                                          for x in e.pve.data['/cluster/config/nodes']]
    refused, _pub = _codes(e)
    assert 'o2net_ip_taken' in refused


def test_a_lun_with_fewer_paths_or_another_size_on_the_node(e):
    e.c.nodes['node4'].san['active'] = {N.HB[1]: 1}
    assert _codes(e)[0] == {'paths_short'}
    e.c.nodes['node4'].san['active'] = {}
    e.c.nodes['node4'].san['size'] = {N.DATA: 50 * N.GIB}
    assert _codes(e)[0] == {'lun_size_differs'}


def test_a_target_with_chap_the_node_has_no_session_to(e):
    e.c.nodes['node1'].san['chap'] = {M.TARGETS[0]}
    e.c.nodes['node4'].san['sessions'] = {M.TARGETS[1]}
    refused, pub = _codes(e)
    assert refused == {'san_chap_by_hand'}
    msg = pub['refusals'][0]['message']
    assert N.TARGET in msg and 'CHAP user' in msg
    # logged in by hand: the session is there, the record carries its own credentials
    e.c.nodes['node4'].san['sessions'] = set(M.TARGETS)
    assert not _codes(e)[0]


def test_a_heartbeat_slot_of_its_number_that_someone_writes(e):
    e.c.slot_moves.add(4)
    refused, _pub = _codes(e)
    assert refused == {'number_slot_in_use'}
    # the member reads it from the region LUNs, two looks apart
    doc = M.calls_of(e, 'slotwatch')[-1][1]
    assert doc['DISK'] == '1' and doc['NUMBER'] == '4' and len(doc['REGIONS'].split(',')) == 3


def test_a_path_budget_above_the_domains_threshold():
    d = {'name': N.CLUSTER, 'threshold': 31, 'nodes': [{'node': 'node2', 'number': 2, 'ip': '192.0.2.12'}],
         'regions': FF.REGION_ROWS, 'datastores': [{'wwid': N.DATA, 'storeid': 'ocfsdata'}]}
    fresh = dict(N.FRESH, recovery_tmo=120)
    probe = N.probe(1, full=False, **fresh)
    got = MB.join_preflight('node1', probe, N.CLUSTER_NODES, d, {})
    assert 'threshold_budget_exceeded' in {i['code'] for i in got['items'] if i['severity'] == 'refusal'}, got['items']
    got = MB.join_preflight('node1', N.probe(1, full=False, **N.FRESH), N.CLUSTER_NODES, dict(d, threshold=61), {})
    assert 'threshold_budget_exceeded' not in {i['code'] for i in got['items']}
    assert got['ip'] == '192.0.2.11' and got['nodeid'] == 1


# --- maps the job sets up: the same checks, before any member changes ------------------------

def _bare(e):
    san = e.c.nodes['node4'].san
    san.update(hidden=True, listed=set(), records=set(), sessions=set())


def test_a_node_whose_maps_come_with_the_job_is_checked_before_any_member(e):
    _bare(e)
    pub = plan(e, 'node-add', PARAMS).public()
    assert pub['ok'], pub['refusals']
    actions = next(i for i in pub['infos'] if i['code'] == 'san_actions')['message']
    assert 'multipath -a' in actions and M.TARGETS[0] in actions
    row = M.run(e, 'node-add', PARAMS)
    assert row['state'] == 'done', row
    assert any(s['step'] == 'san-verify' and s['state'] == 'ok' for s in row['steps'])


def test_paths_the_job_sets_up_that_hold_io_too_long_stop_it_before_any_member(e):
    _bare(e)
    assert plan(e, 'node-add', PARAMS).ok
    row = M.run(e, 'node-add', PARAMS, before=lambda p: e.c.recovery_tmo.update(node4=120))
    assert row['state'] == 'failed' and 'need a threshold of' in row['error'], row
    assert not M.calls_of(e, 'member') and M.domain()['pending'] is None


def test_a_datastore_a_member_does_not_mount_is_a_warning(e):
    e.c.nodes['node2'].mounts = {}
    refused, pub = _codes(e)
    assert not refused, pub['refusals']
    w = next(x for x in pub['warnings'] if x['code'] == 'datastore_unmounted_on_member')
    assert w['node'] == 'node2' and 'ocfsdata' in w['message']
