"""A node that is up leaves its OCFS2 domain (op node-remove, core/ocfs2_members.py):

  * the storages stop offering it first, then its timers and units go off, its datastores are
    unmounted and o2cb stops there; only then do the members drop it, one at a time, each told
    the number that left and refusing while it still sees it
  * a busy mount stops the job with the processes that hold it; nothing is killed, and the
    node gets back what the job took (units, mounts, storages)
  * afterwards the row and its number are gone (the number retired, never handed out again),
    its address leaves the IPSet, and what PegaProx left on the node is taken away: files with
    their originals back, fstab lines, what the node scripts kept for the status, mask, panic
    settings, apt hold, unit states as noted
  * a domain keeps three nodes; a guest on the node with a disk on the datastores, or an fsck
    that runs there, refuses; an HA rule that keeps such a guest there is a warning

MK Dec 2026
"""
import pytest

import _ocfs2_fake_members as M
import _ocfs2_flows as FF
import _ocfs2_node as N
from _ocfs2_flows import plan
from pegaprox.core import ocfs2_eval, ocfs2_files as F

FOUR = ('node1', 'node2', 'node3', 'node4')
SET = ocfs2_eval.ipset_name(N.CLUSTER)


@pytest.fixture
def e(db, monkeypatch):
    e = M.env(monkeypatch, members=FOUR, outside=())
    e.pve.ipsets[SET] = {'comment': 'o2net', 'cidrs': [N.NODES[n][0] for n in FOUR]}
    e.pve.rules.append({'type': 'in', 'action': 'ACCEPT', 'source': f'+{SET}', 'proto': 'tcp', 'dport': '7777',
                        'enable': 1})
    return e


def _guest(e, vmid, node, cfg):
    e.pve.data['/cluster/resources?type=vm'] = [{'vmid': vmid, 'node': node, 'type': 'qemu', 'name': f'g{vmid}'}]
    e.pve.data[f'/nodes/{node}/qemu/{vmid}/config'] = cfg
    e.pve.data[f'/nodes/{node}/qemu/{vmid}/snapshot'] = [{'name': 'current'}]


def test_the_plan_names_the_number_the_mounts_and_what_stays(e):
    pub = plan(e, 'node-remove', {'node': 'node4'}).public()
    assert pub['ok'], pub['refusals']
    f = pub['facts']
    assert (f['number'], f['address'], f['mounted'], f['mode']) == (4, '192.0.2.14', ['ocfsdata'], 'fresh')
    assert f['nodes_after'] == ['node1', 'node2', 'node3'] and f['storages'] == ['ocfsdata']
    infos = {i['code'] for i in pub['infos']}
    assert {'iscsi_sessions_stay', 'maintenance_recommended'} <= infos
    assert pub['confirm'] == {'password': True, 'type_text': []}
    assert [s['id'] for s in pub['steps']] == ['intent', 'storage', 'units', 'unmount', 'o2cb', 'gone', 'member-node1',
                                               'member-node2', 'member-node3', 'database', 'settle', 'firewall',
                                               'teardown']


def test_the_node_leaves_first_and_the_members_drop_it_after(e):
    row = M.run(e, 'node-remove', {'node': 'node4'})
    assert row['state'] == 'done', row
    calls = e.c.calls
    storage = next(i for i, c in enumerate(calls) if c[1] == 'PUT /storage/ocfsdata')
    unmount = next(i for i, c in enumerate(calls) if c[:2] == ('node4', 'unmount:ocfsdata'))
    stop = next(i for i, c in enumerate(calls) if c[:2] == ('node4', 'units:o2cb-stop'))
    gone = next(i for i, c in enumerate(calls) if c[1] == 'slotwatch')
    first = next(i for i, c in enumerate(calls) if c[1] == 'member')
    assert storage < unmount < stop < gone < first
    assert calls[storage][2] == {'nodes': 'node1,node2,node3'}
    assert [n for n, _d in M.calls_of(e, 'member')] == ['node1', 'node2', 'node3']
    assert all(doc['GONE'] == '4' for _n, doc in M.calls_of(e, 'member'))
    for n in ('node1', 'node2', 'node3'):
        assert M.configfs_nodes(e, n) == ['node1', 'node2', 'node3'] and e.c.nodes[n].mounts == {'ocfsdata': N.DATA}
        assert not any(c[1].startswith(('unmount:', 'units:o2cb-stop')) for c in calls if c[0] == n)


def test_afterwards_the_number_is_retired_and_the_node_is_clean(e):
    fourth = e.c.nodes['node4']
    fourth.trim_states = {'ocfsdata': {'RESULT': 'trimmed'}}
    row = M.run(e, 'node-remove', {'node': 'node4'})
    assert row['state'] == 'done', row
    d = M.domain()
    assert [n['node'] for n in d['nodes']] == ['node1', 'node2', 'node3'] and d['pending'] is None
    assert [(r['number'], r['node'], r['how']) for r in d['retired']] == [(4, 'node4', 'removed')]
    assert d['generation'] == F.generation(d)
    assert '192.0.2.14' not in e.pve.ipsets[SET]['cidrs']
    assert not fourth.online and fourth.mounts == {} and not FF.pegaprox_files(fourth) and fourth.fstab == {}
    # what the node scripts kept for the status went with them
    assert fourth.trim_states == {} and ('node4', 'units:state-discard', None) in e.c.calls
    assert fourth.files[F.O2CB_DEFAULTS] == FF.O2CB_PACKAGE_DEFAULT
    assert fourth.held == set() and fourth.kernel == FF.KERNEL_OWN and fourth.units['ocfs2.service'][0] != 'masked'
    assert fourth.units['pegaprox-ocfs2-retry.timer'][1] == 'inactive'
    teardown = [s['message'] for s in row['steps'] if s['step'] == 'teardown']
    assert any('PegaProx files removed' in m for m in teardown)
    # the remaining nodes name the smaller set alone
    for n in ('node1', 'node2', 'node3'):
        kv = dict(ln.split('=', 1) for ln in e.c.nodes[n].files[F.DOMAIN_CONF].splitlines() if '=' in ln)
        assert kv['CONF_SHA256'] == d['generation']


def test_a_busy_mount_stops_the_job_and_nothing_is_killed(e):
    e.c.nodes['node4'].busy = {'ocfsdata'}
    row = M.run(e, 'node-remove', {'node': 'node4'})
    assert row['state'] == 'failed' and 'Nothing was killed' in row['error'] and 'kvm (4711, root)' in row['error']
    assert 'rolled back' in row['error'], row['error']
    fourth = e.c.nodes['node4']
    assert fourth.online and fourth.mounts == {'ocfsdata': N.DATA}
    assert fourth.units['pegaprox-ocfs2-retry.timer'] == ['enabled', 'active']
    assert fourth.units['pegaprox-ocfs2@ocfsdata.service'][0] == 'enabled'
    assert not any(c[1] in ('units:o2cb-stop', 'member') for c in e.c.calls)
    storage = next(s for s in e.pve.data['/storage'] if s['storage'] == 'ocfsdata')
    assert storage['nodes'] == 'node1,node2,node3,node4'
    assert M.domain()['pending'] is None and len(M.domain()['nodes']) == 4


def test_a_domain_keeps_three_nodes(db, monkeypatch):
    e = M.env(monkeypatch)
    pub = plan(e, 'node-remove', {'node': 'node3'}).public()
    assert [r['code'] for r in pub['refusals']] == ['domain_would_shrink_below_three']
    assert 'Remove as dead' not in pub['refusals'][0]['message']


def test_an_offline_node_is_for_remove_as_dead(e):
    e.pve.data['/nodes'] = [x if x['node'] != 'node4' else dict(x, status='offline') for x in e.pve.data['/nodes']]
    pub = plan(e, 'node-remove', {'node': 'node4'}).public()
    assert [r['code'] for r in pub['refusals']] == ['node_offline'] and 'Remove as dead' in pub['refusals'][0]['message']


def test_a_guest_on_the_node_with_a_disk_there_refuses(e):
    _guest(e, 101, 'node4', {'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,aio=native', 'name': 'g101'})
    pub = plan(e, 'node-remove', {'node': 'node4'}).public()
    assert [r['code'] for r in pub['refusals']] == ['guest_on_node_uses_datastore']
    _guest(e, 101, 'node4', {'scsi0': 'local-lvm:vm-101-disk-0', 'name': 'g101'})
    assert plan(e, 'node-remove', {'node': 'node4'}).ok
    del e.pve.data['/nodes/node4/qemu/101/config']
    pub = plan(e, 'node-remove', {'node': 'node4'}).public()
    assert [r['code'] for r in pub['refusals']] == ['refs_unreadable']


def test_an_fsck_on_the_node_refuses(e):
    e.c.nodes['node4'].fsck_units = {'ocfsdata': 'active'}
    codes = [r['code'] for r in plan(e, 'node-remove', {'node': 'node4'}).public()['refusals']]
    assert 'ocfs2_fsck_running' in codes


def test_an_ha_rule_that_keeps_a_guest_there_is_a_warning(e):
    _guest(e, 102, 'node1', {'virtio0': 'ocfsdata:102/vm-102-disk-0.qcow2', 'name': 'g102'})
    e.pve.data['/cluster/ha/rules'] = [{'rule': 'keep-db', 'type': 'node-affinity', 'nodes': 'node4:2,node1:1',
                                        'resources': 'vm:102'}]
    pub = plan(e, 'node-remove', {'node': 'node4'}).public()
    assert pub['ok'] and 'ha_rule_prefers_node' in {w['code'] for w in pub['warnings']}, pub
