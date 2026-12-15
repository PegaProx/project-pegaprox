"""A node joins an OCFS2 domain (op node-add, core/ocfs2_members.py) on the made-up cluster:

  * the members change one at a time, in o2cb number order, each checked in configfs before
    the next one is touched; none of them unmounts, stops o2cb or loses a region
  * while they change, each member holds the cluster.conf of the new node set and a
    domain.conf that names the hashes of both sets, so it mounts with either; once the row
    has the node, domain.conf names the new set alone, on every node
  * the new node starts o2cb only after every member knows it, mounts every datastore, and
    the storages are offered on it last, after its mount and probe; the row and the
    generation come after all of that, the change noted before the first member changed
  * the plan names the number, the address, the initiator, the FC ports and the free slots,
    and asks for the password but nothing typed

MK Dec 2026
"""
import hashlib
import re

import pytest

import _ocfs2_fake_members as M
import _ocfs2_node as N
from _ocfs2_flows import plan
from pegaprox.core import ocfs2_eval, ocfs2_files as F, ocfs2_flows as FL, ocfs2_steps

PARAMS = {'node': 'node4', 'packages': False}


@pytest.fixture
def e(db, monkeypatch):
    return M.env(monkeypatch)


def test_the_plan_names_what_joins_and_asks_for_the_password(e):
    p = plan(e, 'node-add', PARAMS)
    pub = p.public()
    assert pub['ok'], pub['refusals']
    f = pub['facts']
    assert (f['node'], f['number'], f['address']) == ('node4', 4, '192.0.2.14')
    assert f['nodes_after'] == ['node1', 'node2', 'node3', 'node4'] and f['free_slots'] == {'ocfsdata': 5}
    assert f['initiator'] == 'iqn.2005-10.org.example:node4' and f['fc_ports'] == ['0x2100000e1e000004']
    assert pub['confirm'] == {'password': True, 'type_text': []}
    ids = [s['id'] for s in pub['steps']]
    assert ids.index('reach') < ids.index('intent') < ids.index('member-node1') < ids.index('member-node2') \
        < ids.index('member-node3') < ids.index('start') < ids.index('datastore-ocfsdata') < ids.index('storage') \
        < ids.index('database') < ids.index('settle')
    assert 'domain_even_size' in {w['code'] for w in pub['warnings']}


def test_the_members_change_one_at_a_time_in_number_order_and_nothing_unmounts(e):
    row = M.run(e, 'node-add', PARAMS)
    assert row['state'] == 'done', row
    # each member is read, written and registered before the next one is touched
    seq = [(n, k) for n, k, _d in e.c.calls if n in ('node1', 'node2', 'node3') and k in ('verify', 'install', 'member')]
    first = seq.index(('node1', 'member'))
    assert seq[first - 2:first + 1] == [('node1', 'verify'), ('node1', 'install'), ('node1', 'member')]
    members = [n for n, k in seq if k == 'member']
    assert members == ['node1', 'node2', 'node3']
    for a, b in (('node1', 'node2'), ('node2', 'node3')):
        assert seq.index((a, 'member')) < seq.index((b, 'verify'), seq.index((a, 'member')))
    for n in ('node1', 'node2', 'node3'):
        kinds = {k for nn, k, _d in e.c.calls if nn == n}
        assert not {k for k in kinds if k.startswith(('unmount:', 'units:o2cb-stop', 'units:stop'))}, kinds
        assert e.c.nodes[n].mounts == {'ocfsdata': N.DATA}
        assert M.configfs_nodes(e, n) == ['node1', 'node2', 'node3', 'node4']
    # the member step asks register, with the regions it must keep and no number that leaves
    for _n, doc in M.calls_of(e, 'member'):
        assert doc['MODE'] == 'register' and 'GONE' not in doc
        assert doc['REGIONS'] == ','.join(f'{w}@{u}' for w, u in zip(N.HB, N.REGIONS))
        assert doc['NODES'].endswith('4:node4:192.0.2.14')


def test_the_new_node_starts_after_every_member_and_the_storage_follows_its_mount(e):
    row = M.run(e, 'node-add', PARAMS)
    assert row['state'] == 'done', row
    calls = e.c.calls
    last_member = max(i for i, c in enumerate(calls) if c[1] == 'member')
    start = next(i for i, c in enumerate(calls) if c[:2] == ('node4', 'units:enable-now:o2cb.service'))
    mount = next(i for i, c in enumerate(calls) if c[:2] == ('node4', 'mount:ocfsdata'))
    probe = next(i for i, c in enumerate(calls) if c[:2] == ('node4', 'probe'))
    storage = next(i for i, c in enumerate(calls) if c[0] == 'pve' and c[1] == 'PUT /storage/ocfsdata')
    assert last_member < start < mount < probe < storage
    assert calls[storage][2] == {'nodes': 'node1,node2,node3,node4'}
    reach = next(i for i, c in enumerate(calls) if c[1] == 'reach')
    first_member = min(i for i, c in enumerate(calls) if c[1] == 'member')
    assert reach < first_member
    fourth = e.c.nodes['node4']
    assert fourth.online and fourth.mounts == {'ocfsdata': N.DATA} and fourth.held == {'ocfs2-tools'}
    assert fourth.units['pegaprox-ocfs2-retry.timer'] == ['enabled', 'active']
    assert fourth.units['pegaprox-ocfs2-trim.timer'] == ['enabled', 'active']
    assert fourth.units['pegaprox-ocfs2-hbwatch.service'] == ['enabled', 'active']
    assert fourth.units['ocfs2.service'][0] == 'masked' and fourth.kernel == {'panic_on_oops': 1, 'panic': 30}
    assert set(F.NODE_FILES) - {F.O2CB_DEFAULTS} <= set(fourth.ledger) | {F.O2CB_DEFAULTS}
    assert '192.0.2.14' in e.pve.ipsets[ocfs2_eval.ipset_name(N.CLUSTER)]['cidrs']


def test_the_row_comes_last_and_the_note_of_the_change_goes_with_it(e):
    seen = []

    def watch(node, script):
        if script == ocfs2_steps.SCRIPTS['member']:
            seen.append(M.domain()['pending'])
    e.c.on_call = watch
    row = M.run(e, 'node-add', PARAMS)
    assert row['state'] == 'done', row
    # every member changed with the add noted, in this job's name
    assert len(seen) == 3 and all(s and s['kind'] == 'add' and s['node'] == 'node4' and s['job_id'] == row['id']
                                  for s in seen)
    d = M.domain()
    assert d['pending'] is None
    assert {n['node']: n['number'] for n in d['nodes']} == {'node1': 1, 'node2': 2, 'node3': 3, 'node4': 4}
    assert d['generation'] == F.generation(d) == hashlib.sha256(e.c.nodes['node1'].files[F.CLUSTER_CONF].encode()).hexdigest()
    steps = M.step_order(row)
    assert steps.index('settle') == len(steps) - 1 and steps.index('database') < steps.index('settle')


def test_domain_conf_names_both_node_sets_during_the_change_and_the_new_one_after(e):
    during = {}

    def watch(node, script):
        if script == ocfs2_steps.SCRIPTS['member']:
            during[node] = e.c.nodes[node].files[F.DOMAIN_CONF]
    e.c.on_call = watch
    old = F.generation(M.domain())
    row = M.run(e, 'node-add', PARAMS)
    assert row['state'] == 'done', row
    new = M.domain()['generation']
    for n, text in during.items():
        kv = dict(ln.split('=', 1) for ln in text.splitlines() if re.match(r'^[A-Z][A-Z0-9_]*=', ln))
        assert kv['FORMAT'] == '2' and kv['CONF_SHA256'] == f'{old},{new}', n
        assert len(kv['CONFIGFS_SHA256'].split(',')) == 2 and kv['HB_WWIDS'] == ','.join(N.HB)
    for n in ('node1', 'node2', 'node3', 'node4'):
        kv = dict(ln.split('=', 1) for ln in e.c.nodes[n].files[F.DOMAIN_CONF].splitlines() if '=' in ln)
        assert kv['FORMAT'] == '2' and kv['CONF_SHA256'] == new, n
        assert kv['REGION_UUIDS'] == ','.join(N.REGIONS)


def test_the_status_reads_the_grown_domain_as_sound(e):
    row = M.run(e, 'node-add', PARAMS)
    assert row['state'] == 'done', row
    d = M.domain()
    nodes = [n['node'] for n in d['nodes']]
    probes = FL._probe(e.mgr, nodes, {n: True for n in nodes}, full=False)
    res = ocfs2_eval.health(FL._domain_target(d), probes, storages=e.pve.data['/storage'],
                            cluster_nodes=e.pve.data['/cluster/config/nodes'])
    bad = {(i['code'], i.get('node')) for i in res['items'] if i['severity'] in ('critical', 'warning')
           and i['code'] in FL.domain_blockers()}
    assert not bad, bad
    p = plan(e, 'datastore-mount', {'storeid': 'ocfsdata'})
    assert p.ok and [i['code'] for i in p.public()['infos']] == ['all_mounted'], p.public()
    assert d['retired'] == [] and d['nodes'][-1]['node'] == 'node4'
