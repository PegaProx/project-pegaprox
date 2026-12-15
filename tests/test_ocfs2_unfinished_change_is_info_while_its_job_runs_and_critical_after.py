"""A node or region change the database holds as pending (ocfs2_eval.pending_items):

  * one item, domain_change_pending: info while the job named in it still runs, critical once
    that job ended without finishing it, and critical while it cannot be told
  * while the nodes stand between the old and the new state (cluster.conf of either
    generation, the old or the new o2cb node list) the differences that explains are not
    alarms of their own; anything outside both states still is
  * every plan on the domain but the one that finishes it refuses, the node scripts may still
    be updated, and the HA maintenance option is not written meanwhile
  * the status shows the change to a cluster admin, and the look tells whether its job runs

MK Dec 2026
"""
import time

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_state

NEW_GEN = 'b' * 64
JOB = '0123456789abcdef'
OLD_SET = tuple(sorted((n, num, ip) for n, (ip, num) in N.NODES.items()))
NEW_SET = tuple(sorted(OLD_SET + (('node4', 4, '192.0.2.14'),)))


def _pending(running, **over):
    p = {'kind': 'add', 'job_id': JOB, 'old_generation': N.CLUSTER_CONF_SHA, 'new_generation': NEW_GEN,
         'at': '2026-12-01T10:00:00+00:00', 'node': 'node4', 'number': 4, 'ip': '192.0.2.14',
         'job_running': running, 'old_set': OLD_SET, 'new_set': NEW_SET}
    p.update(over)
    return p


def _codes(res):
    return {(i['code'], i['severity']) for i in res['items']}


@pytest.mark.parametrize('running,severity', [(True, 'info'), (False, 'critical'), (None, 'critical')])
def test_the_change_is_info_while_its_job_runs_and_critical_after(running, severity):
    res = E.health(dict(N.DOMAIN, pending=_pending(running)), N.domain(full=False))
    got = [i for i in res['items'] if i['code'] == 'domain_change_pending']
    assert [(i['severity'], i['job_id'], i['kind']) for i in got] == [(severity, JOB, 'add')]
    assert 'node4' in got[0]['message']
    assert E.health(N.DOMAIN, N.domain(full=False))['items'] == \
        [i for i in res['items'] if i['code'] != 'domain_change_pending']


def test_the_info_says_until_when_the_claim_of_the_job_runs():
    until = 1796292000
    res = E.health(dict(N.DOMAIN, pending=_pending(True, lease_until=until)), N.domain(full=False))
    got = [i for i in res['items'] if i['code'] == 'domain_change_pending']
    assert [(i['severity'], i['claim_until']) for i in got] == [('info', until)]
    assert 'Its claim runs to 2026-12-03 10:00:00 UTC for now' in got[0]['message']
    assert 'a restart or a failover of PegaProx cut off keeps it until then' in got[0]['message']
    # no end read, or the job is over: nothing about a claim
    for running, lease in ((True, None), (False, until), (None, until)):
        got = [i for i in E.health(dict(N.DOMAIN, pending=_pending(running, lease_until=lease)),
                                   N.domain(full=False))['items'] if i['code'] == 'domain_change_pending']
        assert 'claim_until' not in got[0] and 'claim runs to' not in got[0]['message'], (running, lease)


def test_nodes_between_the_two_states_raise_no_alarm_of_their_own():
    probes = N.domain(full=False, per_node={2: {'conf_sha': NEW_GEN}})
    assert ('cluster_conf_differs', 'critical') in _codes(E.health(N.DOMAIN, probes))
    for running in (True, False):
        codes = {c for c, _s in _codes(E.health(dict(N.DOMAIN, pending=_pending(running)), probes))}
        assert 'cluster_conf_differs' not in codes and 'domain_change_pending' in codes
    # one hash outside both states is still an alarm
    probes = N.domain(full=False, per_node={2: {'conf_sha': NEW_GEN}, 3: {'conf_sha': 'c' * 64}})
    assert ('cluster_conf_differs', 'critical') in _codes(E.health(dict(N.DOMAIN, pending=_pending(True)), probes))


def test_a_node_that_runs_the_new_node_list_is_no_alarm_of_its_own():
    cf = N.bodies(2)['configfs'] + [f'node {N.CLUSTER} node4 4 192.0.2.14 7777 0']
    probes = N.domain(full=False, per_node={2: {'override': {'configfs': cf}}})
    assert ('configfs_nodes_differ', 'critical') in _codes(E.health(N.DOMAIN, probes))
    assert 'configfs_nodes_differ' not in {c for c, _s in _codes(E.health(dict(N.DOMAIN, pending=_pending(True)),
                                                                        probes))}
    # a node list neither state has
    cf = N.bodies(2)['configfs'] + [f'node {N.CLUSTER} node5 5 192.0.2.15 7777 0']
    probes = N.domain(full=False, per_node={2: {'override': {'configfs': cf}}})
    assert ('configfs_nodes_differ', 'critical') in _codes(E.health(dict(N.DOMAIN, pending=_pending(True)), probes))


def test_the_look_names_the_node_lists_of_both_states_and_whether_the_job_runs():
    d = {'cluster_id': CID, 'name': N.CLUSTER, 'threshold': 61, 'datastores': [],
         'nodes': [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in N.NODES.items()],
         'pending': {k: v for k, v in _pending(None).items() if k not in ('job_running', 'old_set', 'new_set')}}
    p = H.pending_of(d, running={JOB})
    assert p['job_running'] is True and p['old_set'] == OLD_SET and p['new_set'] == NEW_SET
    assert H.pending_of(d, running=set())['job_running'] is False
    assert H.pending_of(d)['job_running'] is None
    gone = H.pending_of(dict(d, pending=dict(d['pending'], kind='dead', node='node3')), running=set())
    assert gone['new_set'] == tuple(r for r in OLD_SET if r[0] != 'node3')
    assert H.pending_of(dict(d, pending=None)) is None


# --- plans and jobs against the fake cluster -------------------------------------------------

@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    d = ocfs2_state.list_domains(CID)[0]
    row = {k: v for k, v in _pending(None).items() if k not in ('job_running', 'old_set', 'new_set')}
    row['old_generation'] = d['generation']
    assert ocfs2_state.set_pending(N.CLUSTER, CID, row) is True
    return e


@pytest.mark.parametrize('op,params', [
    ('datastore-mount', {'storeid': 'ocfsdata'}),
    ('datastore-delete', {'storeid': 'ocfsdata'}),
    ('datastore-create', {'wwid': N.FREE, 'storeid': 'ocfsnew', 'slots': 0, 'snapshot_mode': 'internal'}),
    ('datastore-import', {'wwid': N.DATA, 'storeid': 'ocfsdata', 'snapshot_mode': 'internal'}),
    ('domain-delete', {}),
])
def test_every_plan_on_the_domain_refuses_while_the_change_is_open(env, op, params):
    p = plan(env, op, params).public()
    assert [r['code'] for r in p['refusals']] == ['domain_change_pending'], p['refusals']
    assert JOB in p['refusals'][0]['message']
    assert not [c for c in env.c.calls if c[1] != 'probe-health']


def test_the_node_scripts_may_still_be_updated(env):
    assert plan(env, 'scripts-update', {}).ok


def test_a_plan_that_finishes_the_change_passes(env):
    p = FL.Plan('datastore-mount', CID, {'storeid': 'ocfsdata'})
    p.ctx.update(mgr=env.mgr, reads=FL._Reads(env.mgr))
    assert FL._plan_on_domain(p, False, pending_ok=True) is not None and p.ok
    assert FL._plan_on_domain(FL.Plan('x', CID, {}), False) is None


def test_the_ha_maintenance_option_waits_for_the_change(env, monkeypatch):
    d = ocfs2_state.list_domains(CID)[0]
    monkeypatch.setattr(J, 'launch', lambda run, fn, *args: fn(run, *args))
    with pytest.raises(J.Refused) as e:
        FL.start_options(CID, d, False, user='root')
    assert e.value.status == 409 and e.value.code == 'domain_change_pending'
    assert not env.c.called('install')


def test_the_status_shows_the_change_to_a_cluster_admin_only(env):
    views = [{'domain': N.CLUSTER, 'datastores': []}]
    R._status_more(CID, views, None)
    assert views[0]['pending'] == {'kind': 'add', 'node': 'node4', 'job_id': JOB, 'job_running': False}
    ocfs2_state.start_job(CID, 'node-add', f'domain:{N.CLUSTER}', 'test:1', 300, domain=N.CLUSTER)
    jid = ocfs2_state.running_jobs(CID)[0]['id']
    d = ocfs2_state.list_domains(CID)[0]
    ocfs2_state.set_pending(N.CLUSTER, CID, dict(d['pending'], job_id=jid), expect=d['pending'])
    views = [{'domain': N.CLUSTER, 'datastores': []}]
    R._status_more(CID, views, None)
    assert views[0]['pending']['job_running'] is True
    views = [{'domain': N.CLUSTER, 'datastores': []}]
    R._status_more(CID, views, lambda vmid: False)
    assert 'pending' not in views[0]


def test_the_look_hands_health_whether_the_job_runs(env, monkeypatch):
    seen = {}
    real = E.health

    def spy(domain, probes, **kw):
        seen['pending'] = domain.get('pending')
        return real(domain, probes, **kw)
    monkeypatch.setattr(E, 'health', spy)
    monkeypatch.setattr(H, '_opener', env.c.opener)
    monkeypatch.setattr(H, '_cache', {})
    d = ocfs2_state.list_domains(CID)[0]
    t = H._managed_target(d)
    H._look(t, H._Seen(CID, env.mgr))
    assert seen['pending']['job_running'] is False and seen['pending']['job_id'] == JOB
    entry = H._cache[(CID, N.CLUSTER)]
    crit = [i for i in entry['items'] if i['code'] == 'domain_change_pending']
    assert crit and crit[0]['severity'] == 'critical'
    assert time.time() - entry['checked_at'] < 60


def test_the_look_hands_health_until_when_the_claim_of_the_job_runs(env, monkeypatch):
    monkeypatch.setattr(H, '_opener', env.c.opener)
    monkeypatch.setattr(H, '_cache', {})
    ocfs2_state.start_job(CID, 'node-add', f'domain:{N.CLUSTER}', 'gone:1', 300, domain=N.CLUSTER)
    row = ocfs2_state.running_jobs(CID)[0]
    d = ocfs2_state.list_domains(CID)[0]
    ocfs2_state.set_pending(N.CLUSTER, CID, dict(d['pending'], job_id=row['id']), expect=d['pending'])
    H._look(H._managed_target(ocfs2_state.list_domains(CID)[0]), H._Seen(CID, env.mgr))
    got = [i for i in H._cache[(CID, N.CLUSTER)]['items'] if i['code'] == 'domain_change_pending']
    at = time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(row['lease_until']))
    assert [(i['severity'], i['claim_until']) for i in got] == [('info', row['lease_until'])]
    assert f'Its claim runs to {at} for now' in got[0]['message']
