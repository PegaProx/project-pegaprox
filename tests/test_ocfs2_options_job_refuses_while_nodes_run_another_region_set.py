"""The options of a domain (core/ocfs2_flows.py run_domain_options, api/ocfs2.py):

  * domain.conf names the region LUNs the SAN unit waits for at boot, so the HA maintenance
    job writes it only while every node runs the domain as the database has it: a node with
    another cluster.conf, or whose o2cb runs another node or region set, stops it before any
    file is written
  * it goes out in format 2, with the region UUIDs, only while every node runs exactly the
    shipped node scripts; otherwise in format 1
  * HA coverage (ha_expected) and pause on error are the database's, saved at once and audited

MK Dec 2026
"""
import re
import time

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env
import pegaprox.utils.rbac as rbac
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_files as F, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_state


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    return e


def _run(d, value=False):
    run = J.Run(CID, 'domain-options', domain=d['name'], user='root')
    run.start()
    FL.run_domain_options(run, d, value)
    return run.row()


def test_a_node_whose_o2cb_runs_another_region_set_stops_the_job_before_any_write(env):
    d = ocfs2_state.list_domains(CID)[0]
    before = {n: node.files[F.DOMAIN_CONF] for n, node in env.c.nodes.items()}
    env.c.verify_edit['node2'] = lambda lines: [f'configfs {"d" * 64}' if ln.startswith('configfs ') else ln
                                                for ln in lines]
    row = _run(d)
    assert row['state'] == 'failed' and 'node2' in row['error'] and 'region set' in row['error'], row
    assert [s for s in row['steps'] if s['state'] == 'failed'][0]['step'] == 'verify'
    assert not env.c.called('install')
    assert {n: node.files[F.DOMAIN_CONF] for n, node in env.c.nodes.items()} == before
    assert ocfs2_state.list_domains(CID)[0]['ha_maintenance'] is True


def test_a_node_with_another_cluster_conf_stops_it_too(env):
    d = ocfs2_state.list_domains(CID)[0]
    env.c.nodes['node3'].files[F.CLUSTER_CONF] += '\n'
    row = _run(d)
    assert row['state'] == 'failed' and 'node3: cluster.conf' in row['error'], row
    assert not env.c.called('install')


def test_a_node_in_maintenance_with_o2cb_down_still_gets_the_option(env):
    d = ocfs2_state.list_domains(CID)[0]
    down = env.c.nodes['node3']
    del down.mounts['ocfsdata']
    down.online = False
    row = _run(d)
    assert row['state'] == 'done', row
    assert 'HA_MAINTENANCE=0' in down.files[F.DOMAIN_CONF]


def test_format_two_goes_out_only_while_every_node_runs_the_shipped_scripts(env):
    d = ocfs2_state.list_domains(CID)[0]
    assert _run(d)['state'] == 'done'
    regions = ','.join(u for _w, u in F.regions_of(d))
    for node in env.c.nodes.values():
        assert 'FORMAT=2\n' in node.files[F.DOMAIN_CONF] and f'REGION_UUIDS={regions}\n' in node.files[F.DOMAIN_CONF]
    other = env.c.nodes['node2']
    other.files[F.BUNDLE_CONF] = re.sub(r'SHA256=[0-9a-f]{64}', 'SHA256=' + 'f' * 64, other.files[F.BUNDLE_CONF])
    d = ocfs2_state.list_domains(CID)[0]
    assert _run(d, True)['state'] == 'done'
    for node in env.c.nodes.values():
        assert 'FORMAT=1\n' in node.files[F.DOMAIN_CONF] and 'REGION_UUIDS' not in node.files[F.DOMAIN_CONF]
        assert 'HA_MAINTENANCE=1' in node.files[F.DOMAIN_CONF]


# --- the route --------------------------------------------------------------------------------

@pytest.fixture
def client(api, seed, env, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(R, '_busy', set())
    seed.tenant('acme', clusters=[CID])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {}, 'timestamp': time.time(), 'refreshing': False}
    api.set_manager(CID, env.mgr)
    return api.as_user(seed.user('clusterop', role='user', tenant_id='acme', permissions=['cluster.admin']))


URL = f'/api/clusters/{CID}/ocfs2/domain/options'


def test_ha_coverage_and_pause_on_error_are_saved_at_once(client, env, monkeypatch):
    said = []
    monkeypatch.setattr(R, 'log_audit', lambda user, action, text, **kw: said.append((action, text)))
    r = client.put(URL, json={'ha_expected': False, 'pause_on_error': True})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['domain']['options'] == {'aio_autofix': True, 'ha_maintenance': True, 'ha_expected': False,
                                                 'pause_on_error': True}
    d = ocfs2_state.list_domains(CID)[0]
    assert d['ha_expected'] is False and d['pause_on_error'] is True
    assert said == [('ocfs2.domain.options', f'OCFS2 domain {N.CLUSTER}: HA expected for its guests off, '
                                             f'pause new disks on an I/O error on')]
    assert not env.c.called('install') and not env.c.called('verify')
    # the same values again change nothing and audit nothing
    said.clear()
    assert client.put(URL, json={'ha_expected': False}).status_code == 200 and said == []


@pytest.mark.parametrize('body', [{}, {'ha_expected': 'no'}, {'pause_on_error': 1}, {'region_target': 4},
                                  {'ha_expected': True, 'other': True}])
def test_anything_else_is_refused(client, body):
    r = client.put(URL, json=body)
    assert r.status_code == 400 and 'pause_on_error' in r.get_json()['error']
