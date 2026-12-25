"""The connection check of an Incus cluster (core/incus_network.py connection_check, GET
.../incus/check): the certificate PegaProx uses and the one it pins, every address PegaProx
dials with its timing, every member through the connection, the versions and the API
extensions; reads only, one check of a cluster at a time, no secret in the report. And the
walk over every route of this part with the gate open: none ends in a 500.

On the lab fake. MK Dec 2026 (#542)
"""
import json

import pytest

from _incus_env import lab_fake
from _incus_infra_env import (CID, S5_ENDPOINTS, _no_claims_left, app_lab, lab, listed, manager,  # noqa: F401
                              mgr)
from pegaprox.core import incus_network, incus_storage
from test_incus_route_gate import _routes, _walk


def _items(report):
    return {i['id']: i for i in report['items']}


def test_the_check_reads_every_address_and_member(mgr, lab):
    lab.set_member('incus-3', status='Offline')
    assert mgr.refresh_cache(force=True)
    lab.clear_calls()
    rep = mgr.connection_check()
    assert rep['cluster_type'] == 'incus' and rep['connected'] is True
    it = _items(rep)
    ident = it['identity']
    assert (ident['status'], ident['name'], ident['restricted']) == ('ok', 'pegaprox', False)
    assert len(ident['fingerprint']) == 16 and ident['expires']
    assert it['server_cert']['status'] == 'ok'
    host = it[f'api:{lab.host}:{lab.port}']
    assert (host['status'], host['member'], host['version']) == ('ok', 'incus-1', '7.0.2') and host['ms'] >= 0
    for m in ('incus-1', 'incus-2'):
        row = it[f'member:{m}']
        assert (row['status'], row['version']) == ('ok', '7.0.2') and 'btrfs' in row['storage_drivers']
    assert (it['member:incus-3']['status'], it['member:incus-3']['hint']) == ('fail', 'member_offline')
    # one address for three members
    assert (it['api_fallbacks']['status'], it['api_fallbacks']['hint']) == ('warn', 'api_no_fallback')
    assert it['versions']['versions'] == ['7.0.2'] and it['versions']['status'] == 'ok'
    assert it['extensions']['status'] == 'ok' and it['extensions']['missing'] == []
    assert rep['summary'] == {'ok': 7, 'warn': 1, 'fail': 1, 'skip': 0}
    # reads only, each member asked through the connection
    assert {c.method for c in lab.calls} == {'GET'}
    assert {c.query.get('target') for c in lab.calls if c.path == '/1.0'} >= {'incus-1', 'incus-2'}
    text = json.dumps(rep)
    assert 'PRIVATE KEY' not in text and 'BEGIN CERTIFICATE' not in text


def test_a_fallback_address_that_does_not_answer_fails_alone(mgr, lab):
    mgr.config.fallback_hosts = ['127.0.0.1:1']
    it = _items(mgr.connection_check())
    assert (it['api:127.0.0.1:1']['status'], it['api:127.0.0.1:1']['hint']) == ('fail', 'api_unreachable')
    assert it[f'api:{lab.host}:{lab.port}']['status'] == 'ok'
    assert 'api_fallbacks' not in it


def test_an_address_that_no_longer_trusts_us_or_shows_another_certificate(mgr, lab):
    lab.untrust(mgr.client_fingerprint)
    it = _items(mgr.connection_check())
    assert it[f'api:{lab.host}:{lab.port}']['hint'] == 'api_untrusted'
    assert it['member:incus-1']['status'] == 'fail'
    lab.replace_server_cert()
    it = _items(mgr.connection_check())
    assert it[f'api:{lab.host}:{lab.port}']['hint'] == 'api_cert_changed'


def test_a_missing_extension_says_what_stops_working(db):
    with lab_fake(incus3='Online', without_extensions=('custom_volume_iso',)) as fake:
        m = manager(fake)
        try:
            ext = _items(m.connection_check())['extensions']
            assert (ext['status'], ext['missing'], ext['affects']) == ('warn', ['custom_volume_iso'], ['ISO uploads'])
        finally:
            m.stop()


def test_members_on_other_versions_and_an_evacuated_one_warn(mgr, lab, monkeypatch):
    lab.set_member('incus-2', status='Evacuated')
    assert mgr.refresh_cache(force=True)
    get = mgr._client.get

    def older(path, **kw):
        got = get(path, **kw)
        if path == '/1.0' and kw.get('target') == 'incus-3':
            got = dict(got, environment=dict(got['environment'], server_version='6.0.5'))
        return got
    monkeypatch.setattr(mgr._client, 'get', older)
    it = _items(mgr.connection_check())
    assert (it['versions']['status'], it['versions']['versions']) == ('warn', ['6.0.5', '7.0.2'])
    assert (it['member:incus-2']['status'], it['member:incus-2']['hint']) == ('warn', 'member_evacuated')


def test_without_a_connection_the_addresses_are_still_probed(mgr, lab):
    mgr.disconnect()
    rep = mgr.connection_check()
    it = _items(rep)
    assert rep['connected'] is False
    assert it[f'api:{lab.host}:{lab.port}']['status'] == 'ok'
    for kind in ('member', 'versions', 'extensions'):
        assert (it[kind]['status'], it[kind]['hint']) == ('skip', 'needs_connection')


def test_without_an_identity_nothing_is_dialled(mgr, lab):
    mgr.disconnect()
    mgr._identity = None
    lab.clear_calls()
    it = _items(mgr.connection_check())
    assert (it['identity']['status'], it['identity']['hint']) == ('fail', 'no_identity')
    assert not any(i.startswith('api:') for i in it) and lab.calls == []


@pytest.mark.parametrize('days,status,hint', [(10, 'warn', 'cert_expires_soon'), (-1, 'fail', 'cert_expired')])
def test_a_certificate_near_its_end_is_named(mgr, monkeypatch, days, status, hint):
    monkeypatch.setattr(incus_network, '_days_left', lambda pem: ('2027-01-01T00:00:00+00:00', days))
    it = _items(mgr.connection_check())
    assert (it['identity']['status'], it['identity']['hint']) == (status, hint)
    assert it['server_cert']['status'] == 'warn'


def test_one_check_of_a_cluster_at_a_time(mgr, lab):
    assert incus_storage.claim(CID, 'check')
    lab.clear_calls()
    r = mgr.connection_check()
    assert (r['success'], r['http_status'], r['code']) == (False, 409, 'INCUS_CHECK_RUNNING')
    assert lab.calls == []
    incus_storage.release(CID, 'check')
    assert mgr.connection_check()['summary']['fail'] == 0


# -- the route ----------------------------------------------------------------------------

def test_the_check_route_answers_the_report_and_audits_it(app_lab, seed, db):
    from test_ha_api import _admin
    api, m, lab = app_lab
    admin = _admin(api, seed)
    r = admin.get(f'/api/clusters/{CID}/incus/check')
    assert r.status_code == 200, r.get_json()
    rep = r.get_json()
    assert rep['cluster_id'] == CID and rep['summary']['fail'] == 0
    rows = db.get_audit_log(limit=10, action='cluster.connection_check')
    assert rows and 'Connection check of lab' in rows[0]['details']
    m.config.paused = True
    r = admin.get(f'/api/clusters/{CID}/incus/check')
    assert r.status_code == 409 and r.get_json()['code'] == 'CLUSTER_PAUSED'


def test_the_check_route_is_for_unconfined_callers_with_cluster_config(app_lab, seed):
    api, m, lab = app_lab
    seed.user('viewer1', role='viewer')
    seed.user('carol', role='user', permissions=['cluster.config'])
    seed.vm_acl(CID, m._cache['guest_keys'][('default', 'vm1')], ['carol'])
    lab.clear_calls()
    for name in ('viewer1', 'carol'):
        client = api.as_user(seed.db.get_user(name) | {'username': name})
        assert client.get(f'/api/clusters/{CID}/incus/check').status_code == 403, name
    assert api.anon().get(f'/api/clusters/{CID}/incus/check').status_code == 401
    assert lab.calls == []


# -- the gate walk ------------------------------------------------------------------------

def test_every_route_of_this_part_runs_with_the_gate_open_and_none_ends_in_a_500(app_lab, seed):
    from test_ha_api import _admin
    api, _m, lab = app_lab
    routes = [r for r in _routes(api.app) if r[2] in S5_ENDPOINTS]
    assert {r[2] for r in routes} == S5_ENDPOINTS
    refused, through, failures = _walk(_admin(api, seed), sorted(routes, key=lambda r: r[1] != 'GET'))
    assert not failures and not refused, (failures, refused)
    # nothing of a walk without arguments made a pool or a network
    assert set(lab.pools) == {'local'} and 'x1' not in lab.networks
