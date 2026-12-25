"""Adding, re-configuring, pausing and deleting an Incus cluster through the routes, against
the protocol fake.

The type is whitelisted (an unknown one built a Proxmox VE manager before); adding needs
cluster.add and is refused on a standby before anything is dialled. A trust token goes
only to the server whose certificate it names and is told apart from a cluster added
already by that fingerprint before it is spent; the manual way pins the certificate the
admin confirmed and adds once Incus trusts the certificate PegaProx showed. Neither the
token nor the key is ever answered. A re-configure keeps the identity and the pin, or
enrols anew with a token and takes the old certificate out of the trust store; a delete
takes it out as well.

MK Dec 2026 (#542)
"""
import logging

import pytest

import pegaprox.globals as ppglobals
from _incus_env import stop_incus_managers, wait_for
from _incus_fake import IncusFake
from pegaprox.core import incus_identity as idn
from pegaprox.core.incus import IncusManager
from test_ha_api import ADMIN_PW, _admin, _standby_of_active, ha_env  # noqa: F401 - ha_env is a fixture


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_instance('web1')
    yield f
    f.stop()


@pytest.fixture
def incus_api(api):
    yield api
    stop_incus_managers(ppglobals.cluster_managers)


def _body(fake, **over):
    body = {'cluster_type': 'incus', 'name': 'lab', 'host': fake.host, 'api_port': fake.port}
    body.update(over)
    return body


def _add(client, fake, **over):
    over.setdefault('trust_token', fake.issue_token('pegaprox-lab'))
    return client.post('/api/clusters', json=_body(fake, **over))


def _secretless(resp, *secrets):
    text = resp.get_data(as_text=True)
    assert 'PRIVATE KEY' not in text
    for s in secrets:
        assert s not in text


def _token_secret(token):
    import base64
    import json
    return json.loads(base64.b64decode(token))['secret']


# --- the type ----------------------------------------------------------------------------------

@pytest.mark.parametrize('ctype', ['esxi', 'Incus', 'incus ', 'vmware', 7, ['incus'], {}])
def test_an_unknown_type_is_refused_and_nothing_is_built(api, seed, db, ctype):
    admin = _admin(api, seed)
    r = admin.post('/api/clusters', json={'name': 'x', 'host': '192.0.2.1', 'user': 'root@pam',
                                          'pass': 'pw', 'cluster_type': ctype})
    assert r.status_code == 400, r.data
    assert r.get_json()['code'] == 'UNKNOWN_CLUSTER_TYPE'
    assert dict(ppglobals.cluster_managers) == {} and db.get_all_clusters() == {}


def test_the_known_types_pass_the_whitelist(api, seed, monkeypatch):
    """Counterproof: a Proxmox VE body gets to its connection test."""
    from pegaprox.core import manager as manager_mod
    monkeypatch.setattr(manager_mod.PegaProxManager, 'connect_to_proxmox', lambda self: False)
    admin = _admin(api, seed)
    for body in ({}, {'cluster_type': 'proxmox'}):
        r = admin.post('/api/clusters', json=dict({'name': 'x', 'host': '192.0.2.1', 'user': 'root@pam',
                                                   'pass': 'pw'}, **body))
        assert r.status_code == 400 and 'Failed to connect' in r.get_json()['error'], r.data


def test_a_start_leaves_a_row_of_an_unknown_type_alone(db, monkeypatch):
    import pegaprox.app as app_mod
    from pegaprox.core.config import load_config
    db.save_cluster('c9', {'name': 'odd', 'host': '192.0.2.9', 'user': 'root', 'pass': 'pw',
                           'cluster_type': 'esxi'})
    ppglobals.cluster_managers.clear()
    try:
        app_mod._start_managers(load_config(), only=())
        assert 'c9' not in ppglobals.cluster_managers
        assert db.get_cluster('c9')['cluster_type'] == 'esxi'
    finally:
        ppglobals.cluster_managers.clear()


# --- who may add -------------------------------------------------------------------------------

def test_adding_and_probing_need_cluster_add(api, seed, fake):
    seed.user('viewer1', role='viewer')
    client = api.as_user(seed.db.get_user('viewer1') | {'username': 'viewer1'})
    token = fake.issue_token()
    assert client.post('/api/clusters', json=_body(fake, trust_token=token)).status_code == 403
    assert client.post('/api/clusters/incus/probe', json={'host': fake.host, 'api_port': fake.port}
                       ).status_code == 403
    assert fake.calls == [] and fake.trusted == {}


def test_a_standby_refuses_the_add_and_the_probe_before_anything_is_dialled(ha_env, seed, fake):
    admin = _admin(ha_env.api, seed)
    _standby_of_active(ha_env)
    for path, body in (('/api/clusters', _body(fake, trust_token=fake.issue_token())),
                       ('/api/clusters/incus/probe', {'host': fake.host, 'api_port': fake.port})):
        r = admin.post(path, json=body)
        assert r.status_code == 409 and r.get_json()['code'] == 'HA_STANDBY', (path, r.data)
    assert fake.calls == [] and fake.trusted == {} and dict(ppglobals.cluster_managers) == {}


def test_loopback_is_for_an_admin_and_link_local_for_nobody(incus_api, seed, fake):
    seed.user('ops', role='user', permissions=['cluster.add'])
    ops = incus_api.as_user(seed.db.get_user('ops') | {'username': 'ops'})
    r = _add(ops, fake)
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_BAD_HOST', r.data
    admin = _admin(incus_api, seed)
    for path in ('/api/clusters', '/api/clusters/incus/probe'):
        r = admin.post(path, json=_body(fake, host='169.254.169.254', trust_token=fake.issue_token()))
        assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_BAD_HOST', (path, r.data)
    assert fake.calls == []


# --- with a trust token ------------------------------------------------------------------------

def test_adding_with_a_token(incus_api, seed, fake, db, caplog):
    caplog.set_level(logging.DEBUG)
    admin = _admin(incus_api, seed)
    token = fake.issue_token('pegaprox-lab')
    r = _add(admin, fake, trust_token=token)

    assert r.status_code == 201, r.data
    out = r.get_json()
    cid = out['id']
    _secretless(r, token, _token_secret(token))
    assert out['server_fingerprint'] == fake.fingerprint and out['cert_name'] == 'pegaprox-lab'
    assert out['restricted'] is False and out['server_version'] == '7.0.1' and out['clustered'] is True
    assert out['addresses'] == [{'host': fake.host, 'port': fake.port, 'ok': True, 'reason': ''}]
    # the manager runs, connected with the certificate Incus now trusts
    mgr = ppglobals.cluster_managers[cid]
    assert isinstance(mgr, IncusManager) and mgr.running and mgr.is_connected
    assert out['client_fingerprint'] == mgr.client_fingerprint and mgr.client_fingerprint in fake.trusted
    assert len(fake.calls_to('/1.0/certificates', 'POST')) == 1
    # what is stored: the row, and the key sealed
    row = db.get_cluster(cid)
    assert (row['cluster_type'], row['host'], row['api_port'], row['user'], row['pass']) == \
        ('incus', fake.host, fake.port, 'pegaprox-lab', '')
    assert db.incus_get_identity(cid)['server_fingerprint'] == fake.fingerprint
    sealed = db.conn.execute('SELECT client_key_encrypted FROM incus_identities WHERE cluster_id = ?',
                             (cid,)).fetchone()[0]
    assert sealed.startswith('aes256:')
    # the list shows it, and the log holds neither token nor key
    listed = [c for c in admin.get('/api/clusters').get_json() if c['id'] == cid]
    assert listed and listed[0]['cluster_type'] == 'incus' and listed[0]['connected'] is True
    assert token not in caplog.text and _token_secret(token) not in caplog.text
    assert 'PRIVATE KEY' not in caplog.text
    audit = db.conn.execute("SELECT details FROM audit_log WHERE action = 'cluster.added'").fetchall()
    assert any('Added Incus cluster: lab' in a[0] for a in audit)


def test_the_same_cluster_is_told_by_its_certificate_before_the_token_is_spent(incus_api, seed, fake):
    admin = _admin(incus_api, seed)
    first = _add(admin, fake)
    assert first.status_code == 201, first.data
    r = _add(admin, fake, name='again')
    assert r.status_code == 409, r.data
    assert r.get_json()['code'] == 'cluster_already_added'
    assert r.get_json()['existing_cluster'] == {'id': first.get_json()['id'], 'name': 'lab'}
    assert len(fake.calls_to('/1.0/certificates', 'POST')) == 1
    assert len(ppglobals.cluster_managers) == 1


def test_a_token_of_another_server_goes_nowhere(incus_api, seed, fake):
    admin = _admin(incus_api, seed)
    with IncusFake() as other:
        token = other.issue_token()
        r = _add(admin, fake, trust_token=token)
        assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_FINGERPRINT_MISMATCH', r.data
        assert fake.calls == [] and other.calls == []
        _secretless(r, token, _token_secret(token))


def test_an_expired_and_a_used_token_are_refused(incus_api, seed, fake):
    admin = _admin(incus_api, seed)
    r = _add(admin, fake, trust_token=fake.issue_token(expired=True))
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_TOKEN_REFUSED', r.data
    assert fake.calls == []

    token = fake.issue_token()
    first = _add(admin, fake, trust_token=token)
    assert first.status_code == 201
    assert admin.delete(f"/api/clusters/{first.get_json()['id']}").status_code == 200
    r = _add(admin, fake, trust_token=token)
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_TOKEN_REFUSED', r.data
    assert ppglobals.cluster_managers == {}


@pytest.mark.parametrize('body,why', [
    ({'trust_token': ''}, 'either trust_token or enrol_id'),
    ({'trust_token': 'x', 'enrol_id': 'y'}, 'either trust_token or enrol_id'),
    ({'trust_token': 42}, 'trust_token must be text'),
    ({'name': ''}, 'Missing required field: name'),
    ({'api_port': 'x'}, 'api_port must be a port number'),
    ({'api_port': 70000}, 'api_port must be a port number'),
    ({'host': 'a/b'}, 'host must be'),
    ({'host': 'https://h'}, 'host must be'),
    ({'ssh_user': '-oProxyCommand=x'}, 'ssh_user'),
    ({'check_interval': 0}, 'check_interval'),
])
def test_a_bad_body_is_refused_before_anything_is_dialled(incus_api, seed, fake, body, why):
    admin = _admin(incus_api, seed)
    body = dict({'trust_token': fake.issue_token()}, **body)
    r = admin.post('/api/clusters', json=_body(fake, **body))
    assert r.status_code == 400 and why in r.get_json()['error'], r.data
    assert fake.calls == []


# --- the manual way ----------------------------------------------------------------------------

def test_the_manual_way(incus_api, seed, fake, db):
    admin = _admin(incus_api, seed)
    probe = admin.post('/api/clusters/incus/probe', json={'host': fake.host, 'api_port': fake.port})
    assert probe.status_code == 200, probe.data
    p = probe.get_json()
    _secretless(probe)
    assert p['fingerprint'] == fake.fingerprint and p['auth'] == 'untrusted'
    assert p['client_fingerprint'] == idn.fingerprint(p['client_certificate']) and p['enrol_id']
    assert 'server_version' not in p

    manual = {'enrol_id': p['enrol_id'], 'server_fingerprint': p['fingerprint']}
    r = admin.post('/api/clusters', json=_body(fake, **manual))
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_UNTRUSTED', r.data

    # the admin runs `incus config trust add-certificate` with it
    fake.trust(p['client_certificate'], name='pegaprox-manual')
    again = admin.post('/api/clusters/incus/probe', json={'host': fake.host, 'api_port': fake.port,
                                                          'enrol_id': p['enrol_id']}).get_json()
    assert again['auth'] == 'trusted' and again['server_name'] == 'incus1'
    assert again['client_fingerprint'] == p['client_fingerprint'] and again['enrol_id'] == p['enrol_id']

    # a fingerprint the admin did not confirm, and an enrol id of somebody else
    wrong = dict(manual, server_fingerprint='ab' * 32)
    r = admin.post('/api/clusters', json=_body(fake, **wrong))
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_FINGERPRINT_MISMATCH', r.data
    seed.user('root2', role='admin')
    other = incus_api.as_user(seed.db.get_user('root2') | {'username': 'root2'})
    r = other.post('/api/clusters', json=_body(fake, **manual))
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_ENROL_EXPIRED', r.data

    r = admin.post('/api/clusters', json=_body(fake, **manual))
    assert r.status_code == 201, r.data
    out = r.get_json()
    assert out['client_fingerprint'] == p['client_fingerprint'] and out['cert_name'] == 'pegaprox-manual'
    assert out['addresses'] == []
    assert ppglobals.cluster_managers[out['id']].is_connected
    # taken: the same enrol id adds nothing more
    r = admin.post('/api/clusters', json=_body(fake, **manual))
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_ENROL_EXPIRED'


# --- the cluster once added --------------------------------------------------------------------

def _added(client, fake):
    r = _add(client, fake)
    assert r.status_code == 201, r.data
    return r.get_json()['id']


def test_the_export_carries_the_certificates_and_no_key(incus_api, seed, fake):
    admin = _admin(incus_api, seed)
    cid = _added(admin, fake)
    r = admin.get(f'/api/clusters/{cid}/config/export')
    assert r.status_code == 200, r.data
    _secretless(r)
    out = r.get_json()
    assert out['cluster_type'] == 'incus' and out['api_port'] == fake.port
    assert out['incus']['server_fingerprint'] == fake.fingerprint
    assert out['incus']['client_certificate'].startswith('-----BEGIN CERTIFICATE-----')


def test_reconfigure_keeps_the_identity_or_enrols_anew(incus_api, seed, fake, db):
    admin = _admin(incus_api, seed)
    cid = _added(admin, fake)
    old = ppglobals.cluster_managers[cid]
    old_fp = old.client_fingerprint

    def send(**body):
        return admin.post(f'/api/clusters/{cid}/reconfigure',
                          json=dict({'current_password': ADMIN_PW, 'host': fake.host, 'api_port': fake.port},
                                    **body))
    assert send(current_password='wrong').status_code == 401

    r = send(name='lab2')
    assert r.status_code == 200, r.data
    assert r.get_json()['re_enrolled'] is False and r.get_json()['client_fingerprint'] == old_fp
    now = ppglobals.cluster_managers[cid]
    assert now is not old and now.is_connected and now.config.name == 'lab2' and not old.running
    assert old_fp in fake.trusted

    # another type is refused
    r = send(cluster_type='proxmox', user='root@pam', **{'pass': 'pw'})
    assert r.status_code == 400 and r.get_json()['code'] == 'CLUSTER_TYPE_FIXED'

    # a host with another certificate: the pin holds, nothing changes
    with IncusFake() as other:
        r = send(host=other.host, api_port=other.port)
        assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_CERT_CHANGED', r.data
    assert ppglobals.cluster_managers[cid] is now and now.is_connected
    # the manager re-configure built and dropped does not take the gate along
    import gc
    gc.collect()
    r = admin.get(f'/api/clusters/{cid}/ceph/mirror/overview')
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'

    # enrolled anew: the new certificate is stored, the old one leaves the trust store
    token = fake.issue_token('pegaprox-new')
    r = send(trust_token=token)
    assert r.status_code == 200, r.data
    out = r.get_json()
    _secretless(r, token)
    assert out['re_enrolled'] is True and out['old_certificate_removed'] is True
    new_fp = out['client_fingerprint']
    assert new_fp != old_fp and new_fp in fake.trusted and old_fp not in fake.trusted
    assert idn.fingerprint(db.incus_get_identity(cid)['client_cert_pem']) == new_fp
    assert db.get_cluster(cid)['user'] == 'pegaprox-new'
    assert ppglobals.cluster_managers[cid].is_connected


def test_pause_and_resume(incus_api, seed, fake):
    admin = _admin(incus_api, seed)
    cid = _added(admin, fake)
    mgr = ppglobals.cluster_managers[cid]
    r = admin.post(f'/api/clusters/{cid}/pause', json={'note': 'member swap'})
    assert r.status_code == 200, r.data
    assert not mgr.running and not mgr.is_connected and mgr.connect() is False

    r = admin.post(f'/api/clusters/{cid}/resume')
    assert r.status_code == 200, r.data
    fresh = ppglobals.cluster_managers[cid]
    assert fresh is not mgr and isinstance(fresh, IncusManager)
    assert wait_for(lambda: fresh.is_connected), fresh.connection_error


def test_a_delete_takes_the_certificate_out_of_the_trust_store(incus_api, seed, fake, db):
    admin = _admin(incus_api, seed)
    cid = _added(admin, fake)
    fp = ppglobals.cluster_managers[cid].client_fingerprint
    r = admin.delete(f'/api/clusters/{cid}')
    assert r.status_code == 200 and 'incus_trust_left' not in r.get_json()
    assert fp not in fake.trusted and db.incus_get_identity(cid) is None
    assert cid not in ppglobals.cluster_managers and db.get_cluster(cid) is None


def test_a_restricted_certificate_left_in_the_trust_store_is_named_in_the_answer(incus_api, seed, fake, db):
    """Incus 7.0 refuses a restricted certificate removing itself (403 "Certificate is
    restricted", lab 23.12.): the delete goes on and says which one stays, for the admin."""
    admin = _admin(incus_api, seed)
    fake.add_project('tenant-a')
    r = _add(admin, fake, trust_token=fake.issue_token('pegaprox-tenant', restricted=True, projects=['tenant-a']))
    assert r.status_code == 201, r.data
    cid = r.get_json()['id']
    fp = ppglobals.cluster_managers[cid].client_fingerprint

    r = admin.delete(f'/api/clusters/{cid}')

    assert r.status_code == 200, r.data
    assert r.get_json()['incus_trust_left'] == {'cert_name': 'pegaprox-tenant', 'fingerprint': fp[:12]}
    # still in Incus' trust store, gone from PegaProx
    assert fp in fake.trusted and db.get_cluster(cid) is None and db.incus_get_identity(cid) is None


def test_an_edit_takes_the_incus_settings_and_nothing_else(incus_api, seed, fake):
    admin = _admin(incus_api, seed)
    cid = _added(admin, fake)
    mgr = ppglobals.cluster_managers[cid]
    # MK Dec 2026 - phase 3a: the SSH key is one of them now (test_incus_ssh_key_setting.py)
    # MK Dec 2026 - phase 3b: and the balancer's (test_incus_balancer_routes.py); containers never move (D12)
    r = admin.put(f'/api/clusters/{cid}', json={'name': 'renamed', 'check_interval': 60, 'balance_containers': True,
                                                'api_token_user': 'root@pam!t'})
    assert r.status_code == 200, r.data
    assert r.get_json()['updated_fields'] == ['check_interval', 'name']
    assert (mgr.config.name, mgr.config.check_interval, mgr.config.balance_containers) == ('renamed', 60, False)
    assert mgr.config.api_token_user == ''

    r = admin.patch(f'/api/clusters/{cid}/config', json={'fallback_hosts': ['10.0.0.2', '[2001:db8::2]:8443']})
    assert r.status_code == 200 and mgr.config.fallback_hosts == ['10.0.0.2', '[2001:db8::2]:8443']
    for bad in ({'host': '169.254.169.254'}, {'fallback_hosts': ['169.254.169.254']},
                {'fallback_hosts': ['a/b']}, {'name': ''}, {'check_interval': 'x'}):
        r = admin.put(f'/api/clusters/{cid}', json=bad)
        assert r.status_code == 400, (bad, r.data)
    assert mgr.config.name == 'renamed'


def test_a_probe_keeps_few_certificates_per_caller(incus_api, seed, fake):
    import pegaprox.api.clusters as clusters_api
    clusters_api._incus_pending.clear()
    admin = _admin(incus_api, seed)
    ids = [admin.post('/api/clusters/incus/probe', json={'host': fake.host, 'api_port': fake.port}
                      ).get_json()['enrol_id'] for _ in range(clusters_api.INCUS_PENDING_PER_USER + 2)]
    assert len(set(ids)) == len(ids)
    kept = [k for k, v in clusters_api._incus_pending.items() if v['user'] == 'root']
    assert kept == ids[-clusters_api.INCUS_PENDING_PER_USER:]
    # the key of none of them went anywhere: nothing but GET /1.0 reached the server
    assert {(c.method, c.path) for c in fake.calls} == {('GET', '/1.0')}
    clusters_api._incus_pending.clear()


def test_an_add_refused_at_the_last_step_takes_its_certificate_back(incus_api, seed, fake, db, monkeypatch):
    """Two adds of one cluster connect side by side; the one that comes second to the lock,
    and one whose identity cannot be stored, leave no certificate in the trust store."""
    import pegaprox.api.clusters as clusters_api
    admin = _admin(incus_api, seed)
    real = clusters_api._incus_added_refusal
    calls = []

    def second_time_taken(fp, exclude=None):
        calls.append(fp)
        if len(calls) == 2:
            from flask import jsonify
            return jsonify({'error': 'taken meanwhile', 'code': 'cluster_already_added'}), 409
        return real(fp, exclude)
    monkeypatch.setattr(clusters_api, '_incus_added_refusal', second_time_taken)
    r = _add(admin, fake)
    assert r.status_code == 409, r.data
    assert fake.trusted == {} and ppglobals.cluster_managers == {} and db.incus_server_fingerprints() == {}
    monkeypatch.setattr(clusters_api, '_incus_added_refusal', real)

    def unwritable(*a, **k):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(db, 'incus_save_identity', unwritable)
    r = _add(admin, fake)
    assert r.status_code == 500, r.data
    assert fake.trusted == {} and ppglobals.cluster_managers == {}


def test_a_re_enrol_refused_at_the_last_step_keeps_the_old_certificate(incus_api, seed, fake, db, monkeypatch):
    admin = _admin(incus_api, seed)
    cid = _added(admin, fake)
    old_fp = ppglobals.cluster_managers[cid].client_fingerprint

    def unwritable(*a, **k):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(db, 'incus_save_identity', unwritable)
    r = admin.post(f'/api/clusters/{cid}/reconfigure', json={
        'current_password': ADMIN_PW, 'host': fake.host, 'api_port': fake.port,
        'trust_token': fake.issue_token('pegaprox-new')})
    assert r.status_code == 500, r.data
    assert list(fake.trusted) == [old_fp]
    assert ppglobals.cluster_managers[cid].client_fingerprint == old_fp
    assert ppglobals.cluster_managers[cid].is_connected


# MK Dec 2026 - two adds of one enrol id, and a row that is not stored -------------------------

def test_two_adds_of_one_enrol_id_leave_the_one_added_trusted(incus_api, seed, fake, monkeypatch):
    """The second add of an enrol id that is on its way gets no certificate: it would build a
    manager on the same one, and its refusal as the duplicate took that certificate out of the
    trust store under the cluster just added."""
    import pegaprox.api.clusters as clusters_api
    admin = _admin(incus_api, seed)
    p = admin.post('/api/clusters/incus/probe', json={'host': fake.host, 'api_port': fake.port}).get_json()
    fake.trust(p['client_certificate'], name='pegaprox-manual')
    manual = {'enrol_id': p['enrol_id'], 'server_fingerprint': p['fingerprint']}
    real = clusters_api.incus_client.probe_certificate
    inner, started = [], []

    def probe_while_another_adds(host, port, *a, **k):
        if not started:
            started.append(1)
            # the second add lands while the first one is with Incus
            inner.append(admin.post('/api/clusters', json=_body(fake, name='again', **manual)))
        return real(host, port, *a, **k)
    monkeypatch.setattr(clusters_api.incus_client, 'probe_certificate', probe_while_another_adds)
    r = admin.post('/api/clusters', json=_body(fake, **manual))

    assert inner and inner[0].status_code == 400 and inner[0].get_json()['code'] == 'INCUS_ENROL_EXPIRED', \
        inner[0].data
    assert r.status_code == 201, r.data
    cid = r.get_json()['id']
    assert list(ppglobals.cluster_managers) == [cid]
    assert p['client_fingerprint'] in fake.trusted and ppglobals.cluster_managers[cid].is_connected


def test_a_probe_does_not_put_back_a_certificate_an_add_claimed(incus_api, seed, fake, monkeypatch):
    """A probe again with the enrol id while an add claims it: the probe looked the
    certificate up, the add claimed it, and the probe put it back under the same id, for a
    second add to build a manager on the certificate the first one holds."""
    import pegaprox.api.clusters as clusters_api
    admin = _admin(incus_api, seed)
    p = admin.post('/api/clusters/incus/probe', json={'host': fake.host, 'api_port': fake.port}).get_json()
    claimed = []
    real_for = clusters_api._incus_pending_for

    def an_add_claims_it_meanwhile(enrol_id, user, claim=False):
        got = real_for(enrol_id, user, claim=claim)
        if not claim and got is not None:
            claimed.append(real_for(enrol_id, user, claim=True))
        return got
    monkeypatch.setattr(clusters_api, '_incus_pending_for', an_add_claims_it_meanwhile)
    real_touch = clusters_api._incus_pending_touch

    def touch_after_a_claim(enrol_id, user, host, port):
        claimed.append(real_for(enrol_id, user, claim=True))
        return real_touch(enrol_id, user, host, port)
    monkeypatch.setattr(clusters_api, '_incus_pending_touch', touch_after_a_claim)

    again = admin.post('/api/clusters/incus/probe', json={'host': fake.host, 'api_port': fake.port,
                                                           'enrol_id': p['enrol_id']}).get_json()

    assert claimed and claimed[0] is not None
    # the claimed one stays the add's: a new id and certificate for this probe
    assert again['enrol_id'] != p['enrol_id']
    assert again['client_fingerprint'] != p['client_fingerprint']
    assert p['enrol_id'] not in clusters_api._incus_pending


def test_a_probe_again_keeps_its_certificate(incus_api, seed, fake):
    admin = _admin(incus_api, seed)
    p = admin.post('/api/clusters/incus/probe', json={'host': fake.host, 'api_port': fake.port}).get_json()
    again = admin.post('/api/clusters/incus/probe', json={'host': fake.host, 'api_port': fake.port,
                                                           'enrol_id': p['enrol_id']}).get_json()
    assert (again['enrol_id'], again['client_fingerprint']) == (p['enrol_id'], p['client_fingerprint'])


def test_an_add_refused_before_incus_trusts_it_keeps_its_enrol_id(incus_api, seed, fake):
    """Counterproof of the claim: an add refused because Incus does not trust the certificate
    yet gives it back, the admin trusts it and adds with the same enrol id."""
    admin = _admin(incus_api, seed)
    p = admin.post('/api/clusters/incus/probe', json={'host': fake.host, 'api_port': fake.port}).get_json()
    manual = {'enrol_id': p['enrol_id'], 'server_fingerprint': p['fingerprint']}
    r = admin.post('/api/clusters', json=_body(fake, **manual))
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_UNTRUSTED', r.data
    fake.trust(p['client_certificate'], name='pegaprox-manual')
    assert admin.post('/api/clusters', json=_body(fake, **manual)).status_code == 201


def test_a_refused_manager_leaves_a_certificate_a_cluster_holds(incus_api, seed, fake):
    import pegaprox.api.clusters as clusters_api
    from pegaprox.core.managers import build_manager
    admin = _admin(incus_api, seed)
    cid = _added(admin, fake)
    mgr = ppglobals.cluster_managers[cid]
    fp = mgr.client_fingerprint
    twin = build_manager('inc0twin', mgr.config, 'incus', identity=dict(mgr._identity))
    assert twin.client_fingerprint == fp

    clusters_api._incus_drop(twin)

    assert fp in fake.trusted and not twin.is_connected
    # Incus still lets the cluster in
    assert mgr.connect(), mgr.connection_error


def _unwritable_rows(db, monkeypatch):
    def unwritable(*a, **k):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(db, 'save_cluster', unwritable)


def test_a_stop_between_the_two_writes_finds_the_old_pair(incus_api, seed, fake, db, monkeypatch):
    """The new identity and the row of a re-enrolment are one transaction: what another
    connection sees (a start after the process stopped there) while the row is written is the
    old certificate. Committed first, the new certificate and pin stood beside the old address."""
    import gevent
    admin = _admin(incus_api, seed)
    cid = _added(admin, fake)
    old_fp = ppglobals.cluster_managers[cid].client_fingerprint
    real = db.save_cluster
    seen = []

    def save_cluster(cluster_id, data):
        # a connection of its own: the greenlet's is another one
        seen.append(gevent.spawn(lambda: idn.fingerprint(db.incus_get_identity(cid)['client_cert_pem'])).get())
        return real(cluster_id, data)
    monkeypatch.setattr(db, 'save_cluster', save_cluster)
    r = admin.post(f'/api/clusters/{cid}/reconfigure', json={
        'current_password': ADMIN_PW, 'host': fake.host, 'api_port': fake.port, 'name': 'lab2',
        'trust_token': fake.issue_token('pegaprox-new')})

    assert r.status_code == 200, r.data
    assert seen == [old_fp]
    new_fp = ppglobals.cluster_managers[cid].client_fingerprint
    assert new_fp != old_fp and idn.fingerprint(db.incus_get_identity(cid)['client_cert_pem']) == new_fp


def test_a_new_cluster_is_not_seen_before_its_row(incus_api, seed, fake, db, monkeypatch):
    import gevent
    admin = _admin(incus_api, seed)
    real = db.save_cluster
    seen = []

    def save_cluster(cluster_id, data):
        seen.append(gevent.spawn(lambda: db.incus_server_fingerprints()).get())
        return real(cluster_id, data)
    monkeypatch.setattr(db, 'save_cluster', save_cluster)

    assert _add(admin, fake).status_code == 201
    assert seen == [{}]


def test_a_failed_row_and_a_failed_restore_still_leave_the_old_certificate(incus_api, seed, fake, db,
                                                                          monkeypatch):
    """The rollback alone takes the new identity out: with the row and the restore of the old
    one failing, the old certificate is stored and trusted, the new one taken back."""
    import pegaprox.api.clusters as clusters_api
    admin = _admin(incus_api, seed)
    cid = _added(admin, fake)
    old_fp = ppglobals.cluster_managers[cid].client_fingerprint
    _unwritable_rows(db, monkeypatch)
    monkeypatch.setattr(clusters_api, '_incus_restore_identity', lambda *a, **k: False)
    r = admin.post(f'/api/clusters/{cid}/reconfigure', json={
        'current_password': ADMIN_PW, 'host': fake.host, 'api_port': fake.port, 'name': 'lab2',
        'trust_token': fake.issue_token('pegaprox-new')})

    assert r.status_code == 500, r.data
    assert idn.fingerprint(db.incus_get_identity(cid)['client_cert_pem']) == old_fp
    assert list(fake.trusted) == [old_fp]


def test_an_add_whose_row_is_not_stored_is_undone(incus_api, seed, fake, db, monkeypatch):
    """save_config logs a row that fails and answers True: the add answered 201 for a cluster
    gone at the next start, its certificate left trusted and its identity stored."""
    admin = _admin(incus_api, seed)
    _unwritable_rows(db, monkeypatch)
    r = _add(admin, fake)
    assert r.status_code == 500, r.data
    assert ppglobals.cluster_managers == {} and fake.trusted == {} and db.incus_server_fingerprints() == {}


@pytest.mark.parametrize('with_token', [False, True])
def test_a_reconfigure_whose_row_is_not_stored_changes_nothing(incus_api, seed, fake, db, monkeypatch, with_token):
    """The old manager keeps running, and with a token the old certificate stays trusted and
    stored: it left the trust store before the unchecked save."""
    admin = _admin(incus_api, seed)
    cid = _added(admin, fake)
    old = ppglobals.cluster_managers[cid]
    old_fp = old.client_fingerprint
    _unwritable_rows(db, monkeypatch)
    body = {'current_password': ADMIN_PW, 'host': fake.host, 'api_port': fake.port, 'name': 'lab2'}
    if with_token:
        body['trust_token'] = fake.issue_token('pegaprox-new')
    r = admin.post(f'/api/clusters/{cid}/reconfigure', json=body)

    assert r.status_code == 500, r.data
    assert ppglobals.cluster_managers[cid] is old and old.running and old.is_connected
    assert old.config.name == 'lab' and db.get_cluster(cid)['name'] == 'lab'
    assert list(fake.trusted) == [old_fp]
    assert idn.fingerprint(db.incus_get_identity(cid)['client_cert_pem']) == old_fp
