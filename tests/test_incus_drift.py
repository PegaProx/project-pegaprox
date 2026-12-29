"""Drift detection of an Incus cluster (core/incus_drift.py, api/drift.py), phase 4b (#542).

  * one list per kind, recursion and all projects (a restricted certificate: project by
    project), never a call per guest; kinds incus_instance, incus_profile, incus_project,
    incus_network and incus_storage_pool, flat snapshots
  * volatile.* and image.* are left out; the values of cloud-init.*, user.*, environment.*
    and of any key that names a credential go in as a digest, so a change is still a change
    and no value reaches a baseline or an event
  * what did not answer is never read as removed: a list that failed (its kind), an
    instance listed without its config (its member is offline), a project of a restricted
    certificate
  * the routes: status by the Incus kinds, no policy checks yet (INCUS_NO_POLICY), the kind
    filter of the events, the baseline reset keeps what was not read
  * a Proxmox VE cluster keeps its fetch, its kinds and its policy

Against the protocol fake of the lab (tests/_incus_fake.py). MK Dec 2026
"""
import json
import types

import pytest

import pegaprox.globals as ppglobals
from _incus_env import lab_fake, manager_from_db, stop_incus_managers, store, trusted_identity
from pegaprox.api import drift
from pegaprox.core import incus_drift, incus_routes
from test_ha_api import _admin

CID = 'inc0b6dr'
DRIFT_ENDPOINTS = frozenset(('drift.drift_status', 'drift.list_events', 'drift.manual_scan',
                             'drift.reset_baseline', 'drift.get_policy', 'drift.set_policy'))
SECRET = '#cloud-config\nchpasswd:\n  list: root:Hunter2-very-secret\n'


@pytest.fixture
def lab():
    with lab_fake(incus3='Online') as fake:
        yield fake


def _connect(db, fake, cid=CID, **ident):
    store(db, cid, fake, trusted_identity(fake, **ident))
    m = manager_from_db(db, cid)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    return m


@pytest.fixture
def mgr(db, lab):
    m = _connect(db, lab)
    ppglobals.cluster_managers[CID] = m
    yield m
    ppglobals.cluster_managers.pop(CID, None)
    m.stop()


@pytest.fixture
def quiet(monkeypatch):
    """No alert goes out of a scan."""
    from pegaprox.background import alerts
    sent = []
    monkeypatch.setattr('pegaprox.utils.webhooks.send_to_channels', lambda payload, **kw: sent.append(payload))
    monkeypatch.setattr(alerts, '_notification_handlers', [])
    return sent


@pytest.fixture
def app(api, seed, db, lab, monkeypatch, quiet):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | DRIFT_ENDPOINTS)
    m = _connect(db, lab)
    api.set_manager(CID, m)
    from pegaprox.core.config import save_config
    save_config()
    yield types.SimpleNamespace(api=api, admin=_admin(api, seed), mgr=m, fake=lab, seed=seed)
    stop_incus_managers(ppglobals.cluster_managers)
    drift._last_scan.pop(CID, None)


def _rows(state):
    return {(k, s): snap for k, s, snap in state}


def _lists(fake):
    return [c for c in fake.calls if c.method == 'GET']


def _events(db, cid=CID):
    return [dict(r) for r in db.conn.execute(
        'SELECT kind, scope, severity, status, summary, diff FROM drift_events WHERE cluster_id=? ORDER BY id',
        (cid,)).fetchall()]


def _baselines(db, kind='incus_instance', cid=CID):
    return db.conn.execute('SELECT COUNT(*) FROM drift_baselines WHERE cluster_id=? AND kind=?',
                           (cid, kind)).fetchone()[0]


# -- the fetch ----------------------------------------------------------------------------------

def test_one_list_per_kind_and_the_snapshots_of_the_lab(mgr, lab):
    lab.clear_calls()
    state = incus_drift.fetch_state(mgr)
    rows = _rows(state)
    assert state.kinds == incus_drift.INCUS_KINDS
    assert state.read_kinds == set(incus_drift.INCUS_KINDS) and not state.unread_kinds and not state.unread_scopes
    assert {s for k, s in rows if k == 'incus_instance'} == {'default/web1', 'tenant-a/web1', 'default/vm1',
                                                              'default/alp1'}
    assert {s for k, s in rows if k == 'incus_profile'} == {'default/default', 'default/extra-nic'}
    assert {s for k, s in rows if k == 'incus_project'} == {'default', 'tenant-a', 'tenant-b'}
    # the managed networks only, not the host's eth0 and lo
    assert {s for k, s in rows if k == 'incus_network'} == {'default/incusbr0', 'default/incusbr1'}
    assert {s for k, s in rows if k == 'incus_storage_pool'} == {'local'}
    web1 = rows[('incus_instance', 'default/web1')]
    assert web1['type'] == 'container' and web1['profiles'] == ['default'] and web1['ephemeral'] is False
    assert web1['limits.memory'] == '256MiB'
    # volatile.* and image.* say nothing about what an admin set
    assert not [k for k in web1 if k.startswith(('volatile.', 'image.', 'config:volatile', 'config:image'))]
    alp1 = rows[('incus_instance', 'default/alp1')]
    assert alp1['profiles'] == ['default', 'extra-nic']
    nic = rows[('incus_profile', 'default/extra-nic')]
    assert nic['device:eth1'] == {'name': 'eth1', 'network': 'incusbr1', 'type': 'nic'}
    assert 'used_by' not in nic
    assert rows[('incus_network', 'default/incusbr0')]['ipv4.nat'] == 'true'
    assert rows[('incus_storage_pool', 'local')]['driver'] == 'dir'
    assert rows[('incus_project', 'tenant-a')]['features.profiles'] == 'false'
    # one list per kind with recursion, all projects; nothing per guest
    paths = sorted(c.path for c in _lists(lab))
    assert paths == ['/1.0/instances', '/1.0/networks', '/1.0/profiles', '/1.0/projects', '/1.0/storage-pools'], paths
    by = {c.path: c.query for c in _lists(lab)}
    assert all(q.get('recursion') == '1' for q in by.values())
    assert by['/1.0/instances'].get('all-projects') == 'true' and by['/1.0/profiles'].get('all-projects') == 'true'


def test_the_number_of_guests_does_not_add_calls(mgr, lab):
    for i in range(40):
        lab.add_instance(f'bulk{i}', project='tenant-b', location='incus-1')
    lab.clear_calls()
    state = incus_drift.fetch_state(mgr)
    assert len([1 for k, _, _ in state if k == 'incus_instance']) == 44
    assert len(_lists(lab)) == 5


def test_a_cloud_init_secret_never_reaches_a_baseline_or_an_event(mgr, lab, db, quiet):
    lab.add_profile('provision', config={'cloud-init.user-data': SECRET, 'user.vault-token': 's3cr3t-token',
                                         'environment.DB_PASSWORD': 'pw-in-env', 'limits.cpu': '2'},
                    devices={})
    lab.instance('web1')['config'].update({'cloud-init.user-data': SECRET, 'user.note': 'plain-note'})
    rows = _rows(incus_drift.fetch_state(mgr))
    prof = rows[('incus_profile', 'default/provision')]
    assert prof['limits.cpu'] == '2'
    for key in ('cloud-init.user-data', 'user.vault-token', 'environment.DB_PASSWORD'):
        assert prof[key].startswith('<redacted:') and len(prof[key]) == len('<redacted:>') + 16, prof[key]
    assert rows[('incus_instance', 'default/web1')]['user.note'].startswith('<redacted:')
    assert drift._scan_cluster(CID, autobaseline=True)['seeded_baselines'] > 0
    # the secret changes: an event, and the value of neither side in it
    lab.profiles[('default', 'provision')]['config']['cloud-init.user-data'] = SECRET.replace('Hunter2', 'Hunter3')
    res = drift._scan_cluster(CID)
    (ev,) = [e for e in res['events'] if e['scope'] == 'default/provision']
    assert ev['kind'] == 'incus_profile'
    (row,) = [e for e in _events(db) if e['scope'] == 'default/provision']
    (d,) = json.loads(row['diff'])
    assert d['path'] == 'cloud-init.user-data' and d['op'] == 'changed'
    assert d['before'].startswith('<redacted:') and d['after'].startswith('<redacted:') and d['before'] != d['after']
    stored = ' '.join(r[0] for r in db.conn.execute('SELECT snapshot FROM drift_baselines').fetchall())
    stored += ' '.join(r['diff'] + r['summary'] for r in _events(db))
    for word in ('Hunter2', 'Hunter3', 's3cr3t-token', 'pw-in-env', 'plain-note', 'chpasswd'):
        assert word not in stored, word


def test_a_systemd_credential_and_an_smbios_string_go_in_as_digests(mgr, lab):
    """Incus hands systemd.credential.*, systemd.credential-binary.* and smbios11.* to the
    guest as credentials (internal/instance/config.go): none of their values is kept."""
    lab.add_profile('creds', config={'systemd.credential.db': 'cred-in-clear', 'limits.cpu': '1',
                                     'systemd.credential-binary.tls': 'Y3JlZC1iaW4='}, devices={})
    lab.instance('vm1')['config'].update({'smbios11.io.systemd.credential:pw': 'smbios-secret'})
    rows = _rows(incus_drift.fetch_state(mgr))
    prof = rows[('incus_profile', 'default/creds')]
    assert prof['limits.cpu'] == '1'
    for key in ('systemd.credential.db', 'systemd.credential-binary.tls'):
        assert prof[key].startswith('<redacted:'), prof[key]
    assert rows[('incus_instance', 'default/vm1')]['smbios11.io.systemd.credential:pw'].startswith('<redacted:')
    text = json.dumps(sorted(rows.items(), key=str))
    for word in ('cred-in-clear', 'Y3JlZC1iaW4=', 'smbios-secret'):
        assert word not in text, word


def test_a_credential_in_a_network_or_pool_config_and_a_host_path_go_in_as_digests(mgr, lab):
    lab.add_network('ovn0', config={'bgp.peers.a.password': 'bgp-secret', 'ipv4.address': '10.70.0.1/24'})
    lab.add_pool('remote', driver='truenas', config={'truenas.api_key': 'tn-api-key', 'source': 'tank/incus'})
    lab.instance('vm1')['devices']['data'] = {'type': 'disk', 'source': '/srv/host/data', 'path': '/data'}
    rows = _rows(incus_drift.fetch_state(mgr))
    net = rows[('incus_network', 'default/ovn0')]
    assert net['ipv4.address'] == '10.70.0.1/24' and net['bgp.peers.a.password'].startswith('<redacted:')
    assert rows[('incus_storage_pool', 'remote')]['truenas.api_key'].startswith('<redacted:')
    dev = rows[('incus_instance', 'default/vm1')]['device:data']
    assert dev['path'] == '/data' and dev['source'].startswith('<redacted:') and 'source_kind' not in dev
    text = json.dumps(sorted(rows.items(), key=str))
    for word in ('bgp-secret', 'tn-api-key', '/srv/host/data'):
        assert word not in text, word
    # a moved host path is still a change
    lab.instance('vm1')['devices']['data']['source'] = '/srv/host/other'
    again = _rows(incus_drift.fetch_state(mgr))[('incus_instance', 'default/vm1')]['device:data']
    assert again['source'].startswith('<redacted:') and again['source'] != dev['source']


def test_the_user_metadata_of_a_device_goes_in_as_a_digest(mgr, lab):
    """The rule of a guest read (incus_guests.masked_key) is the rule of a snapshot: a
    device's user.* field goes in by its digest, in a guest and in a profile."""
    lab.add_profile('noted', devices={'eth9': {'type': 'nic', 'network': 'incusbr0', 'user.note': 'dev-note-secret'}})
    lab.instance('vm1')['devices']['side'] = {'type': 'nic', 'network': 'incusbr0', 'user.owner': 'own-secret'}
    rows = _rows(incus_drift.fetch_state(mgr))
    prof = rows[('incus_profile', 'default/noted')]['device:eth9']
    assert prof['network'] == 'incusbr0' and prof['user.note'].startswith('<redacted:'), prof
    dev = rows[('incus_instance', 'default/vm1')]['device:side']
    assert dev['user.owner'].startswith('<redacted:'), dev
    text = json.dumps(sorted(rows.items(), key=str))
    for word in ('dev-note-secret', 'own-secret'):
        assert word not in text, word


def test_a_long_value_is_a_digest_and_too_many_keys_leave_the_object_unread(mgr, lab, monkeypatch):
    lab.instance('web1')['config']['raw.lxc'] = 'lxc.x = ' + 'y' * 5000
    rows = _rows(incus_drift.fetch_state(mgr))
    assert rows[('incus_instance', 'default/web1')]['raw.lxc'].startswith('<5008 characters, sha256 ')
    monkeypatch.setattr(incus_drift, 'KEYS_MAX', 3)
    state = incus_drift.fetch_state(mgr)
    assert ('incus_instance', 'default/web1') in state.unread_scopes
    assert ('incus_instance', 'default/web1') not in _rows(state)


def test_a_config_key_or_a_profile_list_past_its_bound_leaves_the_instance_unread(mgr, lab):
    """Left out or cut, a change of such a key or of a profile past the cut would never be an event."""
    lab.instance('web1')['config']['user.' + 'k' * 300] = 'x'
    lab.instance('vm1')['profiles'] = ['default'] * 501
    state = incus_drift.fetch_state(mgr)
    rows = _rows(state)
    for scope in ('default/web1', 'default/vm1'):
        assert ('incus_instance', scope) in state.unread_scopes, scope
        assert ('incus_instance', scope) not in rows, scope
    # counterproof: a key and a list within their bounds are read as before
    lab.instance('web1')['config'].pop('user.' + 'k' * 300)
    lab.instance('web1')['config']['user.' + 'k' * 250] = 'x'
    lab.instance('vm1')['profiles'] = ['default'] * 500
    rows = _rows(incus_drift.fetch_state(mgr))
    assert 'user.' + 'k' * 250 in rows[('incus_instance', 'default/web1')]
    assert rows[('incus_instance', 'default/vm1')]['profiles'] == ['default'] * 500


# -- what did not answer -------------------------------------------------------------------------

def test_an_instance_list_that_failed_is_unread_and_removes_nothing(mgr, lab, db, quiet):
    assert drift._scan_cluster(CID, autobaseline=True)['seeded_baselines'] == 12
    lab.fail('/1.0/instances', status=500, message='Failed to fetch instances', exact=True, times=None)
    state = incus_drift.fetch_state(mgr)
    assert 'incus_instance' in state.unread_kinds and 'incus_instance' not in state.read_kinds
    assert 'Failed to fetch instances' in state.why['incus_instance']
    res = drift._scan_cluster(CID)
    assert res['removed'] == [] and res['events_count'] == 0, res
    assert res['unread'] == ['incus_instance'] and res['suppressed_unread'] == 4
    assert res['kinds']['incus_instance'] == 'not_checked' and res['kinds']['incus_profile'] == 'checked'
    assert 'incus_instance' in res['unread_why']
    assert _events(db) == []
    assert _baselines(db) == 4
    # once it answers, a guest that is really gone is a removal
    lab.clear_faults()
    lab.instances.pop(('default', 'vm1'))
    res = drift._scan_cluster(CID)
    assert res['removed'] == ['default/vm1'], res
    (ev,) = _events(db)
    assert ev['kind'] == 'incus_instance' and ev['severity'] == 'warning'


@pytest.mark.parametrize('fault', [dict(status=403, message='Certificate is restricted'),
                                   dict(kind='reset'), dict(kind='garbage')])
def test_every_kind_whose_list_fails_is_unread(mgr, lab, fault):
    for path in ('/1.0/profiles', '/1.0/projects', '/1.0/networks', '/1.0/storage-pools'):
        lab.fail(path, exact=True, times=None, **fault)
    state = incus_drift.fetch_state(mgr)
    assert state.unread_kinds == {'incus_profile', 'incus_project', 'incus_network', 'incus_storage_pool'}
    assert state.read_kinds == {'incus_instance'}
    assert {k for k, _, _ in state} == {'incus_instance'}


def test_an_instance_of_an_offline_member_is_unread_not_removed(mgr, lab, db, quiet):
    assert drift._scan_cluster(CID, autobaseline=True)['seeded_baselines'] == 12
    lab.member_down('incus-3')
    state = incus_drift.fetch_state(mgr)
    assert ('incus_instance', 'default/alp1') in state.unread_scopes
    assert ('incus_instance', 'default/alp1') not in _rows(state)
    res = drift._scan_cluster(CID)
    assert res['removed'] == [] and res['suppressed_unread'] == 1 and res['kinds']['incus_instance'] == 'partial'
    assert _events(db) == []


def test_a_list_past_its_bound_is_unread_not_cut(mgr, lab, monkeypatch):
    monkeypatch.setattr(incus_drift, 'MAX_INSTANCES', 3)
    state = incus_drift.fetch_state(mgr)
    assert 'incus_instance' in state.unread_kinds and 'more than 3' in state.why['incus_instance']
    assert not [1 for k, _, _ in state if k == 'incus_instance']


def test_a_cluster_that_is_not_connected_reads_nothing(mgr, lab):
    mgr.is_connected = False
    try:
        lab.clear_calls()
        state = incus_drift.fetch_state(mgr)
    finally:
        mgr.is_connected = True
    assert state.unread_kinds == set(incus_drift.INCUS_KINDS) and list(state) == [] and _lists(lab) == []


def test_a_restricted_certificate_reads_project_by_project(db, lab):
    m = _connect(db, lab, cid='inc0b6rs', restricted=True, projects=('tenant-a',))
    try:
        lab.clear_calls()
        state = incus_drift.fetch_state(m)
    finally:
        m.stop()
    rows = _rows(state)
    assert {s for k, s in rows if k == 'incus_instance'} == {'tenant-a/web1'}
    assert {s for k, s in rows if k == 'incus_project'} == {'tenant-a'}
    # a project without profiles of its own reads those of default
    assert ('incus_profile', 'default/default') in rows
    # Incus hides the config of networks and pools from it: not read, never emptied
    assert {'incus_network', 'incus_storage_pool'} <= state.unread_kinds
    assert not [c for c in lab.calls if c.path in ('/1.0/networks', '/1.0/storage-pools')]
    assert all(c.query.get('all-projects') is None for c in lab.calls)
    # what lies outside its projects was not seen: no removal of it
    assert drift._not_read(state, 'incus_instance', 'default/web1')
    assert drift._not_read(state, 'incus_project', 'default')
    assert not drift._not_read(state, 'incus_instance', 'tenant-a/web9')


def test_a_first_scan_names_a_list_that_failed_though_it_has_no_baseline(mgr, lab, quiet):
    lab.fail('/1.0/instances', status=500, message='Failed to fetch instances', exact=True, times=None)
    res = drift._scan_cluster(CID, autobaseline=True)
    assert res['ok'] is True and res['suppressed_unread'] == 0, res
    assert res['unread'] == ['incus_instance'] and 'incus_instance' in res['unread_why']
    assert res['kinds']['incus_instance'] == 'not_checked'


def test_the_baselines_of_projects_a_restricted_certificate_does_not_list_leave_their_kinds_partial(db, lab, quiet):
    """Seeded with every project; then the certificate sees tenant-a only: what it does not
    list keeps its baseline, and its kinds are partly read, not checked."""
    import pegaprox.globals as ppglobals
    whole = _connect(db, lab)
    ppglobals.cluster_managers[CID] = whole
    try:
        assert drift._scan_cluster(CID, autobaseline=True)['seeded_baselines'] == 12
    finally:
        whole.stop()
    m = _connect(db, lab, restricted=True, projects=('tenant-a',))
    ppglobals.cluster_managers[CID] = m
    try:
        res = drift._scan_cluster(CID)
    finally:
        ppglobals.cluster_managers.pop(CID, None)
        m.stop()
    assert res['removed'] == [] and res['suppressed_unread'] > 0, res
    assert res['kinds']['incus_instance'] == 'partial' and res['kinds']['incus_project'] == 'partial', res['kinds']
    assert 'incus_instance' in res['unread'] and 'incus_project' in res['unread']


def test_a_manual_scan_and_a_reset_are_audited_with_the_request_user(app, db):
    admin, base = app.admin, f'/api/clusters/{CID}/drift'
    r = admin.post(f'{base}/scan', json={'seed': True})
    assert r.status_code == 200 and r.get_json()['seeded_baselines'] == 12, r.get_json()
    who = {r[0] for r in db.conn.execute('SELECT created_by FROM drift_baselines WHERE cluster_id=?', (CID,))}
    assert who == {'root'}, who
    (row,) = [r for r in app.seed.db.get_audit_log(limit=50) if r.get('action') == 'drift.scanned']
    assert row['user'] == 'root' and '12 baseline(s) seeded' in row['details']
    assert admin.post(f'{base}/baseline', json={}).status_code == 200
    (row,) = [r for r in app.seed.db.get_audit_log(limit=50) if r.get('action') == 'drift.baseline_reset']
    assert row['user'] == 'root' and 'reset: 12' in row['details']


# -- the scan and the routes --------------------------------------------------------------------

def test_a_changed_profile_is_an_event_with_the_key_that_changed(mgr, lab, db, quiet):
    drift._scan_cluster(CID, autobaseline=True)
    lab.profiles[('default', 'extra-nic')]['config']['security.nesting'] = 'true'
    lab.profiles[('default', 'extra-nic')]['description'] = 'changed'
    lab.projects['tenant-b']['config']['restricted'] = 'true'
    res = drift._scan_cluster(CID)
    got = {(e['kind'], e['scope']): e for e in res['events']}
    assert got[('incus_profile', 'default/extra-nic')]['severity'] == 'warning'
    assert got[('incus_project', 'tenant-b')]['severity'] == 'critical'
    (row,) = [e for e in _events(db) if e['scope'] == 'default/extra-nic']
    assert {d['path'] for d in json.loads(row['diff'])} == {'description', 'security.nesting'}
    assert row['summary'] == 'incus_profile default/extra-nic: description, security.nesting'
    assert drift._severity_for('incus_profile', [{'path': 'description'}]) == 'info'
    # the same diff again is no new event
    assert drift._scan_cluster(CID)['events_count'] == 0


def test_the_routes_on_an_incus_cluster(app, db):
    admin, base = app.admin, f'/api/clusters/{CID}/drift'
    r = admin.post(f'{base}/scan', json={'seed': True})
    assert r.status_code == 200 and r.get_json()['seeded_baselines'] == 12, r.get_json()
    st = admin.get(f'{base}/status').get_json()
    assert set(st['kinds']) == set(incus_drift.INCUS_KINDS) and set(st['kinds'].values()) == {'checked'}
    app.fake.instance('web1')['config']['limits.memory'] = '512MiB'
    assert admin.post(f'{base}/scan', json={}).get_json()['events_count'] == 1
    r = admin.get(f'{base}/events?kind=incus_instance')
    assert r.status_code == 200 and [e['scope'] for e in r.get_json()['events']] == ['default/web1']
    r = admin.get(f'{base}/events?kind=vm_config')
    assert r.status_code == 400 and r.get_json()['kinds'] == list(incus_drift.INCUS_KINDS)
    # no policy check reads an Incus kind
    pol = admin.get(f'{base}/policy').get_json()
    assert pol['checks'] == [] and pol['kinds'] == list(incus_drift.INCUS_KINDS) and pol['last_scan_at']
    from pegaprox.core.recovery import _kv_read
    r = admin.put(f'{base}/policy', json={'checks': {'firewall_cluster_enabled': {'enabled': True}}})
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_NO_POLICY', r.get_json()
    assert not _kv_read(drift._policy_key(CID))
    # a reset while the instance list fails keeps the instances' baselines
    app.fake.fail('/1.0/instances', status=500, exact=True, times=None)
    r = admin.post(f'{base}/baseline', json={})
    assert r.status_code == 200 and r.get_json()['kept_unread'] == 4 and r.get_json()['unread'] == ['incus_instance']
    assert _baselines(db) == 4


def _tenant(api, seed, name, project):
    """A user with a pool grant on one project of the cluster: confined in it."""
    from pegaprox.utils import rbac
    user = seed.user(name, role='user', permissions=['cluster.view', 'admin.audit', 'cluster.config'])
    seed.pool(CID, project, name, ['vm.view'])
    rbac.invalidate_pool_cache(CID)
    return api.as_user(user)


def test_the_routes_ask_their_rights_before_anything_is_read(app, monkeypatch):
    monkeypatch.setattr(drift, '_fetch_state', lambda *a: pytest.fail('the cluster was read'))
    api, base = app.api, f'/api/clusters/{CID}/drift'
    assert api.anon().get(f'{base}/status').status_code == 401
    viewer = api.as_user(app.seed.user('vic', role='viewer'))
    assert viewer.post(f'{base}/scan', json={}).status_code == 403
    tina = _tenant(api, app.seed, 'tina', 'tenant-a')
    for method, path in (('get', 'status'), ('get', 'events'), ('post', 'scan'), ('post', 'baseline'),
                         ('get', 'policy'), ('put', 'policy')):
        r = getattr(tina, method)(f'{base}/{path}', json={}) if method != 'get' else tina.get(f'{base}/{path}')
        assert r.status_code == 403, (path, r.status_code, r.get_json())


def test_the_scheduled_scan_takes_an_incus_cluster(mgr, monkeypatch, quiet):
    from test_ha_loop_gates import _drive
    monkeypatch.setattr(drift, 'cluster_managers', {CID: mgr})
    monkeypatch.setattr(drift, '_scanner_running', True)
    monkeypatch.setattr(drift, '_collapse_repeats', lambda: None)
    monkeypatch.setattr(drift, '_prune_events', lambda: 0)
    _drive(monkeypatch, drift, drift._scanner_loop)
    assert set(drift._last_scan[CID]['kinds']) == set(incus_drift.INCUS_KINDS)
    drift._last_scan.pop(CID, None)


# -- Proxmox VE as before ------------------------------------------------------------------------

def test_a_proxmox_cluster_keeps_its_fetch_kinds_and_policy(api, seed, db, monkeypatch, quiet):
    monkeypatch.setattr(incus_drift, 'fetch_state', lambda m: pytest.fail('the Incus fetch ran for Proxmox VE'))
    calls = []

    class _R:
        status_code = 200

        def json(self):
            return {'data': []}
    pve = types.SimpleNamespace(cluster_type='proxmox', is_connected=True, host='pve.test', api_port=8006,
                                nodes={'n1': {}}, get_vm_resources=lambda **kw: [],
                                _api_get=lambda url, **kw: calls.append(url) or _R())
    state = drift._fetch_state(pve, 'pvecl')
    assert isinstance(state, drift._State) and calls
    assert list(drift._kinds_state(state)) == list(drift.KINDS)
    assert drift._kinds_of(pve) == drift.KINDS and not drift._is_incus(pve)
    # the routes of a Proxmox VE cluster
    fake = api.make_fake_manager('pvecl')
    api.set_manager('pvecl', fake)
    admin = _admin(api, seed)
    r = admin.get('/api/clusters/pvecl/drift/events?kind=incus_instance')
    assert r.status_code == 400 and r.get_json()['kinds'] == list(drift.KINDS)
    pol = admin.get('/api/clusters/pvecl/drift/policy').get_json()
    assert [c['id'] for c in pol['checks']] == list(drift.POLICY_CHECKS) and 'kinds' not in pol
    r = admin.put('/api/clusters/pvecl/drift/policy', json={'checks': {'firewall_cluster_enabled': {'enabled': True}}})
    assert r.status_code == 200 and r.get_json()['ok'] is True
    # its severities and removals as they were
    assert drift._severity_for('network', [{'path': 'address'}]) == 'critical'
    assert drift._severity_for('vm_config', [{'path': 'description'}]) == 'info'
    assert drift._not_read(drift._State(), 'vm_config', 'qemu/101') is False


def test_the_seeded_baselines_of_a_scan_go_in_one_write(mgr, lab, db, quiet, monkeypatch):
    """One transaction for every baseline a first scan seeds, not a commit per scope."""
    per_scope, batches = [], []
    real = drift._seed_baselines
    monkeypatch.setattr(drift, '_set_baseline', lambda *a, **k: per_scope.append(a[1:3]))

    def batch(cid, rows, user):
        batches.append(len(rows))
        return real(cid, rows, user)
    monkeypatch.setattr(drift, '_seed_baselines', batch)
    assert drift._scan_cluster(CID, autobaseline=True, by='root')['seeded_baselines'] == 12
    assert per_scope == [] and batches == [12]
    assert db.conn.execute('SELECT COUNT(*) FROM drift_baselines WHERE cluster_id=? AND created_by=?',
                           (CID, 'root')).fetchone()[0] == 12
    # a second scan seeds nothing and writes no batch of baselines
    assert drift._scan_cluster(CID, autobaseline=True)['seeded_baselines'] == 0 and batches[1:] in ([], [0])
