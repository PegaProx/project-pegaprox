"""The switch that a Proxmox VE cluster is reached through a reverse proxy (via_proxy).

Only an administrator turns it on or off (403 PROXY_NEEDS_ADMIN), on a Proxmox VE cluster
alone (400 PROXY_PVE_ONLY), as a real boolean. Every add with it on, every switch and
every new host or port while it is on is in the audit log (cluster.proxy_on, .proxy_off,
.proxy_address) with who, which cluster, host, port and the certificate check. With
certificate checking off TLS ends at the proxy: the answer carries the warning
PROXY_TLS_UNVERIFIED. The field goes everywhere a cluster field goes (the row, the config,
the cluster list, the export the re-configure dialog fills itself from, what a
re-configure keeps, a standby's rebuild and a federation mirror).

The routes run as in production; the login is stood in for where a test does not need
the proxy (tests/test_a_cluster_behind_a_reverse_proxy.py has the real one).

MK Dec 2026
"""
import types

import pytest

import pegaprox.api.clusters as clusters_api
import pegaprox.globals as ppglobals
from pegaprox.core import ha, node_creds
from pegaprox.core.manager import PegaProxManager
from pegaprox.models.tasks import PegaProxConfig
from test_ha_api import _admin, ADMIN_PW

ROW = {'name': 'lab', 'host': 'pve.example.test', 'api_port': 8443, 'user': 'root@pam', 'pass': 'pw',
       'ssl_verification': False, 'ssh_port': 2222}


@pytest.fixture
def connects(monkeypatch):
    """The login of an add or a re-configure goes through; who asked is in `asked`."""
    asked = []

    def connect(self):
        asked.append(self.config.host)
        self.is_connected = True
        return True
    monkeypatch.setattr(PegaProxManager, 'connect_to_proxmox', connect)
    monkeypatch.setattr(PegaProxManager, 'start', lambda self: None)
    monkeypatch.setattr(node_creds, 'check_in_background', lambda cid: None)
    ppglobals.cluster_managers.clear()
    yield asked
    ppglobals.cluster_managers.clear()


def _users(api, seed):
    return types.SimpleNamespace(
        admin=_admin(api, seed),
        op=_admin(api, seed, name='op', role='user', permissions=['cluster.add', 'cluster.config',
                                                                   'cluster.view']))


def _existing(cid='c1', ctype='proxmox', **kw):
    m = PegaProxManager(cid, PegaProxConfig(dict(ROW, **kw)))
    if ctype != 'proxmox':
        m.cluster_type = ctype
    ppglobals.cluster_managers[cid] = m
    return m


def _audit(db, action):
    return [dict(r) for r in db.conn.execute(
        'SELECT user, details, cluster, cluster_id, severity FROM audit_log WHERE action = ? ORDER BY id',
        (action,))]


def _proxy_audit(db):
    return [(a, r['details']) for a in ('cluster.proxy_on', 'cluster.proxy_off', 'cluster.proxy_address')
            for r in _audit(db, a)]


def _add_body(**over):
    body = dict(ROW, name='proxied', via_proxy=True)
    body.update(over)
    return body


# --- who may switch it ------------------------------------------------------------------------

def test_only_an_administrator_adds_a_cluster_behind_a_proxy(api, seed, db, connects):
    u = _users(api, seed)
    r = u.op.post('/api/clusters', json=_add_body())
    assert r.status_code == 403 and r.get_json()['code'] == 'PROXY_NEEDS_ADMIN'
    assert connects == [] and ppglobals.cluster_managers == {}
    # the same caller adds one without it
    assert u.op.post('/api/clusters', json=_add_body(via_proxy=False)).status_code == 201
    r = u.admin.post('/api/clusters', json=_add_body())
    assert r.status_code == 201, r.get_data(as_text=True)
    assert ppglobals.cluster_managers[r.get_json()['id']].config.via_proxy is True


@pytest.mark.parametrize('method, path', [('put', '/api/clusters/c1'), ('patch', '/api/clusters/c1/config')])
def test_only_an_administrator_switches_it_on_or_off(api, seed, db, connects, method, path):
    u = _users(api, seed)
    m = _existing()
    r = getattr(u.op, method)(path, json={'via_proxy': True})
    assert r.status_code == 403 and r.get_json()['code'] == 'PROXY_NEEDS_ADMIN'
    assert m.config.via_proxy is False
    assert getattr(u.admin, method)(path, json={'via_proxy': True}).status_code == 200
    assert m.config.via_proxy is True
    # what it already is, and any other setting, the operator may still send
    assert getattr(u.op, method)(path, json={'via_proxy': True, 'check_interval': 120}).status_code == 200
    assert getattr(u.op, method)(path, json={'check_interval': 90}).status_code == 200
    r = getattr(u.op, method)(path, json={'via_proxy': False})
    assert r.status_code == 403 and r.get_json()['code'] == 'PROXY_NEEDS_ADMIN'
    assert m.config.via_proxy is True and m.config.check_interval == 90


def _reconfigure(client, **over):
    body = {'current_password': ADMIN_PW, 'name': 'lab', 'host': ROW['host'], 'user': 'root@pam',
            'pass': 'pw', 'ssl_verification': False}
    body.update(over)
    return client.post('/api/clusters/c1/reconfigure', json=body)


def test_a_re_configure_keeps_the_switch_and_only_an_administrator_changes_it(api, seed, db, connects):
    u = _users(api, seed)
    _existing(via_proxy=True)
    # the body leaves it out: it stays, also for the operator
    r = _reconfigure(u.op)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert ppglobals.cluster_managers['c1'].config.via_proxy is True
    r = _reconfigure(u.op, via_proxy=False)
    assert r.status_code == 403 and r.get_json()['code'] == 'PROXY_NEEDS_ADMIN'
    assert len(connects) == 1
    assert _reconfigure(u.admin, via_proxy=False).status_code == 200
    assert ppglobals.cluster_managers['c1'].config.via_proxy is False


def test_a_cluster_that_is_no_proxmox_cluster_any_more_has_no_proxy(api, seed, db, connects, monkeypatch):
    """A re-configure into an XCP-ng pool (between those two the type may change) leaves the
    switch behind, and that is a switch off like any other: an administrator's, audited."""
    u = _users(api, seed)
    _existing(via_proxy=True)
    built = []

    def build(cid, config, ctype, identity=None):
        m = PegaProxManager(cid, config)
        m.cluster_type = ctype
        m.connect = lambda: True
        built.append(m)
        return m
    monkeypatch.setattr(clusters_api, 'build_manager', build)
    monkeypatch.setattr(clusters_api, 'XENAPI_AVAILABLE', True)
    r = _reconfigure(u.op, cluster_type='xcpng')
    assert r.status_code == 403 and r.get_json()['code'] == 'PROXY_NEEDS_ADMIN'
    assert built == []
    r = _reconfigure(u.admin, cluster_type='xcpng')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert built[-1].config.via_proxy is False and ppglobals.cluster_managers['c1'] is built[-1]
    assert [a for a, _ in _proxy_audit(db)] == ['cluster.proxy_off']


@pytest.mark.parametrize('ctype', ['xcpng', 'incus'])
def test_only_a_proxmox_cluster_takes_it(api, seed, db, connects, ctype):
    u = _users(api, seed)
    r = u.admin.post('/api/clusters', json=_add_body(cluster_type=ctype))
    assert r.status_code == 400 and r.get_json()['code'] == 'PROXY_PVE_ONLY'
    assert connects == []
    m = _existing(ctype=ctype)
    for method, path in (('put', '/api/clusters/c1'), ('patch', '/api/clusters/c1/config')):
        r = getattr(u.admin, method)(path, json={'via_proxy': True})
        assert r.status_code == 400 and r.get_json()['code'] == 'PROXY_PVE_ONLY'
    r = _reconfigure(u.admin, via_proxy=True, cluster_type=ctype)
    assert r.status_code == 400 and r.get_json()['code'] == 'PROXY_PVE_ONLY'
    assert m.config.via_proxy is False


def test_an_api_token_below_admin_may_not_switch_it_an_admin_token_may(api, seed, db, connects):
    """A token acts with its own role, floored to its owner's (auth.apply_token_role): an
    administrator's token minted with a role below admin is no administrator here. Its
    stored record still says admin, which is what a check of the account would read."""
    from pegaprox.utils import rbac
    from pegaprox.utils.auth import create_api_token
    _admin(api, seed)
    assert rbac.save_custom_roles({'global': {'cluster-ops': {
        'name': 'cluster-ops', 'permissions': ['cluster.view', 'cluster.add', 'cluster.config']}}, 'tenants': {}})
    rbac.invalidate_roles_cache()
    bearer = {}
    for role in ('cluster-ops', 'admin'):
        res = create_api_token('root', f'ci-{role}', role=role)
        assert res.get('success'), res
        bearer[role] = {'Authorization': f"Bearer {res['token']}"}
    anon = api.anon()

    r = anon.post('/api/clusters', json=_add_body(), headers=bearer['cluster-ops'])
    assert r.status_code == 403 and r.get_json()['code'] == 'PROXY_NEEDS_ADMIN', r.get_data(as_text=True)
    # the permission it has: the same token adds one without the switch
    r = anon.post('/api/clusters', json=_add_body(name='direct', via_proxy=False), headers=bearer['cluster-ops'])
    assert r.status_code == 201, r.get_data(as_text=True)
    m = _existing()
    r = anon.patch('/api/clusters/c1/config', json={'via_proxy': True}, headers=bearer['cluster-ops'])
    assert r.status_code == 403 and r.get_json()['code'] == 'PROXY_NEEDS_ADMIN'
    assert m.config.via_proxy is False and _proxy_audit(db) == []

    r = anon.patch('/api/clusters/c1/config', json={'via_proxy': True}, headers=bearer['admin'])
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m.config.via_proxy is True
    assert anon.post('/api/clusters', json=_add_body(), headers=bearer['admin']).status_code == 201
    assert [a for a, _ in _proxy_audit(db)] == ['cluster.proxy_on', 'cluster.proxy_on']


def test_it_is_a_real_boolean(api, seed, db, connects):
    u = _users(api, seed)
    m = _existing()
    for value in ('true', 1, 'yes', [True]):
        r = u.admin.patch('/api/clusters/c1/config', json={'via_proxy': value})
        assert r.status_code == 400 and 'via_proxy' in r.get_json()['error']
    # null is no value: it stays what it is
    assert u.admin.patch('/api/clusters/c1/config', json={'via_proxy': None}).status_code == 200
    assert m.config.via_proxy is False


# --- the audit log ---------------------------------------------------------------------------

def test_an_add_with_it_on_is_audited_with_the_address_and_the_check(api, seed, db, connects):
    u = _users(api, seed)
    cid = u.admin.post('/api/clusters', json=_add_body()).get_json()['id']
    (row,) = _audit(db, 'cluster.proxy_on')
    assert row['user'] == 'root' and row['cluster'] == 'proxied' and row['cluster_id'] == cid
    assert row['details'].startswith('Cluster proxied is reached through the reverse proxy at '
                                     'pve.example.test:8443, TLS ends at the proxy')
    assert row['details'].endswith('certificate check off [proxied]')
    assert row['severity'] == 'warning'
    u.admin.post('/api/clusters', json=_add_body(name='checked', ssl_verification=True))
    assert _audit(db, 'cluster.proxy_on')[1]['details'] == (
        'Cluster checked is reached through the reverse proxy at pve.example.test:8443; '
        'certificate check on [checked]')
    # an add without it writes none
    u.admin.post('/api/clusters', json=_add_body(name='direct', via_proxy=False))
    assert len(_proxy_audit(db)) == 2


def test_every_switch_and_every_new_address_while_on_is_audited(api, seed, db, connects):
    u = _users(api, seed)
    _existing()
    u.admin.patch('/api/clusters/c1/config', json={'check_interval': 120})
    assert _proxy_audit(db) == []
    u.admin.patch('/api/clusters/c1/config', json={'via_proxy': True})
    u.admin.put('/api/clusters/c1', json={'host': 'proxy2.example.test', 'pass': 'pw'})
    u.admin.patch('/api/clusters/c1/config', json={'check_interval': 90})
    _reconfigure(u.admin, host='proxy2.example.test', api_port=443)
    u.admin.put('/api/clusters/c1', json={'via_proxy': False})
    u.admin.put('/api/clusters/c1', json={'host': 'pve2.example.test', 'pass': 'pw'})
    assert _proxy_audit(db) == [
        ('cluster.proxy_on', 'Cluster lab is reached through the reverse proxy at pve.example.test:8443, '
                             'TLS ends at the proxy and the leg to it is unverified; certificate check off [lab]'),
        ('cluster.proxy_off', 'Cluster lab is reached at proxy2.example.test:443 directly, no longer through a '
                              'reverse proxy; certificate check off [lab]'),
        ('cluster.proxy_address', 'Cluster lab is reached through the reverse proxy at proxy2.example.test:8443 '
                                  '(was pve.example.test:8443), TLS ends at the proxy and the leg to it is '
                                  'unverified; certificate check off [lab]'),
        ('cluster.proxy_address', 'Cluster lab is reached through the reverse proxy at proxy2.example.test:443 '
                                  '(was proxy2.example.test:8443), TLS ends at the proxy and the leg to it is '
                                  'unverified; certificate check off [lab]'),
    ]
    assert [r['user'] for a in ('cluster.proxy_on', 'cluster.proxy_off', 'cluster.proxy_address')
            for r in _audit(db, a)] == ['root'] * 4


def _restore(client, clusters):
    import io
    import json
    import pegaprox.api.settings as settings_api
    blob = settings_api._encrypt_backup(json.dumps(
        {'version': 'test', 'export_date': '2026-12-25T06:00:00', 'clusters': clusters}), 'backup-pw')
    r = client.post('/api/config/restore', content_type='multipart/form-data',
                    data={'user_password': ADMIN_PW, 'backup_password': 'backup-pw', 'mode': 'merge',
                          'backup_file': (io.BytesIO(blob), 'x.pegabackup')})
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


def test_a_restore_is_audited_as_an_add_or_an_edit_and_keeps_it_to_proxmox_ve(api, seed, db):
    """A backup brings the rows back as they were: a cluster that returns with the switch
    on, switched, or at another proxy address is in the audit log as the routes write it,
    and an XCP-ng pool or Incus cluster in it does not come back behind a proxy."""
    admin = _admin(api, seed)
    db.save_cluster('off', dict(ROW, name='off'))
    db.save_cluster('on', dict(ROW, name='on', via_proxy=True))
    db.save_cluster('same', dict(ROW, name='same', via_proxy=True))
    res = _restore(admin, {
        'off': dict(ROW, name='off', via_proxy=True),
        'on': dict(ROW, name='on', host='proxy2.example.test', via_proxy=True),
        'same': dict(ROW, name='same', via_proxy=True),
        'new': dict(ROW, name='new', via_proxy=True, ssl_verification=True),
        'plain': dict(ROW, name='plain'),
        'pool': dict(ROW, name='pool', cluster_type='xcpng', via_proxy=True),
        'inc': dict(ROW, name='inc', cluster_type='incus', via_proxy=True),
    })
    assert sorted(res['errors']) == [
        f'Cluster {cid}: only a Proxmox VE cluster can be reached through a reverse proxy, it is '
        f'restored without' for cid in ('inc', 'pool')]
    assert {cid: db.get_cluster(cid)['via_proxy'] for cid in ('off', 'on', 'same', 'new', 'plain', 'pool', 'inc')} \
        == {'off': True, 'on': True, 'same': True, 'new': True, 'plain': False, 'pool': False, 'inc': False}
    assert sorted(_proxy_audit(db)) == [
        ('cluster.proxy_address', 'Cluster on is reached through the reverse proxy at proxy2.example.test:8443 '
                                  '(was pve.example.test:8443), TLS ends at the proxy and the leg to it is '
                                  'unverified; certificate check off, restored from a backup [on]'),
        ('cluster.proxy_on', 'Cluster new is reached through the reverse proxy at pve.example.test:8443; '
                             'certificate check on, restored from a backup [new]'),
        ('cluster.proxy_on', 'Cluster off is reached through the reverse proxy at pve.example.test:8443, TLS '
                             'ends at the proxy and the leg to it is unverified; certificate check off, '
                             'restored from a backup [off]'),
    ]
    assert {r['cluster_id'] for a in ('cluster.proxy_on', 'cluster.proxy_address')
            for r in _audit(db, a)} == {'off', 'on', 'new'}
    # and back off; a row that leaves the field out keeps what is stored, no entry
    _restore(admin, {'off': dict(ROW, name='off', via_proxy=False), 'same': dict(ROW, name='same')})
    assert db.get_cluster('off')['via_proxy'] is False and db.get_cluster('same')['via_proxy'] is True
    assert [d for a, d in _proxy_audit(db) if a == 'cluster.proxy_off'] == [
        'Cluster off is reached at pve.example.test:8443 directly, no longer through a reverse proxy; '
        'certificate check off, restored from a backup [off]']
    assert len(_proxy_audit(db)) == 4


# --- the warning -----------------------------------------------------------------------------

UNVERIFIED = [{'code': 'PROXY_TLS_UNVERIFIED',
               'message': 'Certificate checking is off: TLS ends at the reverse proxy, and the connection '
                          'from PegaProx to the proxy is not verified'}]


def test_the_answers_warn_when_tls_ends_at_the_proxy_unverified(api, seed, db, connects):
    u = _users(api, seed)
    r = u.admin.post('/api/clusters', json=_add_body())
    assert r.status_code == 201 and r.get_json()['warnings'] == UNVERIFIED
    assert 'warnings' not in u.admin.post('/api/clusters', json=_add_body(name='b', ssl_verification=True)).get_json()
    assert 'warnings' not in u.admin.post('/api/clusters', json=_add_body(name='c', via_proxy=False)).get_json()

    _existing()
    assert 'warnings' not in u.admin.patch('/api/clusters/c1/config', json={'check_interval': 120}).get_json()
    assert u.admin.patch('/api/clusters/c1/config', json={'via_proxy': True}).get_json()['warnings'] == UNVERIFIED
    assert 'warnings' not in u.admin.put('/api/clusters/c1', json={'ssl_verification': True}).get_json()
    assert _reconfigure(u.admin).get_json()['warnings'] == UNVERIFIED


def test_a_switch_logs_in_afresh(api, seed, db, connects):
    """A manager that pinned the API host's IP drops it once the host is a proxy."""
    u = _users(api, seed)
    m = _existing()
    m.current_host, m.is_connected, m._ticket = '192.0.2.7', True, 'PVE:root@pam:old'
    u.admin.patch('/api/clusters/c1/config', json={'check_interval': 120})
    assert (m.current_host, m.is_connected) == ('192.0.2.7', True)
    u.admin.patch('/api/clusters/c1/config', json={'via_proxy': True})
    assert (m.current_host, m.is_connected, m._ticket) == (None, False, None)


@pytest.mark.parametrize('via_proxy', [True, False], ids=['behind-proxy', 'direct'])
def test_the_proxy_moving_logs_in_afresh(api, seed, db, connects, via_proxy):
    """A host the cluster knows already (a fallback host stored before the switch) needs no
    credential and dropped no login: the calls went on to the old proxy. Without the switch
    such an edit leaves the connection as before."""
    u = _users(api, seed)
    m = _existing(via_proxy=via_proxy, fallback_hosts=['proxy-b.example.test'])
    m.current_host, m.is_connected, m._ticket = ROW['host'], True, 'PVE:root@pam:old'
    r = u.admin.patch('/api/clusters/c1/config', json={'host': 'proxy-b.example.test'})
    assert r.status_code == 200, r.get_data(as_text=True)
    if via_proxy:
        assert (m.current_host, m.is_connected, m._ticket) == (None, False, None)
    else:
        assert (m.current_host, m.is_connected) == (ROW['host'], True)


def _boom(cid):
    raise RuntimeError('database is locked')


@pytest.mark.parametrize('method, path', [('put', '/api/clusters/c1'), ('patch', '/api/clusters/c1/config')])
def test_a_switch_that_cannot_be_stored_is_undone_and_not_audited(api, seed, db, connects, monkeypatch,
                                                                    method, path):
    """The next start takes the row: a switch the row lacks is undone by it, and its audit
    entry said what was not stored. An edit without the switch is saved as before."""
    u = _users(api, seed)
    m = _existing(check_interval=300)
    m.current_host, m.is_connected = ROW['host'], True
    stored = clusters_api.save_cluster_row
    monkeypatch.setattr(clusters_api, 'save_cluster_row', _boom)
    r = getattr(u.admin, method)(path, json={'via_proxy': True, 'check_interval': 120})
    assert r.status_code == 500 and 'nothing was changed' in r.get_json()['error']
    assert (m.config.via_proxy, m.config.check_interval) == (False, 300)
    assert (m.current_host, m.is_connected) == (ROW['host'], True)
    assert _proxy_audit(db) == [] and _audit(db, 'cluster.config_changed') == []
    r = getattr(u.admin, method)(path, json={'check_interval': 90})
    assert r.status_code == 200 and m.config.check_interval == 90
    monkeypatch.setattr(clusters_api, 'save_cluster_row', stored)
    r = getattr(u.admin, method)(path, json={'via_proxy': True})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert db.get_cluster('c1')['via_proxy'] is True and len(_proxy_audit(db)) == 1


@pytest.mark.parametrize('via_proxy', [True, False], ids=['behind-proxy', 'direct'])
def test_a_re_configure_does_not_undo_a_switch_made_while_it_tested(api, seed, db, connects, monkeypatch,
                                                                     via_proxy):
    """The re-configure copied the switch (off) before its connection test; an admin switched
    it on meanwhile, on the manager that runs. Put in place, the copy switched it off again,
    past the admin check and the audit. A cluster without the switch, edited meanwhile, is
    re-configured as before."""
    u = _users(api, seed)
    m = _existing()

    def connect(self):
        connects.append(self.config.host)
        if self is not m:
            # what PATCH .../config does while the test waits
            if via_proxy:
                m.config.via_proxy = True
            else:
                m.config.check_interval = 90
        self.is_connected = True
        return True
    monkeypatch.setattr(PegaProxManager, 'connect_to_proxmox', connect)
    r = _reconfigure(u.op)
    if via_proxy:
        assert r.status_code == 409 and r.get_json()['code'] == 'CLUSTER_CHANGED'
        assert ppglobals.cluster_managers['c1'] is m and m.config.via_proxy is True
        assert _audit(db, 'cluster.reconfigured') == [] and _proxy_audit(db) == []
    else:
        assert r.status_code == 200, r.get_data(as_text=True)
        assert ppglobals.cluster_managers['c1'] is not m


@pytest.mark.parametrize('method, path', [('put', '/api/clusters/c1'), ('patch', '/api/clusters/c1/config')])
def test_a_switch_waits_for_a_re_configure_that_puts_its_manager_in_place(api, seed, db, connects, method, path):
    """The re-configure swaps the manager under the lock of an add (stopping the old one takes
    seconds): a switch that lands then goes on the manager that is put away, and the new one
    runs with the copy from before it. It waits and is refused instead; an edit without the
    switch does not wait, as before."""
    import gevent
    u = _users(api, seed)
    m = _existing()
    with clusters_api._adding:
        plain = gevent.spawn(getattr(u.admin, method), path, json={'check_interval': 120})
        edit = gevent.spawn(getattr(u.admin, method), path, json={'via_proxy': True})
        gevent.sleep(0.3)
        assert plain.ready() and plain.value.status_code == 200
        assert not edit.ready()
        new = PegaProxManager('c1', PegaProxConfig(dict(ROW)))
        ppglobals.cluster_managers['c1'] = new
    edit.join(10)
    r = edit.value
    assert r.status_code == 409 and r.get_json()['code'] == 'CLUSTER_CHANGED'
    assert m.config.via_proxy is False and new.config.via_proxy is False
    assert _proxy_audit(db) == []


def test_a_re_configure_takes_the_switch_it_checked_not_one_from_in_between(api, seed, db, connects,
                                                                           monkeypatch):
    """The operator's re-configure leaves the switch out and is checked with it off. An admin
    switches it on before the body copies what it leaves out from the running config, and off
    again while the connection is tested: under the lock it is as checked. The copy from in
    between switched it on, past the admin check, audited under the operator's name."""
    u = _users(api, seed)
    m = _existing()
    endpoints = clusters_api._node_endpoints_error

    def between(data):
        m.config.via_proxy = True       # what an admin's PATCH .../config does at this point
        return endpoints(data)
    monkeypatch.setattr(clusters_api, '_node_endpoints_error', between)

    def connect(self):
        connects.append(self.config.host)
        if self is not m:
            m.config.via_proxy = False  # and switched off again while the test waits
        self.is_connected = True
        return True
    monkeypatch.setattr(PegaProxManager, 'connect_to_proxmox', connect)
    r = _reconfigure(u.op)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert ppglobals.cluster_managers['c1'].config.via_proxy is False
    assert _proxy_audit(db) == []


@pytest.mark.parametrize('method, path', [('put', '/api/clusters/c1'), ('patch', '/api/clusters/c1/config')])
def test_a_switch_back_is_checked_again_under_the_lock(api, seed, db, connects, monkeypatch, method, path):
    """The operator sends via_proxy true, what it is: no switch, past the check. An admin
    switches it off before the edit takes the lock, and under it the operator's true is a
    switch on again, an administrator's alone. The admin's own true is one, audited."""
    u = _users(api, seed)
    m = _existing(via_proxy=True, check_interval=300)
    checks = clusters_api._config_edit_checks

    def between(mgr, data):
        m.config.via_proxy = False      # an admin's switch off, landing here
        return checks(mgr, data)
    monkeypatch.setattr(clusters_api, '_config_edit_checks', between)
    r = getattr(u.op, method)(path, json={'via_proxy': True, 'check_interval': 120})
    assert r.status_code == 403 and r.get_json()['code'] == 'PROXY_NEEDS_ADMIN', r.get_data(as_text=True)
    assert (m.config.via_proxy, m.config.check_interval) == (False, 300)
    assert _proxy_audit(db) == []
    r = getattr(u.admin, method)(path, json={'via_proxy': True})
    assert r.status_code == 200 and m.config.via_proxy is True
    assert [row['user'] != 'op' for row in _audit(db, 'cluster.proxy_on')] == [True]


@pytest.mark.parametrize('method, path', [('put', '/api/clusters/c1'), ('patch', '/api/clusters/c1/config')])
def test_a_body_naming_the_switch_lets_no_admin_switch_in_while_it_edits(api, seed, db, connects,
                                                                         monkeypatch, method, path):
    """The same true is no switch, and it went without the lock: an admin's switch off that
    landed while it set the fields was undone by its true, as the operator's proxy_on. It
    takes the lock every switch is made under, and the admin's switch comes after it."""
    u = _users(api, seed)
    m = _existing(via_proxy=True)
    state = clusters_api._proxy_state
    admin = []

    def fields_next(cfg):
        # read just before the fields are set: an admin's switch lands here unless the
        # edit holds the lock, else it waits for the edit
        if not admin:
            admin.append('waits' if clusters_api._adding.locked() else 'landed')
            if admin == ['landed']:
                m.config.via_proxy = False
        return state(cfg)
    monkeypatch.setattr(clusters_api, '_proxy_state', fields_next)
    r = getattr(u.op, method)(path, json={'via_proxy': True, 'check_interval': 120})
    assert r.status_code == 200, r.get_data(as_text=True)
    if admin == ['waits']:
        m.config.via_proxy = False
    assert m.config.via_proxy is False, "the admin's switch off was undone by the operator's true"
    assert _proxy_audit(db) == []


def test_an_add_behind_the_proxy_that_cannot_be_stored_is_not_added(api, seed, db, connects, monkeypatch):
    """Answered 201 and audited, an add whose row was not stored was gone at the next start.
    Now it is not added: no manager runs, nothing is audited. One without the switch is
    saved as before."""
    u = _users(api, seed)
    started = []
    monkeypatch.setattr(PegaProxManager, 'start', lambda self: started.append(self.config.name))
    monkeypatch.setattr(clusters_api, 'save_cluster_row', _boom)
    r = u.admin.post('/api/clusters', json=_add_body())
    assert r.status_code == 500 and 'not added' in r.get_json()['error'], r.get_data(as_text=True)
    assert ppglobals.cluster_managers == {} and started == []
    assert _audit(db, 'cluster.added') == [] and _proxy_audit(db) == []
    r = u.admin.post('/api/clusters', json=_add_body(name='plain', via_proxy=False))
    assert r.status_code == 201, r.get_data(as_text=True)
    assert started == ['plain']


def test_a_re_configure_of_the_proxy_that_cannot_be_stored_keeps_the_old_manager(api, seed, db, connects,
                                                                                monkeypatch):
    """A switch on with the proxy at a new host: the old manager was stopped, the new one ran
    and was audited, and the next start took the row from before. Now the old one runs on,
    the node passwords the move cleared are back, nothing is audited. A re-configure that
    leaves the proxy as it is is saved as before."""
    u = _users(api, seed)
    m = _existing()
    db.save_node_credential('c1', 'pve1', 'node-pw', 'alice')
    stopped = []
    monkeypatch.setattr(PegaProxManager, 'stop', lambda self: stopped.append(self))
    monkeypatch.setattr(clusters_api, 'save_cluster_row', _boom)
    r = _reconfigure(u.admin, via_proxy=True, host='proxy.example.test')
    assert r.status_code == 500 and 'nothing was re-configured' in r.get_json()['error'], r.get_data(as_text=True)
    assert ppglobals.cluster_managers['c1'] is m and stopped == []
    assert (m.config.via_proxy, m.config.host) == (False, ROW['host'])
    assert db.node_credential_secrets('c1') == {'pve1': 'node-pw'}
    assert _audit(db, 'cluster.reconfigured') == [] and _proxy_audit(db) == []
    assert _audit(db, 'cluster.node_credential_removed') == []
    r = _reconfigure(u.admin)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert ppglobals.cluster_managers['c1'] is not m and stopped == [m]


@pytest.mark.parametrize('body', [{'via_proxy': True, 'host': 'proxy.example.test', 'pass': 'pw2'},
                                  {'via_proxy': True, 'node_endpoints': {}}], ids=['host', 'node-endpoints'])
@pytest.mark.parametrize('method, path', [('put', '/api/clusters/c1'), ('patch', '/api/clusters/c1/config')])
def test_a_switch_with_a_move_that_cannot_be_stored_keeps_the_node_passwords_and_the_login(
        api, seed, db, connects, monkeypatch, method, path, body):
    """The switch moves where the node passwords go (a new host, an endpoint taken away):
    they were cleared, audited and the login dropped before the row was written, and a row
    that was not stored put the config back alone, the answer saying nothing was changed.
    Now the passwords are back, nothing is audited, the login stays. Stored, the same edit
    clears them, says so and logs in afresh."""
    u = _users(api, seed)
    m = _existing(node_endpoints={'pve1': {'host': '10.0.0.11'}})
    db.save_node_credential('c1', 'pve1', 'node-pw', 'alice')
    m.current_host, m.is_connected, m._ticket = ROW['host'], True, 'PVE:root@pam:old'
    stored = clusters_api.save_cluster_row
    monkeypatch.setattr(clusters_api, 'save_cluster_row', _boom)
    r = getattr(u.admin, method)(path, json=dict(body))
    assert r.status_code == 500 and 'nothing was changed' in r.get_json()['error'], r.get_data(as_text=True)
    assert 'node_passwords_cleared' not in r.get_json()
    assert db.node_credential_secrets('c1') == {'pve1': 'node-pw'}
    assert _audit(db, 'cluster.node_credential_removed') == []
    assert (m.current_host, m.is_connected, m._ticket) == (ROW['host'], True, 'PVE:root@pam:old')
    assert (m.config.via_proxy, m.config.host, m.config.pass_) == (False, ROW['host'], 'pw')
    assert m.config.node_endpoints == {'pve1': {'host': '10.0.0.11'}}
    monkeypatch.setattr(clusters_api, 'save_cluster_row', stored)
    r = getattr(u.admin, method)(path, json=dict(body))
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()['node_passwords_cleared'] == ['pve1']
    assert db.node_credential_secrets('c1') == {} and len(_audit(db, 'cluster.node_credential_removed')) == 1
    assert (m.current_host, m.is_connected, m.config.via_proxy) == (None, False, True)


# --- the field goes where a cluster field goes --------------------------------------------------

def test_the_switch_survives_the_row_the_config_and_a_save_without_it(db):
    db.save_cluster('c1', dict(ROW, via_proxy=True))
    assert db.get_cluster('c1')['via_proxy'] is True and db.get_all_clusters()['c1']['via_proxy'] is True
    cfg = PegaProxConfig(db.get_cluster('c1'))
    assert cfg.via_proxy is True
    ppglobals.cluster_managers.clear()
    ppglobals.cluster_managers['c1'] = PegaProxManager('c1', cfg)
    try:
        from pegaprox.core.config import save_config
        assert save_config()
        assert db.get_cluster('c1')['via_proxy'] is True
        # switched off on the running config, the next save of it writes that
        cfg.via_proxy = False
        assert save_config()
        assert db.get_cluster('c1')['via_proxy'] is False
        cfg.via_proxy = True
        assert save_config()
        # a save without it (a backup from before it) keeps what is stored, False is False
        db.save_cluster('c1', dict(ROW))
        assert db.get_cluster('c1')['via_proxy'] is True
        db.save_cluster('c1', dict(ROW, via_proxy=False))
        assert db.get_cluster('c1')['via_proxy'] is False
        # only a real true switches it on
        db.save_cluster('c1', dict(ROW, via_proxy='false'))
        assert db.get_cluster('c1')['via_proxy'] is False
        assert PegaProxConfig(dict(ROW, via_proxy='true')).via_proxy is False
        assert PegaProxConfig(dict(ROW)).via_proxy is False
    finally:
        ppglobals.cluster_managers.clear()


def test_the_list_and_the_export_carry_it(api, seed, db, connects):
    u = _users(api, seed)
    _existing(via_proxy=True)
    _existing('c2')
    listed = {c['id']: c['via_proxy'] for c in u.admin.get('/api/clusters').get_json()}
    assert listed == {'c1': True, 'c2': False}
    assert u.admin.get('/api/clusters/c1/config/export').get_json()['via_proxy'] is True
    assert u.admin.get('/api/clusters/c2/config/export').get_json()['via_proxy'] is False


def test_a_standby_rebuilds_its_manager_and_a_mirror_carries_it(db):
    from pegaprox.core import federation
    db.save_cluster('c1', dict(ROW))
    before = ha._identity_items()
    db.save_cluster('c1', dict(ROW, via_proxy=True))
    assert ha._identity_items()['cluster:c1'] != before['cluster:c1']
    assert 'via_proxy' in federation.CLUSTER_SYNC_COLUMNS
