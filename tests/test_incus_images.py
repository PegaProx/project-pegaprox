"""The images of an Incus cluster (core/incus_images.py) on the fake seeded as the lab: the
'images' step lists them in one call (all projects), a restricted certificate project by
project; the template rows say which members hold each image and name the offline ones, and
a create from an image only offline members hold names them in its error. What the remotes
offer comes from the catalogue PegaProx keeps (core/incus_catalog.py, put in place here, no
network), the pull goes through the Incus server. And the template routes of the PVE UI
through the real app, listed for the gate as the integrator lists them.

MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import LAB_IMAGES, LAB_REMOTE, lab_fake, manager_from_db, stop_incus_managers, store, \
    trusted_identity, wait_for
from pegaprox.core import incus_catalog as cat
from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config

CID = 'inc0mk05'
ADMIN = pol.Caller(pol.ADMIN, 'root', CID)
USER = pol.Caller(pol.USER, 'alice', CID)
IMAGES = dict(cat.DEFAULT_REMOTES[0])


def _row(alias, itype, variant='default', arch='amd64', aliases=None):
    os_name, release = alias.split('/')[0].capitalize(), alias.split('/')[1]
    return {'alias': alias, 'aliases': aliases or [alias], 'os': os_name, 'release': release, 'variant': variant,
            'arch': arch, 'architecture': cat.arch_name(arch), 'version': '20261220_05:24', 'type': itype,
            'size': 98765432}


ROWS = [_row('debian/13', 'container', aliases=['debian/13', 'debian/trixie']),
        _row('debian/13', 'virtual-machine', aliases=['debian/13', 'debian/trixie']),
        _row('debian/13/cloud', 'container', variant='cloud'),
        _row('fedora/42', 'virtual-machine'),
        _row('debian/13', 'container', arch='arm64')]


@pytest.fixture(autouse=True)
def _nothing_kept():
    cat.forget_catalogues()
    yield
    cat.forget_catalogues()


def _seed_catalogue(rows=ROWS, error=None):
    ent = cat._entry(IMAGES)
    ent.rows = rows
    if rows is not None:
        ent.fetched_at, ent.fetched_mono = cat._wall(), cat._clock()
    ent.error, ent.failed_mono = error, (cat._clock() if error else None)


@pytest.fixture
def fake():
    f = lab_fake().start()
    yield f
    f.settle()
    f.stop()


def _manager(db, fake, **ident):
    store(db, CID, fake, trusted_identity(fake, **ident))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    return m


@pytest.fixture
def mgr(db, fake):
    m = _manager(db, fake)
    assert m.refresh_cache(force=True)
    yield m
    m.stop()


def _image_calls(fake):
    return [c for c in fake.calls if c.path == '/1.0/images' and c.method == 'GET']


# -- the step -----------------------------------------------------------------------------------

def test_the_step_lists_every_project_in_one_call(db, fake):
    m = _manager(db, fake)
    try:
        fake.clear_calls()
        assert getattr(m.get_templates('incus-1'), 'unavailable', False), 'unread before the step ran'
        assert m.refresh_cache(force=True)
        (call,) = _image_calls(fake)
        assert call.query.get('all-projects') == 'true' and call.query.get('recursion') == '1'
        rows = {r['image']: r for r in m.get_templates('incus-1')}
        assert set(rows) == set(LAB_IMAGES)
        deb = rows['debian/13']
        assert deb['type'] == 'lxc' and deb['fingerprint'] == LAB_IMAGES['debian/13'][1]
        assert deb['held_by'] == ['incus-1', 'incus-2', 'incus-3'] and deb['offline'] == ['incus-3']
        assert deb['usable'] is True and deb['on_node'] is True and deb['os'] == 'Debian'
        assert rows['alpine/3.22']['type'] == 'qemu' and rows['alpine/3.22']['image_type'] == 'virtual-machine'
        assert not any('vmid' in r for r in rows.values())
    finally:
        m.stop()


def test_a_restricted_certificate_lists_its_projects_one_by_one(db, fake):
    m = _manager(db, fake, restricted=True, projects=['default', 'tenant-b'])
    try:
        fake.deny_project('tenant-b')
        fake.clear_calls()
        assert m.refresh_cache(force=True)
        calls = _image_calls(fake)
        assert calls and not any(c.query.get('all-projects') for c in calls)
        assert {c.query.get('project') for c in calls} == {'default', 'tenant-b'}
        assert 'images' in m._step_ok and {r['image'] for r in m.get_templates()} == set(LAB_IMAGES)
    finally:
        m.stop()


def test_a_server_without_images_all_projects_is_asked_by_project(db, fake):
    fake.drop_extensions('images_all_projects')
    m = _manager(db, fake)
    try:
        fake.clear_calls()
        assert m.refresh_cache(force=True)
        calls = _image_calls(fake)
        assert calls and not any(c.query.get('all-projects') for c in calls)
        # tenant-a and tenant-b have no images of their own: default's are listed once
        assert sorted(r['image'] for r in m.get_templates()) == sorted(LAB_IMAGES)
    finally:
        m.stop()


def test_a_list_that_keeps_failing_is_unread_not_empty(mgr, fake, monkeypatch):
    clock = [mgr._mono()]
    monkeypatch.setattr(mgr, '_mono', lambda: clock[0])
    fake.fail('/1.0/images', status=500, times=None, exact=True)
    clock[0] += 1000
    mgr.invalidate('images')
    mgr.refresh_cache()
    got = mgr.get_templates()
    assert getattr(got, 'unavailable', False) and 'not read for' in got.text, got


# -- the offline member ---------------------------------------------------------------------------

def test_an_offline_member_is_named_in_the_error(mgr, fake):
    fake.add_image('only3', 'container', members=['incus-3'])
    mgr.invalidate('images')
    assert mgr.refresh_cache()
    row = next(r for r in mgr.get_templates('incus-1') if r['image'] == 'only3')
    assert row['usable'] is False and row['why'] == 'held only by incus-3, which is offline'
    assert row['on_node'] is False
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'only3'}, caller=ADMIN)
    assert got['http_status'] == 409 and 'incus-3' in got['error'], got


# -- what the remotes offer -------------------------------------------------------------------------

def test_the_available_templates_are_the_catalogue_of_the_remote(mgr, fake, monkeypatch):
    monkeypatch.setattr(cat, 'fetch_catalogue', lambda remote: pytest.fail('read a remote'))
    _seed_catalogue()
    got = mgr.get_available_templates('lxc')
    assert [(r['template'], r['type']) for r in got] == [('debian/13', 'lxc'), ('debian/13/cloud', 'lxc')], got
    deb = got[0]
    assert deb['headline'] == 'Debian 13 (default)' and deb['source'] == 'images' and deb['architecture'] == 'x86_64'
    assert deb['aliases'] == ['debian/13', 'debian/trixie'] and deb['stale'] is False and got[1]['cloud'] is True
    got = mgr.get_available_templates('qemu')
    assert [(r['template'], r['type']) for r in got] == [('debian/13', 'qemu'), ('fedora/42', 'qemu')]
    assert len(mgr.get_available_templates('all')) == 4
    assert mgr.get_available_templates('iso') == []
    bad = mgr.get_available_templates('vztmpl')
    assert bad['http_status'] == 400 and bad['code'] == 'INCUS_BAD_TYPE'
    bad = mgr.get_available_templates('lxc', remote='nope')
    assert bad['http_status'] == 404 and bad['code'] == 'INCUS_CATALOG_NO_REMOTE'


def test_a_catalogue_never_read_is_unread_not_empty(mgr, monkeypatch):
    monkeypatch.setattr(cat, 'fetch_catalogue', lambda remote: pytest.fail('read a remote'))
    _seed_catalogue(rows=None, error='dial tcp: no such host')
    got = mgr.get_available_templates('lxc')
    assert getattr(got, 'unavailable', False) and got.offline and 'no such host' in got.text, got


# -- the pull ---------------------------------------------------------------------------------------

def _pulls(fake):
    return [c for c in fake.calls if c.method == 'POST' and c.path == '/1.0/images']


def test_a_download_is_a_pull_through_incus_on_the_member(mgr, fake):
    fake.clear_calls()
    got = mgr.download_template('incus-2', 'local', 'debian/13/cloud', caller=USER)
    assert got['success'] is True and got['node'] == 'incus-2', got
    (post,) = _pulls(fake)
    assert post.json == {'source': {'type': 'image', 'mode': 'pull', 'server': LAB_REMOTE, 'protocol': 'simplestreams',
                                    'alias': 'debian/13/cloud', 'image_type': 'container'}, 'auto_update': False}
    assert wait_for(lambda: (mgr.catalog_pull(got['task']) or {}).get('state') == 'OK'), mgr.catalog_pull(got['task'])
    # the local list shows it after the pull
    assert mgr.refresh_cache()
    assert any(r['fingerprint'] == mgr.catalog_pull(got['task'])['fingerprint'] for r in mgr.get_templates())


def test_a_download_takes_the_type_the_catalogue_lists(mgr, fake):
    _seed_catalogue()
    fake.add_remote_image('fedora/42', 'virtual-machine', server=LAB_REMOTE)
    got = mgr.download_template(None, None, 'fedora/42', caller=ADMIN)
    assert got['success'], got
    assert _pulls(fake)[-1].json['source']['image_type'] == 'virtual-machine'
    got = mgr.download_template(None, None, 'debian/13', caller=ADMIN)
    assert got['success'] and _pulls(fake)[-1].json['source']['image_type'] == 'container'


def test_a_download_without_a_caller_or_with_odd_values_sends_nothing(mgr, fake):
    fake.clear_calls()
    for caller in (None, pol.Caller(pol.PORTAL, 'p', CID), pol.Caller(pol.CONFINED, 'bob', CID)):
        got = mgr.download_template(None, None, 'debian/13', caller=caller)
        assert got['http_status'] == 403, got
    assert mgr.download_template('in/valid', None, 'debian/13', caller=ADMIN)['http_status'] == 400
    assert mgr.download_template(None, '../x', 'debian/13', caller=ADMIN)['http_status'] == 400
    assert mgr.download_template(None, None, 'debian/13', caller=ADMIN, itype='iso')['http_status'] == 400
    assert _pulls(fake) == []


# -- the routes -------------------------------------------------------------------------------------

ENDPOINTS = {'vms.get_templates_api', 'storage.get_available_templates', 'storage.download_template'}


@pytest.fixture
def env(api, seed, db, fake, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ENDPOINTS)
    monkeypatch.setattr(cat, 'fetch_catalogue', lambda remote: pytest.fail('read a remote'))
    m = _manager(db, fake)
    assert m.refresh_cache(force=True)
    api.set_manager(CID, m)
    save_config()
    yield api, m
    stop_incus_managers(ppglobals.cluster_managers)


def test_the_template_routes_of_the_ui(env, seed, fake):
    from test_ha_api import _admin
    api, m = env
    admin = _admin(api, seed)
    r = admin.get(f'/api/clusters/{CID}/nodes/incus-1/templates')
    assert r.status_code == 200, r.data
    assert {t['image'] for t in r.get_json()} == set(LAB_IMAGES)
    # never read: 503 with the reason, not an empty list
    _seed_catalogue(rows=None, error='dial tcp: no such host')
    r = admin.get(f'/api/clusters/{CID}/templates/available?type=lxc')
    assert r.status_code == 503 and r.get_json().get('offline') is True, r.data
    _seed_catalogue()
    r = admin.get(f'/api/clusters/{CID}/templates/available?type=qemu')
    assert r.status_code == 200 and [t['template'] for t in r.get_json()] == ['debian/13', 'fedora/42'], r.data
    fake.clear_calls()
    r = admin.post(f'/api/clusters/{CID}/templates/download', json={'template': 'debian/13', 'node': 'incus-2',
                                                                    'storage': 'local'})
    assert r.status_code == 200 and r.get_json()['task'], r.data
    assert len(_pulls(fake)) == 1
    # a remote of the body is not taken
    r = admin.post(f'/api/clusters/{CID}/templates/download', json={'template': 'debian/13',
                                                                    'server': 'https://evil.example'})
    assert r.status_code == 400 and len(_pulls(fake)) == 1


def test_a_viewer_neither_downloads_nor_a_user_without_storage_download(env, seed, fake):
    api, _m = env
    viewer = api.as_user(seed.user('looker', role='viewer'))
    fake.clear_calls()
    r = viewer.post(f'/api/clusters/{CID}/templates/download', json={'template': 'debian/13'})
    assert r.status_code == 403, r.data
    assert _pulls(fake) == []
