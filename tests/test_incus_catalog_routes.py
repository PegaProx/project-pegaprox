"""The routes of the Incus image catalogue (api/incus_catalog_api.py), through the real app.

On a real IncusManager on the protocol fake, with the catalogue of the remote put in place
(no network): who may browse and pull, what a confined caller and a non-Incus cluster get,
the unread 503 with its reason, and the image remotes, which only an administrator whom no
tenant or cluster list limits sets. The cluster routes are listed for the route gate here
as the integrator lists them (core/incus_routes.py). MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_catalog_server import PRODUCTS
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity, wait_for
from pegaprox.api.helpers import load_server_settings
from pegaprox.core import incus_catalog as cat
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config
from test_ha_api import _admin
from test_incus_catalog_pull import _ImagesFake

CID = 'inc0cat'
BASE = f'/api/clusters/{CID}/incus/catalog'
MINE = {'incus_catalog.get_catalog', 'incus_catalog.get_catalog_remotes', 'incus_catalog.pull_catalog_image',
        'incus_catalog.get_catalog_pulls'}
IMAGES = dict(cat.DEFAULT_REMOTES[0])
PULL = {'remote': 'images', 'alias': 'debian/13', 'type': 'container'}


@pytest.fixture(autouse=True)
def _nothing_kept():
    cat.forget_catalogues()
    yield
    cat.forget_catalogues()


@pytest.fixture
def listed(monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | MINE)


@pytest.fixture
def incus(api, seed, db, listed):
    fake = _ImagesFake().start()
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    yield api, mgr, fake
    stop_incus_managers(ppglobals.cluster_managers)
    fake.stop()


def _rows():
    return cat.parse_products(PRODUCTS)


def _seed(rows=None, error=None, remote=IMAGES):
    ent = cat._entry(remote)
    ent.rows = rows
    if rows is not None:
        ent.fetched_at, ent.fetched_mono = cat._wall(), cat._clock()
    ent.error, ent.failed_mono = error, (cat._clock() if error else None)


def _user(api, seed, name, **kw):
    return api.as_user(seed.user(name, **kw))


def _creator(api, seed, name='creator'):
    return _user(api, seed, name, role='user', permissions=['vm.create'])


def _confined(api, seed, name='carol'):
    client = _creator(api, seed, name)
    seed.vm_acl(CID, 100, [name])
    return client


# -- browsing -----------------------------------------------------------------------------

def test_the_catalogue_answers_what_the_members_run(incus, seed):
    api, mgr, _fake = incus
    _seed(_rows())
    client = _creator(api, seed)
    r = client.get(BASE + '?remote=images')
    assert r.status_code == 200, r.get_json()
    d = r.get_json()
    assert d['remote'] == 'images' and d['url'] == IMAGES['url'] and d['stale'] is False and d['stale_reason'] is None
    assert d['arches'] == ['x86_64']
    archs = {(i['architecture'], i['type']) for i in d['images']}
    # the members are x86_64: no arm64 image, and the i386 container runs as a personality
    assert archs == {('x86_64', 'container'), ('x86_64', 'virtual-machine'), ('i686', 'container')}
    assert d['total'] == len(d['images']) and d['truncated'] is False
    deb = [i for i in d['images'] if i['alias'] == 'debian/13']
    assert {i['type'] for i in deb} == {'container', 'virtual-machine'}
    # words, type and architecture
    words = client.get(BASE + '?remote=images&q=DEBIAN+13').get_json()['images']
    assert words and all(i['os'] == 'Debian' for i in words)
    vms = client.get(BASE + '?remote=images&type=virtual-machine').get_json()['images']
    assert vms and all(i['type'] == 'virtual-machine' for i in vms)
    arm = client.get(BASE + '?remote=images&arch=arm64').get_json()['images']
    assert arm and {i['architecture'] for i in arm} == {'aarch64'}
    assert client.get(BASE + '?remote=images&arch=amd64').get_json() == \
        client.get(BASE + '?remote=images&arch=x86_64').get_json()


def test_a_remote_never_read_is_503_with_the_reason_and_no_list(incus, seed):
    api, _mgr, _fake = incus
    _seed(None, error='images.linuxcontainers.org/streams/v1/index.json answered HTTP 502')
    r = _creator(api, seed).get(BASE + '?remote=images')
    assert r.status_code == 503
    d = r.get_json()
    assert d['offline'] is True and d['remote'] == 'images' and 'answered HTTP 502' in d['reason']
    assert 'images' not in d and 'image catalogue of remote images' in d['error']


def test_a_list_a_refresh_failed_on_is_shown_and_marked_old(incus, seed):
    api, _mgr, _fake = incus
    _seed(_rows(), error='images.linuxcontainers.org did not answer in time')
    d = _creator(api, seed).get(BASE + '?remote=images').get_json()
    assert d['stale'] is True and 'did not answer' in d['stale_reason'] and d['images']


@pytest.mark.parametrize('query,status,code', [
    ('', 400, 'INCUS_CATALOG_REMOTE_REQUIRED'),
    ('?remote=nope', 404, 'INCUS_CATALOG_NO_REMOTE'),
    ('?remote=https://images.linuxcontainers.org', 404, 'INCUS_CATALOG_NO_REMOTE'),
    ('?remote=images&type=lxc', 400, 'INCUS_BAD_TYPE'),
    ('?remote=images&arch=pdp11', 400, 'INCUS_BAD_ARCH'),
    ('?remote=images&q=' + 'x' * 65, 400, 'INCUS_BAD_QUERY'),
])
def test_a_query_that_is_none_is_refused(incus, seed, query, status, code):
    api, _mgr, _fake = incus
    _seed(_rows())
    r = _creator(api, seed).get(BASE + query)
    assert (r.status_code, r.get_json()['code']) == (status, code)


def test_who_may_browse(incus, seed):
    api, _mgr, _fake = incus
    _seed(_rows())
    assert api.anon().get(BASE + '?remote=images').status_code == 401
    assert _user(api, seed, 'vera', role='viewer').get(BASE + '?remote=images').status_code == 403
    seed.tenant('t1', ['elsewhere'])
    outsider = _user(api, seed, 'otto', role='user', permissions=['vm.create'], tenant_id='t1')
    assert outsider.get(BASE + '?remote=images').status_code == 403
    assert outsider.get(BASE + '/remotes').status_code == 403
    assert _creator(api, seed).get(BASE + '?remote=images').status_code == 200
    # browsing a public list: a confined caller may, pulling it may not
    assert _confined(api, seed).get(BASE + '?remote=images').status_code == 200


def test_the_remotes_of_the_cluster_route_read_nothing(incus, seed, monkeypatch):
    api, _mgr, _fake = incus
    monkeypatch.setattr(cat, 'fetch_catalogue', lambda remote: pytest.fail('read a remote'))
    d = _creator(api, seed).get(BASE + '/remotes').get_json()
    assert d == {'remotes': [dict(IMAGES, fetched_at=None, age=None, stale=None, error=None)]}


# -- only on Incus, and only where listed ---------------------------------------------------

def test_a_cluster_that_is_no_incus_cluster_gets_only_on_incus(api, seed):
    pve = api.set_manager(CID, api.make_fake_manager(CID, 'proxmox'))
    admin = _admin(api, seed)
    for method, path, kw in (('get', BASE + '?remote=images', {}), ('get', BASE + '/remotes', {}),
                             ('post', BASE + '/pull', {'json': PULL}), ('get', BASE + '/pulls', {})):
        r = getattr(admin, method)(path, **kw)
        assert r.status_code == 400 and r.get_json()['code'] == 'ONLY_ON_INCUS', path
    assert not pve.method_calls


def test_the_gate_refuses_them_on_incus_until_they_are_listed(api, seed, db, monkeypatch):
    # MK Dec 2026 - listed since the merge of phase 2: taken out again here
    assert MINE <= incus_routes.INCUS_ENDPOINTS
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS - MINE)
    fake = _ImagesFake().start()
    try:
        store(db, CID, fake, trusted_identity(fake))
        mgr = manager_from_db(db, CID)
        assert mgr.connect()
        api.set_manager(CID, mgr)
        save_config()
        admin = _admin(api, seed)
        for method, path in (('get', BASE + '?remote=images'), ('post', BASE + '/pull')):
            r = getattr(admin, method)(path, **({'json': PULL} if method == 'post' else {}))
            assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'
        assert fake.pulls == []
    finally:
        stop_incus_managers(ppglobals.cluster_managers)
        fake.stop()


def test_the_walk_of_the_gate_gets_no_500_and_reads_no_remote(incus, seed, monkeypatch):
    # what tests/test_incus_route_gate.py does with every listed route once these are listed:
    # an empty body and no query answer without a 500, and nothing is fetched from outside
    import test_incus_route_gate as gate
    api, _mgr, fake = incus
    monkeypatch.setitem(gate._VALUES, 'cluster_id', CID)
    monkeypatch.setattr(cat, 'fetch_catalogue', lambda remote: pytest.fail('read a remote'))
    mine = [r for r in gate._routes(api.app) if r[2] in MINE]
    assert {r[2] for r in mine} == MINE
    refused, through, failures = gate._walk(_admin(api, seed), mine)
    assert not refused and not failures, (refused, failures)
    assert sorted(s for _m, _r, _e, s in through) == [200, 200, 400, 400]
    assert fake.pulls == []


# -- the pull -----------------------------------------------------------------------------

def test_the_pull_route_starts_a_pull_and_audits_it(incus, seed, db):
    api, mgr, fake = incus
    r = _creator(api, seed).post(BASE + '/pull', json=dict(PULL, target='incus1'))
    assert r.status_code == 200, r.get_json()
    d = r.get_json()
    assert d['success'] is True and d['node'] == 'incus1' and d['data']['alias'] == 'debian/13'
    assert fake.pulls[0]['body']['source'] == {'type': 'image', 'mode': 'pull', 'server': IMAGES['url'],
                                               'protocol': 'simplestreams', 'alias': 'debian/13',
                                               'image_type': 'container'}
    rows = db.get_audit_log(limit=20, action='incus.image_pull')
    assert rows and rows[0]['user'] == 'creator' and 'debian/13' in rows[0]['details']
    assert wait_for(lambda: mgr.catalog_pull(d['task'])['state'] == 'OK', 10)
    pulls = _creator(api, seed).get(BASE + '/pulls').get_json()['pulls']
    assert pulls[0]['upid'] == d['task'] and len(pulls[0]['fingerprint']) == 64
    # a second one of the alias while one runs names the one in flight
    fake.plan_operation(hold=True)
    first = _creator(api, seed).post(BASE + '/pull', json=PULL).get_json()
    again = _creator(api, seed).post(BASE + '/pull', json=PULL)
    assert again.status_code == 409 and again.get_json() == {'error': 'debian/13 is being pulled already',
                                                            'code': 'INCUS_PULL_RUNNING', 'task': first['task']}
    fake.finish_operation(first['task'])


def test_a_confined_caller_neither_pulls_nor_lists_the_pulls(incus, seed):
    api, _mgr, fake = incus
    carol = _confined(api, seed)
    r = carol.post(BASE + '/pull', json=PULL)
    assert r.status_code == 403 and r.get_json() == {'error': 'Access denied: this action affects the whole cluster'}
    assert carol.get(BASE + '/pulls').status_code == 403
    assert fake.pulls == []


def test_who_may_pull(incus, seed):
    api, _mgr, fake = incus
    assert api.anon().post(BASE + '/pull', json=PULL).status_code == 401
    assert _user(api, seed, 'vera', role='viewer').post(BASE + '/pull', json=PULL).status_code == 403
    assert _user(api, seed, 'uwe', role='user').post(BASE + '/pull', json=PULL).status_code == 403
    assert fake.pulls == []
    assert _admin(api, seed).post(BASE + '/pull', json=PULL).status_code == 200


@pytest.mark.parametrize('body,code', [
    ({}, 'INCUS_CATALOG_REMOTE_REQUIRED'), ('x', 'INVALID_BODY'), ([PULL], 'INVALID_BODY'),
    (dict(PULL, alias=None), 'INCUS_BAD_ALIAS'), (dict(PULL, alias='../../x'), 'INCUS_BAD_ALIAS'),
    (dict(PULL, type='lxc'), 'INCUS_BAD_TYPE'), (dict(PULL, target=5), 'INCUS_BAD_MEMBER'),
    (dict(PULL, target='nope'), 'INCUS_BAD_MEMBER'), (dict(PULL, remote='nope'), 'INCUS_CATALOG_NO_REMOTE'),
])
def test_a_pull_body_that_is_none_sends_nothing(incus, seed, body, code):
    api, _mgr, fake = incus
    r = _creator(api, seed).post(BASE + '/pull', json=body)
    assert 400 <= r.status_code < 500 and r.get_json()['code'] == code, r.get_json()
    assert fake.pulls == []


def test_a_cluster_that_is_not_connected_gets_503(incus, seed):
    api, mgr, fake = incus
    mgr.disconnect()
    assert _creator(api, seed).post(BASE + '/pull', json=PULL).status_code == 503
    assert fake.pulls == []


# -- the remotes of the installation ------------------------------------------------------

REMOTES = '/api/incus/image-remotes'
LAN = [{'name': 'lan', 'url': 'https://mirror.lan/ss/', 'allow_private': True},
       {'name': 'images', 'url': 'https://images.linuxcontainers.org'}]


def test_an_admin_reads_and_sets_the_remotes(api, seed, db):
    admin = _admin(api, seed)
    d = admin.get(REMOTES).get_json()
    assert d['remotes'] == [dict(IMAGES, fetched_at=None, age=None, stale=None, error=None)]
    assert d['default'] == [IMAGES] and d['max'] == 16
    r = admin.put(REMOTES, json={'remotes': LAN})
    assert r.status_code == 200, r.get_json()
    stored = [{'name': 'lan', 'url': 'https://mirror.lan/ss', 'allow_private': True},
              {'name': 'images', 'url': 'https://images.linuxcontainers.org', 'allow_private': False}]
    assert load_server_settings()[cat.REMOTES_SETTING] == stored
    assert [x['name'] for x in admin.get(REMOTES).get_json()['remotes']] == ['lan', 'images']
    rows = db.get_audit_log(limit=10, action='settings.incus_image_remotes')
    assert rows and 'lan=https://mirror.lan/ss (private)' in rows[0]['details']
    # no remote at all is a list too, and it stays empty
    assert admin.put(REMOTES, json={'remotes': []}).status_code == 200
    assert admin.get(REMOTES).get_json()['remotes'] == []


def test_a_custom_role_with_admin_settings_may_read_but_not_set_them(api, seed):
    setter = _user(api, seed, 'setter', role='user', permissions=['admin.settings'])
    assert setter.get(REMOTES).status_code == 200
    r = setter.put(REMOTES, json={'remotes': LAN})
    assert r.status_code == 403 and r.get_json()['code'] == 'INCUS_REMOTES_ADMIN_ONLY'
    assert cat.REMOTES_SETTING not in load_server_settings()


def test_an_admin_a_tenant_override_lowers_may_not_set_them(api, seed):
    # an admin mapped down to viewer where they live (LDAP group mappings) is no admin here
    capped = api.as_user(seed.user('capped', role='admin', tenant_permissions={'default': {'role': 'viewer'}}))
    assert capped.put(REMOTES, json={'remotes': LAN}).status_code == 403
    assert cat.REMOTES_SETTING not in load_server_settings()


def test_a_user_reads_no_remotes_here(api, seed):
    assert _creator(api, seed).get(REMOTES).status_code == 403
    assert _creator(api, seed).put(REMOTES, json={'remotes': LAN}).status_code == 403
    assert api.anon().get(REMOTES).status_code == 401


@pytest.mark.parametrize('body,field', [
    ({'remotes': [{'name': 'x', 'url': 'http://plain.lan'}]}, 'url'),
    ({'remotes': [{'name': 'x', 'url': 'https://a.lan'}, {'name': 'x', 'url': 'https://b.lan'}]}, 'name'),
    ({'remotes': [{'name': 'x', 'url': 'https://a.lan', 'allow_private': 'yes'}]}, 'allow_private'),
])
def test_a_list_that_is_none_is_refused_and_nothing_stored(api, seed, body, field):
    r = _admin(api, seed).put(REMOTES, json=body)
    assert r.status_code == 400 and r.get_json()['code'] == 'INVALID_FIELD' and r.get_json()['field'] == field
    assert cat.REMOTES_SETTING not in load_server_settings()
    assert _admin(api, seed, 'root2').put(REMOTES, json={'nope': 1}).status_code == 400


def test_a_remote_taken_out_is_gone_for_the_catalogue_and_the_pull(incus, seed):
    api, mgr, fake = incus
    _seed(_rows())
    admin = _admin(api, seed)
    assert admin.put(REMOTES, json={'remotes': LAN[:1]}).status_code == 200
    # what was kept of it went with it
    assert cat.peek_catalogue(IMAGES) is None
    assert admin.get(BASE + '?remote=images').status_code == 404
    assert admin.post(BASE + '/pull', json=PULL).get_json()['code'] == 'INCUS_CATALOG_NO_REMOTE'
    assert admin.post(BASE + '/pull', json=dict(PULL, remote='lan')).status_code == 200
    assert fake.pulls[-1]['body']['source']['server'] == 'https://mirror.lan/ss'


# -- written on their own ------------------------------------------------------------------

def test_a_save_of_the_whole_settings_never_writes_the_remotes(api, seed, db):
    """The server form and the ACME request save back every setting they read. A read taken
    before an admin changed the remotes must not put the old list back."""
    from pegaprox.api.helpers import save_server_settings
    admin = _admin(api, seed)
    assert admin.put(REMOTES, json={'remotes': LAN}).status_code == 200
    stale = load_server_settings()
    assert [r['name'] for r in stale[cat.REMOTES_SETTING]] == ['lan', 'images']
    assert admin.put(REMOTES, json={'remotes': LAN[:1]}).status_code == 200
    assert save_server_settings(stale) is True
    assert [r['name'] for r in db.get_server_setting(cat.REMOTES_SETTING)] == ['lan']
    # nor does a bulk save that names them bring in a list of its own
    assert save_server_settings({cat.REMOTES_SETTING: [], 'session_timeout': 3600}) is True
    assert [r['name'] for r in db.get_server_setting(cat.REMOTES_SETTING)] == ['lan']
    r = admin.post('/api/settings/server', json={cat.REMOTES_SETTING: [], 'session_timeout': 3600})
    assert r.status_code == 200, r.data
    assert [x['name'] for x in admin.get(REMOTES).get_json()['remotes']] == ['lan']


def test_the_remotes_route_writes_its_key_alone(api, seed, db, monkeypatch):
    admin = _admin(api, seed)
    db.save_server_setting('session_timeout', 1800)
    assert admin.put(REMOTES, json={'remotes': LAN[:1]}).status_code == 200
    assert db.get_server_setting(cat.REMOTES_SETTING) == [
        {'name': 'lan', 'url': 'https://mirror.lan/ss', 'allow_private': True}]
    assert db.get_server_setting('session_timeout') == 1800

    # a write that fails is said, and nothing is audited as set
    def _broken(key, value):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(db, 'save_server_setting', _broken)
    r = admin.put(REMOTES, json={'remotes': LAN})
    assert r.status_code == 500 and r.get_json()['code'] == 'SAVE_FAILED'
    assert len(db.get_audit_log(limit=10, action='settings.incus_image_remotes')) == 1
