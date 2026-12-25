"""PegaProx reads the simplestreams catalogue of an image remote itself (core/incus_catalog.py).

Against a small simplestreams tree served over https by tests/_incus_catalog_server.py, with
a CA of its own that only these tests trust (incus_catalog.CA_FILE, a fixture): what is kept
of the products, the caps, the redirects, the address guard before the connection and on the
socket, the deadlines, no proxy of the environment, and the cache that keeps the last good
list when a refresh fails and answers unread when there never was one. MK Dec 2026 (#542)
"""
import json
import time

import gevent
import pytest

from _incus_catalog_server import INDEX, PRODUCTS, CatalogServer, CatalogCA, resolve_to_loopback
from pegaprox.core import incus_catalog as cat


@pytest.fixture(scope='module')
def ca(tmp_path_factory):
    return CatalogCA(str(tmp_path_factory.mktemp('catalogue-ca')))


@pytest.fixture
def trust(ca, monkeypatch):
    # this test trusts the CA of the test server, nothing else does
    monkeypatch.setattr(cat, 'CA_FILE', ca.ca_file)


@pytest.fixture
def srv(ca):
    s = CatalogServer(ca).start()
    s.serve_tree(INDEX, PRODUCTS)
    yield s
    s.stop()


@pytest.fixture(autouse=True)
def _nothing_kept():
    cat.forget_catalogues()
    yield
    cat.forget_catalogues()


def _remote(srv, host='127.0.0.1', private=True):
    return {'name': 'test', 'url': srv.url(host), 'allow_private': private}


def _fails(remote, match):
    with pytest.raises(cat._FetchFailed) as e:
        cat.fetch_catalogue(remote)
    assert match in str(e.value), str(e.value)
    return str(e.value)


# -- what is read --------------------------------------------------------------------------

def _row(rows, alias, arch, itype):
    got = [r for r in rows if r['alias'] == alias and r['arch'] == arch and r['type'] == itype]
    assert len(got) == 1, (alias, arch, itype, rows)
    return got[0]


def test_the_newest_version_of_each_product_becomes_a_row_per_type(srv, trust):
    rows = cat.fetch_catalogue(_remote(srv))
    assert srv.hits == ['/streams/v1/index.json', '/streams/v1/images.json']
    assert srv.headers[0]['User-Agent'] == 'PegaProx'
    deb = _row(rows, 'debian/13', 'amd64', 'container')
    # squashfs is the root a container is pulled with, as upstream prefers it
    assert deb == {'alias': 'debian/13', 'aliases': ['debian/trixie/default', 'debian/13/default', 'debian/trixie',
                                                     'debian/13'],
                   'os': 'Debian', 'release': 'trixie', 'variant': 'default', 'arch': 'amd64', 'architecture': 'x86_64',
                   'version': '20261220_02:03', 'type': 'container', 'size': 1224 + 100000}
    assert _row(rows, 'debian/13', 'amd64', 'virtual-machine')['size'] == 1224 + 300000
    assert _row(rows, 'debian/13', 'arm64', 'container')['architecture'] == 'aarch64'
    # a container with a root tarball only, no VM of it
    alp = _row(rows, 'alpine/3.22/cloud', 'amd64', 'container')
    assert alp['size'] == 30 and alp['variant'] == 'cloud'
    assert not [r for r in rows if r['alias'] == 'alpine/3.22/cloud' and r['type'] == 'virtual-machine']
    assert _row(rows, 'alpine/3.22/i386only', 'i386', 'container')['architecture'] == 'i686'
    # the newest version lists a file twice, upstream skips it: the one before counts
    assert _row(rows, 'dup/1', 'amd64', 'container')['version'] == '20261219_00:00'
    # aliases that are none are dropped, a product without one, an unknown architecture and a
    # product without a version named by its date are left out
    assert _row(rows, 'ok/one', 'amd64', 'container')['aliases'] == ['ok/one']
    names = {a for r in rows for a in r['aliases']}
    assert not names & {'pdp/1', 'novers/1', '../etc/passwd', 'with space'}
    assert not [r for r in rows if r['os'] == 'None']
    # text is bounded and printable, a field of the wrong kind is empty, a negative size is none
    junk = _row(rows, 'junk/1', 'amd64', 'container')
    assert junk['os'] == 'Junk' + 'x' * 60 and junk['release'] == '' and junk['size'] is None
    assert set(deb) == {'alias', 'aliases', 'os', 'release', 'variant', 'arch', 'architecture', 'version', 'type',
                        'size'}


def test_the_index_names_the_products_files_and_nothing_else(srv, trust):
    index = {'index': {
        'a': {'datatype': 'image-downloads', 'path': 'streams/v1/images.json', 'products': ['x']},
        'b': {'datatype': 'image-downloads', 'path': '../../etc/passwd', 'products': ['x']},
        'c': {'datatype': 'image-downloads', 'path': 'https://other.test/streams/v1/x.json', 'products': ['x']},
        'd': {'datatype': 'image-downloads', 'path': 'streams/v1/empty.json', 'products': []},
        'e': {'datatype': 'image-downloads', 'path': 'streams/v1/images.json', 'products': ['x']},
    }}
    assert cat.parse_index(index) == ['streams/v1/images.json']
    srv.routes['/streams/v1/index.json'] = ('json', {'index': {}})
    _fails(_remote(srv), 'names no image products')


# -- TLS ----------------------------------------------------------------------------------

def test_a_certificate_no_one_trusts_is_refused(srv, monkeypatch):
    # without the fixture the system store decides, and it does not know the test CA
    assert cat.CA_FILE is None
    _fails(_remote(srv), 'CERTIFICATE_VERIFY_FAILED')
    assert srv.hits == []


def test_the_host_name_is_checked(srv, trust, monkeypatch):
    resolve_to_loopback(monkeypatch, 'mismatch.test')
    _fails(_remote(srv, 'mismatch.test'), 'TLS with mismatch.test')
    assert srv.hits == []
    # the name the certificate holds passes
    resolve_to_loopback(monkeypatch, 'catalog.test')
    assert cat.fetch_catalogue(_remote(srv, 'catalog.test'))


# -- caps ---------------------------------------------------------------------------------

def _padded(doc, size):
    body = json.dumps(dict(doc, pad='x' * size)).encode()
    assert len(body) > size
    return body


def test_the_index_is_capped_at_one_mib_as_it_streams_in(srv, trust):
    assert cat.INDEX_CAP == 1 << 20 and cat.PRODUCTS_CAP == 64 << 20
    srv.routes['/streams/v1/index.json'] = ('chunked', _padded(INDEX, cat.INDEX_CAP))
    _fails(_remote(srv), 'larger than 1048576 bytes')
    # and with the length said up front
    srv.routes['/streams/v1/index.json'] = ('raw', _padded(INDEX, cat.INDEX_CAP))
    _fails(_remote(srv), 'larger than 1048576 bytes')
    # just below the cap is fine
    srv.routes['/streams/v1/index.json'] = ('chunked', _padded(INDEX, cat.INDEX_CAP - 4096))
    assert cat.fetch_catalogue(_remote(srv))


def test_a_products_file_is_capped(srv, trust, monkeypatch):
    monkeypatch.setattr(cat, 'PRODUCTS_CAP', 256 << 10)
    srv.routes['/streams/v1/images.json'] = ('chunked', _padded(PRODUCTS, 300 << 10))
    _fails(_remote(srv), 'larger than 262144 bytes')


# -- redirects ----------------------------------------------------------------------------

def test_a_redirect_to_another_host_is_not_followed(srv, trust, monkeypatch):
    resolve_to_loopback(monkeypatch, 'other.test')
    srv.routes['/streams/v1/index.json'] = ('redirect', f'https://other.test:{srv.port}/mirror/index.json')
    srv.routes['/mirror/index.json'] = ('json', INDEX)
    _fails(_remote(srv), 'redirects to another host (other.test/mirror/index.json)')
    assert srv.hits == ['/streams/v1/index.json']


def test_a_redirect_on_the_same_host_is_followed(srv, trust):
    srv.routes['/streams/v1/index.json'] = ('redirect', '/mirror/index.json')
    srv.routes['/mirror/index.json'] = ('json', INDEX)
    assert cat.fetch_catalogue(_remote(srv))
    assert srv.hits == ['/streams/v1/index.json', '/mirror/index.json', '/streams/v1/images.json']
    # but not on and on
    srv.routes['/mirror/index.json'] = ('redirect', '/streams/v1/index.json')
    _fails(_remote(srv), f'redirects more than {cat.REDIRECTS_MAX} times')


# -- addresses ----------------------------------------------------------------------------

def test_a_private_address_is_refused_before_a_connection(srv, trust):
    for host in ('127.0.0.1', 'localhost'):
        _fails(_remote(srv, host, private=False), 'is a loopback, private or reserved address')
    # not even a TCP connection went out
    assert srv.accepts == 0 and srv.hits == []
    assert cat.fetch_catalogue(_remote(srv, private=True))


@pytest.mark.parametrize('address', ['169.254.169.254', 'fe80::1', '::ffff:169.254.169.254', '2002:a9fe:a9fe::1',
                                     '224.0.0.1', '0.0.0.0'])
def test_link_local_metadata_and_multicast_stay_refused_for_a_private_remote(address):
    assert cat.address_refusal(address, allow_private=True)
    assert cat.address_refusal(address, allow_private=False)


@pytest.mark.parametrize('address', ['10.1.2.3', '192.168.1.5', '172.16.0.1', '100.64.0.1', '127.0.0.1', '::1',
                                     'fd00::1', '64:ff9b::7f00:1'])
def test_a_private_or_loopback_address_needs_allow_private(address):
    assert cat.address_refusal(address, allow_private=False)
    assert cat.address_refusal(address, allow_private=True) == ''


def test_a_public_address_passes():
    assert cat.address_refusal('93.184.216.34') == ''
    assert cat.address_refusal('2606:4700::1111') == ''


def test_the_address_the_socket_reached_is_checked_again(srv, trust, monkeypatch):
    # the look-up before the connection says public, the connection itself lands on loopback
    # (a DNS answer that changed in between)
    monkeypatch.setattr(cat, '_resolve', lambda host, port: ['93.184.216.34'])
    resolve_to_loopback(monkeypatch, 'catalog.test')
    _fails(_remote(srv, 'catalog.test', private=False), 'Not read from catalog.test: 127.0.0.1 is a loopback')
    # the connection was made and dropped before TLS: nothing was asked for
    end = time.monotonic() + 3
    while srv.accepts < 1 and time.monotonic() < end:
        gevent.sleep(0.02)
    assert srv.accepts >= 1 and srv.hits == []


# -- deadlines and proxies ----------------------------------------------------------------

@pytest.mark.parametrize('answer', [('drip', json.dumps(INDEX).encode()[:200], 0.05), ('silent',)])
def test_a_slow_or_silent_remote_ends_at_the_total_deadline(srv, trust, monkeypatch, answer):
    monkeypatch.setattr(cat, 'INDEX_TOTAL', 0.6)
    srv.routes['/streams/v1/index.json'] = answer
    start = time.monotonic()
    _fails(_remote(srv), 'took longer than 1 s')
    assert time.monotonic() - start < 3.0


def test_the_whole_read_of_a_remote_ends_at_its_own_deadline(srv, trust, monkeypatch):
    # the index in time, the products file dripping: what is left of the whole read ends it,
    # not the 90 s of one products file
    monkeypatch.setattr(cat, 'FETCH_TOTAL', 0.8)
    srv.routes['/streams/v1/images.json'] = ('drip', json.dumps(PRODUCTS).encode()[:400], 0.05)
    start = time.monotonic()
    _fails(_remote(srv), 'took longer than 1 s')
    assert time.monotonic() - start < 3.0
    assert srv.hits == ['/streams/v1/index.json', '/streams/v1/images.json']


def test_no_proxy_of_the_environment_is_used(srv, trust, monkeypatch):
    for name in ('HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy'):
        monkeypatch.setenv(name, 'http://127.0.0.1:9')
    monkeypatch.delenv('NO_PROXY', raising=False)
    monkeypatch.delenv('no_proxy', raising=False)
    assert cat.fetch_catalogue(_remote(srv))


def test_plain_http_goes_nowhere():
    assert cat.clean_remote_url('http://images.linuxcontainers.org')[0] is None
    session, _refused = cat._session(False)
    with pytest.raises(cat._FetchFailed, match='https only'):
        session.get('http://127.0.0.1:9/streams/v1/index.json')


# -- the cache ----------------------------------------------------------------------------

class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def clock(monkeypatch):
    c = _Clock()
    monkeypatch.setattr(cat, '_clock', c)
    monkeypatch.setattr(cat, '_wall', lambda: 1766500000.0 + c.t)
    return c


def test_a_failed_refresh_keeps_the_last_good_list_and_says_so(srv, trust, clock):
    rem = _remote(srv)
    first = cat.read_catalogue(rem)
    assert first['stale'] is False and first['stale_reason'] is None and first['age'] == 0
    assert len(srv.hits) == 2
    # fresh for CACHE_TTL: nothing is read again
    clock.t += cat.CACHE_TTL - 1
    assert cat.read_catalogue(rem)['rows'] == first['rows'] and len(srv.hits) == 2
    srv.routes['/streams/v1/index.json'] = ('status', 500)
    clock.t += 2
    old = cat.read_catalogue(rem)
    assert old['rows'] == first['rows']
    assert old['stale'] is True and old['age'] == cat.CACHE_TTL + 1
    assert 'answered HTTP 500' in old['stale_reason']
    assert len(srv.hits) == 3
    # a remote that just failed is not asked again at once
    clock.t += cat.RETRY_AFTER_FAILURE - 1
    assert cat.read_catalogue(rem)['stale'] is True and len(srv.hits) == 3
    clock.t += 2
    assert cat.read_catalogue(rem)['stale'] is True and len(srv.hits) == 4
    # back: fresh again
    srv.serve_tree(INDEX, PRODUCTS)
    clock.t += cat.RETRY_AFTER_FAILURE + 1
    again = cat.read_catalogue(rem)
    assert again['stale'] is False and again['age'] == 0 and again['stale_reason'] is None
    state = cat.remote_state(rem)
    assert state['stale'] is False and state['error'] is None and state['age'] == 0


def test_a_first_read_that_fails_is_unread_and_not_an_empty_list(srv, trust, clock):
    srv.routes['/streams/v1/index.json'] = ('status', 503)
    with pytest.raises(cat.CatalogUnread) as e:
        cat.read_catalogue(_remote(srv))
    assert 'answered HTTP 503' in e.value.reason
    assert cat.peek_catalogue(_remote(srv)) is None
    assert cat.remote_state(_remote(srv)) == {'fetched_at': None, 'age': None, 'stale': None,
                                              'error': e.value.reason}


def test_one_fetch_per_remote_at_a_time(srv, trust):
    srv.routes['/streams/v1/index.json'] = ('drip', json.dumps(INDEX).encode(), 0.0005)
    rem = _remote(srv)
    got = []
    jobs = [gevent.spawn(lambda: got.append(cat.read_catalogue(rem))) for _ in range(4)]
    gevent.joinall(jobs, timeout=30)
    assert len(got) == 4 and all(g['rows'] == got[0]['rows'] for g in got)
    assert srv.hits.count('/streams/v1/index.json') == 1


def test_air_gap_reads_no_remote_on_the_internet(srv, trust, monkeypatch):
    seen = []
    real = cat.fetch_catalogue
    monkeypatch.setattr(cat, 'fetch_catalogue', lambda remote, **kw: seen.append(remote['name']) or real(remote, **kw))
    public = {'name': 'images', 'url': 'https://images.linuxcontainers.org', 'allow_private': False}
    with pytest.raises(cat.CatalogUnread, match='Air-gap mode is on'):
        cat.read_catalogue(public, air_gap=True)
    assert seen == []
    # a mirror on the LAN is still read
    assert cat.read_catalogue(_remote(srv), air_gap=True)['rows']
    assert seen == ['test']


def test_remotes_no_longer_configured_are_dropped_from_the_cache(srv, trust):
    a, b = _remote(srv), dict(_remote(srv), name='other')
    cat.read_catalogue(a)
    cat.read_catalogue(b)
    cat.prune_catalogues([b])
    assert cat.peek_catalogue(a) is None and cat.peek_catalogue(b)
    # and a read with the list of remotes does the same
    cat.read_catalogue(a, remotes=[a])
    assert cat.peek_catalogue(b) is None


# -- the remotes as stored ----------------------------------------------------------------

def test_the_default_remote_until_an_admin_saves_one():
    assert cat.image_remotes({}) == [{'name': 'images', 'url': 'https://images.linuxcontainers.org',
                                      'allow_private': False}]
    assert cat.image_remotes({cat.REMOTES_SETTING: []}) == []
    mine = [{'name': 'mirror', 'url': 'https://mirror.lan/simplestreams', 'allow_private': True}]
    assert cat.image_remotes({cat.REMOTES_SETTING: mine}) == mine


def test_a_stored_value_that_does_not_read_is_no_remote_and_never_the_default(caplog):
    for junk in ('https://images.linuxcontainers.org', [{'name': 'x', 'url': 'http://plain'}], {'a': 1}, None):
        assert cat.image_remotes({cat.REMOTES_SETTING: junk}) == [], junk
    assert 'do not read' in caplog.text


@pytest.mark.parametrize('url,why', [
    ('http://images.linuxcontainers.org', 'https only'),
    ('ftp://x', 'https only'),
    ('https://user:pw@mirror.lan', 'user'),
    ('https://mirror.lan/?q=1', 'query'),
    ('https://mirror.lan/#x', 'fragment'),
    ('https://mirror.lan/a/../b', 'plain segments'),
    ('https://mirror.lan/a b', 'spaces'),
    ('https://mirror.lan\\@evil.test/', 'spaces or control'),
    ('https:///nohost', 'no valid host'),
    ('https://mirror.lan:99999/', 'cannot be read'),
    ('https://' + 'a' * 260 + '.lan', '1 to 256'),
    ('', '1 to 256'),
    (None, 'text'),
])
def test_a_remote_url_that_is_not_plain_https_is_refused(url, why):
    out, said = cat.clean_remote_url(url)
    assert out is None and why in said, said


def test_a_remote_url_is_stored_plain():
    assert cat.clean_remote_url(' https://Images.LinuxContainers.org/ ') == ('https://images.linuxcontainers.org', None)
    assert cat.clean_remote_url('https://mirror.lan:443/x/') == ('https://mirror.lan/x', None)
    assert cat.clean_remote_url('https://[fd00::5]:8443/m') == ('https://[fd00::5]:8443/m', None)


def test_a_list_of_remotes_is_checked_as_a_whole():
    ok = [{'name': 'images', 'url': 'https://images.linuxcontainers.org'},
          {'name': 'lan', 'url': 'https://10.0.0.5/ss', 'allow_private': True}]
    assert cat.clean_remotes(ok) == ([{'name': 'images', 'url': 'https://images.linuxcontainers.org',
                                       'allow_private': False},
                                      {'name': 'lan', 'url': 'https://10.0.0.5/ss', 'allow_private': True}], None)
    assert cat.clean_remotes([]) == ([], None)
    for bad, field in [([{'name': 'a', 'url': 'https://x.lan'}, {'name': 'A', 'url': 'https://y.lan'}], 'name'),
                       ([{'name': '-a', 'url': 'https://x.lan'}], 'name'),
                       ([{'name': 'a/b', 'url': 'https://x.lan'}], 'name'),
                       ([{'name': 'a', 'url': 'https://x.lan', 'allow_private': 'true'}], 'allow_private'),
                       ([{'name': 'a', 'url': 'http://x.lan'}], 'url')]:
        out, problem = cat.clean_remotes(bad)
        assert out is None and problem['field'] == field, (bad, problem)
    assert cat.clean_remotes([{'name': 'a', 'url': 'https://x.lan', 'secret': 'x'}])[1]['error'].endswith('secret')
    assert cat.clean_remotes('x')[1] == {'error': 'remotes is a list'}
    many = [{'name': f'r{i}', 'url': f'https://r{i}.lan'} for i in range(cat.REMOTES_MAX + 1)]
    assert 'At most 16' in cat.clean_remotes(many)[1]['error']
    assert cat.clean_remotes(many[:-1])[1] is None
