"""An ESXi server is changed, removed or diagnosed by whoever holds all of it.

check_vmware_access lets a caller in who owns ONE linked cluster of a server, and anyone for
a server linked to no cluster (shared by design, so that every tenant reaches its guests).
That is the right question for the guests and the reads, and the wrong one for the server
itself: PUT rewrites its host, account and links, DELETE removes it and its stored credential,
and diagnose tests the stored password with a fresh login. For a server another tenant uses
too, or one linked to nobody, an administrator limited to its tenant did all three.

They take the bar of the PBS twin (require_pbs_wide) now: a global admin, or a caller who
holds every linked cluster without being confined on any. A server linked to no cluster
serves every cluster, so it is left to a caller who sees every cluster.

POST had no rule for linked_clusters at all, so the same administrator added a server linked
to nobody (open to every tenant, with the credential it typed) or to another tenant's
clusters. It takes the rule of PUT: a non-admin links a new server to clusters it reaches,
and to at least one.

The reads of an unlinked server stay open, as documented.

MK Dec 2026
"""
import sys
import types

import pytest

import pegaprox.globals as ppglobals
from pegaprox.core.vmware import VMwareManager, save_vmware_server
from tests.test_a_tenant_limited_admin_changes_no_server_settings import tadmin  # noqa: F401

PERMS = ['vmware.view', 'vmware.config']
BODY = {'name': 'esx-new', 'host': '10.20.0.5', 'username': 'root', 'password': 'typed-pw',
        'server_type': 'esxi'}


@pytest.fixture
def offline(monkeypatch):
    """No ESXi host is dialled: a connect says yes, a fresh SOAP login says no."""
    seen = []

    def connect(self):
        seen.append(self.id)
        self.connected = True
        return True
    monkeypatch.setattr(VMwareManager, 'connect', connect)
    fake = types.ModuleType('pyVim.connect')

    def _no(*a, **kw):
        raise RuntimeError('not in a test')
    fake.SmartConnect = _no
    fake.Disconnect = lambda si: None
    monkeypatch.setitem(sys.modules, 'pyVim.connect', fake)
    # diagnose logs in through the bounded session of the ESXi core module
    import pegaprox.core.vmware as core
    monkeypatch.setattr(core, 'SmartConnect', _no)
    return seen


def _server(sid, linked):
    cfg = {'name': sid, 'host': f'10.20.0.{len(sid)}', 'username': 'root', 'password': 'stored-pw',
           'server_type': 'esxi', 'enabled': True, 'linked_clusters': linked}
    save_vmware_server(sid, cfg)
    mgr = VMwareManager(sid, cfg)
    mgr.connected = True
    ppglobals.vmware_managers[sid] = mgr
    return mgr


@pytest.fixture
def servers(api, seed, tadmin, offline):
    seed.tenant('other', ['cluster_1'])
    return {
        'unlinked': _server('esx-open', []),
        'shared': _server('esx-shared', ['cluster_1', 'cluster_2']),
        'theirs': _server('esx-theirs', ['cluster_1']),
        'mine': _server('esx-mine', ['cluster_2']),
    }


@pytest.fixture
def delegate(seed):
    seed.tenant('acme', ['cluster_2'])
    return seed.user('delegate', role='user', tenant_id='acme', permissions=PERMS)


def _row(sid):
    from pegaprox.core.db import get_db
    r = get_db().conn.cursor().execute('SELECT * FROM vmware_servers WHERE id = ?', (sid,)).fetchone()
    return dict(r) if r else None


def _rows():
    from pegaprox.core.db import get_db
    return sorted(r['id'] for r in get_db().conn.cursor().execute('SELECT id FROM vmware_servers').fetchall())


def _who(seed, tadmin, delegate, name):
    return {'tadmin': lambda: tadmin, 'delegate': lambda: delegate,
            'admin': lambda: seed.user('root', role='admin'),
            'unconfined': lambda: seed.user('ops', role='user', permissions=PERMS)}[name]()


# --- POST --------------------------------------------------------------------------------------

@pytest.mark.parametrize('who', ['tadmin', 'delegate'])
@pytest.mark.parametrize('links', [None, [], ['cluster_1'], ['cluster_1', 'cluster_2']],
                         ids=['left-out', 'none', 'another-tenants', 'mine-and-another'])
def test_a_limited_caller_adds_no_server_beyond_its_clusters(api, seed, servers, delegate, tadmin, who, links):
    before = _rows()
    body = dict(BODY) if links is None else dict(BODY, linked_clusters=links)

    r = api.as_user(_who(seed, tadmin, delegate, who)).post('/api/vmware', json=body)

    assert r.status_code == 403, (f'a limited caller added a server linked to {links}: '
                                  f'{r.status_code} {r.get_data(as_text=True)[:160]}')
    assert _rows() == before, 'the server was stored'


@pytest.mark.parametrize('who', ['tadmin', 'delegate'])
def test_a_limited_caller_adds_one_for_its_own_cluster(api, seed, servers, delegate, tadmin, who):
    r = api.as_user(_who(seed, tadmin, delegate, who)).post(
        '/api/vmware', json=dict(BODY, linked_clusters=['cluster_2']))
    assert r.status_code == 201, r.get_data(as_text=True)[:200]
    assert ppglobals.vmware_managers[r.get_json()['id']].linked_clusters == ['cluster_2']


def test_links_that_are_no_list_are_refused(api, seed, servers):
    r = api.as_user(seed.user('root', role='admin')).post('/api/vmware', json=dict(BODY, linked_clusters='cluster_2'))
    assert r.status_code == 400, r.get_data(as_text=True)


@pytest.mark.parametrize('links', [None, []], ids=['left-out', 'none'])
@pytest.mark.parametrize('who', ['admin', 'unconfined'])
def test_an_admin_and_an_unlimited_holder_add_one_linked_to_nobody(api, seed, servers, delegate, tadmin, who,
                                                                    links):
    """As before for both: the add dialog sends no links, and a caller who sees every cluster
    may also edit such a server."""
    body = dict(BODY) if links is None else dict(BODY, linked_clusters=links)
    r = api.as_user(_who(seed, tadmin, delegate, who)).post('/api/vmware', json=body)
    assert r.status_code == 201, r.get_data(as_text=True)[:200]
    r = api.as_user(_who(seed, tadmin, delegate, who)).post(
        '/api/vmware', json=dict(BODY, name='esx-two', linked_clusters=['cluster_1']))
    assert r.status_code == 201, r.get_data(as_text=True)[:200]


# --- PUT, DELETE, diagnose -----------------------------------------------------------------------

def _act(client, verb, sid):
    if verb == 'put':
        return client.put(f'/api/vmware/{sid}', json={'notes': 'probe'})
    if verb == 'delete':
        return client.delete(f'/api/vmware/{sid}')
    return client.get(f'/api/vmware/{sid}/diagnose')


@pytest.mark.parametrize('who', ['tadmin', 'delegate'])
@pytest.mark.parametrize('which', ['unlinked', 'shared'])
@pytest.mark.parametrize('verb', ['put', 'delete', 'diagnose'])
def test_a_limited_caller_changes_no_server_it_does_not_hold_whole(api, seed, servers, delegate, tadmin,
                                                                   who, which, verb):
    sid = servers[which].id
    before = _row(sid)

    r = _act(api.as_user(_who(seed, tadmin, delegate, who)), verb, sid)

    assert r.status_code == 403, (f'{verb} on the {which} server let a limited caller through: '
                                  f'{r.status_code} {r.get_data(as_text=True)[:160]}')
    assert _row(sid) == before, f'the {which} server changed'
    assert sid in ppglobals.vmware_managers
    assert 'stored-pw' not in r.get_data(as_text=True) and 'password_matches_mgr' not in r.get_data(as_text=True)


@pytest.mark.parametrize('who', ['tadmin', 'delegate'])
@pytest.mark.parametrize('verb', ['put', 'diagnose', 'delete'])
def test_a_limited_caller_keeps_its_own_server(api, seed, servers, delegate, tadmin, who, verb):
    sid = servers['mine'].id
    r = _act(api.as_user(_who(seed, tadmin, delegate, who)), verb, sid)
    assert r.status_code == 200, (verb, r.status_code, r.get_data(as_text=True)[:200])


@pytest.mark.parametrize('who', ['admin', 'unconfined'])
@pytest.mark.parametrize('which', ['unlinked', 'shared'])
@pytest.mark.parametrize('verb', ['put', 'diagnose', 'delete'])
def test_an_admin_and_an_unlimited_holder_still_get_to_them(api, seed, servers, delegate, tadmin, who, which, verb):
    r = _act(api.as_user(_who(seed, tadmin, delegate, who)), verb, servers[which].id)
    assert r.status_code == 200, (verb, which, r.status_code, r.get_data(as_text=True)[:200])


@pytest.mark.parametrize('who', ['tadmin', 'delegate'])
def test_the_reads_of_an_unlinked_server_stay_open(api, seed, servers, delegate, tadmin, who):
    listed = {s['id'] for s in api.as_user(_who(seed, tadmin, delegate, who)).get('/api/vmware').get_json()}
    assert {'esx-open', 'esx-shared', 'esx-mine'} <= listed and 'esx-theirs' not in listed, listed
