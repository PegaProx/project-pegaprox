"""The cetrafs routes (api/cetrafs.py) through the whole app: who may call them, that a confined
caller is refused before any login, that they are Proxmox-only, that the install, the node
scripts, the CAW check and the datastore add do nothing without experimental_ack, that another
repository or key is the global admin's alone, and that a datastore add and remove run their
flow (core/cetrafs_flows.py) on the cluster's nodes and its API.

Four identities, as every gate needs them: the admin; an operator whose tenant owns the
cluster (unconfined, no grant); a settings delegate, a custom role with admin.settings and
nothing of the admin role; and a caller confined to one guest by an ACL, whose tenant does not
hold the cluster. The node logins are a fake shell that writes down what it was sent.

MK Dec 2026
"""
from unittest.mock import MagicMock

import pytest

import pegaprox.api.cetrafs as cetrafs_api
from pegaprox.core import cetrafs
from _cetrafs_fakes import DEV as LUN, KERNEL, STORAGE, FakeCluster, answer

CID = 'cluster_1'
BASE = f'/api/clusters/{CID}/storage/cetrafs'
ACK = {'experimental_ack': True}
BUNDLED = 'written /usr/lib/pegaprox/cetrafs-mount\nPP_OK bundle 3\n'


def _resp(status, data):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = {'data': data}
    return r


def status_answer(**over):
    return answer(**over)


class FakeShell:
    def __init__(self, node, book):
        self.node, self.book = node, book

    def run(self, script, data=None, timeout=60, limit=None):
        self.book['runs'].append({'node': self.node, 'script': script, 'data': data, 'timeout': timeout})
        return self.book['answer'](self.node, script, data)

    def close(self):
        self.book['closed'].append(self.node)


@pytest.fixture
def book(monkeypatch):
    b = {'runs': [], 'opened': [], 'closed': [],
         'answer': lambda node, script, data: (0, status_answer(), '')}

    def opener(mgr, node):
        b['opened'].append(node)
        return FakeShell(node, b)
    monkeypatch.setattr(cetrafs_api, '_opener', opener)
    return b


@pytest.fixture
def mgr(api):
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.host, m.api_port = '192.0.2.10', 8006
    m.config.name = CID
    storages = [STORAGE, {'storage': 'local', 'type': 'dir', 'path': '/var/lib/vz'}]

    def get(url, **kw):
        if url.endswith('/api2/json/nodes'):
            return _resp(200, [{'node': 'n1', 'status': 'online'}, {'node': 'n2', 'status': 'online'},
                               {'node': 'n3', 'status': 'offline'}])
        if url.endswith('/api2/json/storage'):
            return _resp(200, storages)
        return _resp(404, None)
    m._api_get.side_effect = get
    return api.set_manager(CID, m)


@pytest.fixture
def who(api, seed):
    from pegaprox.utils import rbac
    seed.tenant('t_own', clusters=[CID])
    seed.tenant('t_elsewhere', clusters=[])
    rbac.save_custom_roles({'global': {}, 'tenants': {'t_own': {
        'settings_delegate': {'name': 'settings_delegate',
                              'permissions': ['admin.settings', 'cluster.view', 'storage.view']}}}})
    rbac.invalidate_roles_cache()
    users = {
        'admin': seed.user('root9', role='admin'),
        'operator': seed.user('opal', role='user', tenant_id='t_own'),
        'viewer': seed.user('vera', role='viewer', tenant_id='t_own'),
        'delegate': seed.user('dele', role='settings_delegate', tenant_id='t_own'),
        # one guest by ACL, and admin.settings on top so that the permission gate is not what refuses
        'confined': seed.user('cora', role='user', tenant_id='t_elsewhere', permissions=['admin.settings']),
    }
    seed.vm_acl(CID, 100, users=['cora'])
    try:
        yield {k: api.as_user(u) for k, u in users.items()}
    finally:
        rbac.save_custom_roles({'global': {}, 'tenants': {}})
        rbac.invalidate_roles_cache()


# --- the status ------------------------------------------------------------------------------

def test_the_admin_reads_the_status_with_every_detail(who, mgr, book):
    r = who['admin'].get(f'{BASE}/status')
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert body['details'] is True and body['experimental'] is True
    assert body['state'] == 'unknown'          # n3 is offline: never "ok" for a node nobody read
    assert body['nodes']['n1']['kernel'] == KERNEL
    assert body['nodes']['n3'] == {'node': 'n3', 'readable': False, 'error': 'n3 is not online in Proxmox VE'}
    assert sorted(book['opened']) == ['n1', 'n2']
    assert sorted(book['closed']) == ['n1', 'n2']
    assert [s['storage'] for s in body['datastores']] == ['san1']
    assert body['bundle'] == cetrafs.shipped()
    assert [i['code'] for i in body['items']] == ['cetrafs_experimental']


def test_a_viewer_of_the_cluster_reads_codes_and_fixed_texts_only(who, mgr, book):
    book['answer'] = lambda node, script, data: (0, status_answer(kernel='6.8.12-4-pve'), '')
    r = who['viewer'].get(f'{BASE}/status')
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert body['details'] is False
    assert 'cetrafs_kernel_unsupported' in [i['code'] for i in body['items']]
    text = r.get_data(as_text=True)
    for secret in ('6.8.12', '0.11.1', '/dev/', '/mnt/pve', 'dm-3', cetrafs.shipped()['sha256']):
        assert secret not in text, secret


def test_the_operator_of_the_cluster_reads_it_too(who, mgr, book):
    assert who['operator'].get(f'{BASE}/status').status_code == 200


def test_a_confined_caller_is_refused_before_any_login_or_api_read(who, mgr, book):
    r = who['confined'].get(f'{BASE}/status')
    assert r.status_code == 403, r.data
    # refused for the whole cluster, not by the permission: the guest grant reached the cluster
    assert 'whole cluster' in r.get_json()['error']
    assert book['opened'] == [] and mgr._api_get.call_count == 0


def test_the_status_is_proxmox_only(who, api, book):
    m = api.make_fake_manager(CID, cluster_type='xcpng')
    m.is_connected = True
    api.set_manager(CID, m)
    r = who['admin'].get(f'{BASE}/status')
    assert r.status_code == 400 and 'Proxmox' in r.get_json()['error']
    assert book['opened'] == []


def test_a_node_that_answers_garbage_is_unknown(who, mgr, book):
    book['answer'] = lambda node, script, data: (0, 'Welcome!\nmodule=yes\n', '') if node == 'n2' else \
        (0, status_answer(), '')
    body = who['admin'].get(f'{BASE}/status').get_json()
    assert body['nodes']['n2']['readable'] is False
    assert body['state'] == 'unknown'


def test_a_node_that_does_not_finish_is_unknown(who, mgr, book):
    book['answer'] = lambda node, script, data: (124, '', 'no answer')
    body = who['admin'].get(f'{BASE}/status').get_json()
    assert body['nodes']['n1'] == {'node': 'n1', 'readable': False,
                                   'error': f'no answer within {cetrafs.STATUS_TIMEOUT} s'}


def test_the_status_script_is_the_read_only_one(who, mgr, book):
    who['admin'].get(f'{BASE}/status')
    assert {r['script'] for r in book['runs']} == {cetrafs.STATUS_SCRIPT}


def test_a_second_read_of_the_same_cluster_waits(who, mgr, book):
    with cetrafs_api._OneAtATime(CID, 'status'):
        r = who['admin'].get(f'{BASE}/status')
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_read_busy'


# --- the install ------------------------------------------------------------------------------

def _installed(node, script, data):
    if script == cetrafs.BUNDLE_SCRIPT:
        return 0, BUNDLED, ''
    return 0, f'PP_OK installed 0.11.1 {KERNEL}\n', ''


def test_without_the_acknowledgement_nothing_is_done(who, mgr, book):
    for body in ({}, {'experimental_ack': False}, {'experimental_ack': 'true'}, {'experimental_ack': 1}):
        r = who['admin'].post(f'{BASE}/install', json=body)
        assert r.status_code == 409, (body, r.data)
        assert r.get_json()['error_code'] == 'cetrafs_experimental_needs_ack'
    assert book['opened'] == [] and mgr._api_get.call_count == 0


def test_the_admin_installs_on_every_online_node(who, mgr, book):
    book['answer'] = _installed
    r = who['admin'].post(f'{BASE}/install', json=ACK)
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert body['success'] and body['installed'] == 2 and body['total'] == 2
    assert sorted(set(book['opened'])) == ['n1', 'n2']
    script = book['runs'][0]['script']
    assert f'KEY_FPR={cetrafs.KEY_FINGERPRINT}\n' in script and 'trusted=yes' not in script
    # then the node scripts, the manifest on stdin
    for n in ('n1', 'n2'):
        runs = [r for r in book['runs'] if r['node'] == n]
        assert [r['script'] for r in runs] == [script, cetrafs.BUNDLE_SCRIPT]
        assert runs[1]['data'] == cetrafs.bundle_manifest()
    assert {r['node']: r['bundle']['ok'] for r in body['results']} == {'n1': True, 'n2': True}
    assert body['bundle'] == cetrafs.shipped()


def test_a_node_whose_install_failed_gets_no_node_scripts(who, mgr, book):
    book['answer'] = lambda node, script, data: (3, 'PP_ERR kernel-unsupported 6.8.12-4-pve\n', '')
    who['admin'].post(f'{BASE}/install', json=ACK)
    assert {r['script'] for r in book['runs']} != set() and cetrafs.BUNDLE_SCRIPT not in {r['script'] for r in
                                                                                       book['runs']}


def test_packages_in_without_the_node_scripts_is_no_success(who, mgr, book):
    book['answer'] = lambda node, script, data: (5, 'PP_ERR write-failed /usr/lib/pegaprox/cetrafs-mount\n', '') \
        if script == cetrafs.BUNDLE_SCRIPT else (0, f'PP_OK installed 0.11.1 {KERNEL}\n', '')
    body = who['admin'].post(f'{BASE}/install', json=ACK).get_json()
    assert not body['success'] and body['installed'] == 0
    assert {r['error_code'] for r in body['results']} == {'bundle-failed'}
    assert all(r['bundle']['error_code'] == 'write-failed' for r in body['results'])


def test_an_offline_node_named_is_reported_not_logged_in_to(who, mgr, book):
    book['answer'] = _installed
    body = who['admin'].post(f'{BASE}/install', json=dict(ACK, nodes=['n1', 'n3'])).get_json()
    by = {r['node']: r for r in body['results']}
    assert by['n1']['success'] and by['n3']['error_code'] == 'offline'
    assert set(book['opened']) == {'n1'}


def test_a_node_the_cluster_does_not_list_is_refused(who, mgr, book):
    r = who['admin'].post(f'{BASE}/install', json=dict(ACK, nodes=['n1', '10.0.0.66']))
    assert r.status_code == 400 and book['opened'] == []


def test_a_user_without_admin_settings_may_not_install(who, mgr, book):
    for kind in ('operator', 'viewer'):
        assert who[kind].post(f'{BASE}/install', json=ACK).status_code == 403, kind
    assert book['opened'] == []


def test_a_confined_caller_with_admin_settings_is_refused_before_any_login(who, mgr, book):
    r = who['confined'].post(f'{BASE}/install', json=ACK)
    assert r.status_code == 403, r.data
    assert 'whole cluster' in r.get_json()['error']
    assert book['opened'] == [] and mgr._api_get.call_count == 0


def test_the_settings_delegate_installs_from_the_pinned_repository(who, mgr, book):
    """The counterweight of the next test: installing is what the permission is for."""
    book['answer'] = _installed
    r = who['delegate'].post(f'{BASE}/install', json=ACK)
    assert r.status_code == 200, r.data
    assert f'KEY_FPR={cetrafs.KEY_FINGERPRINT}\n' in book['runs'][0]['script']


@pytest.mark.parametrize('extra', [
    {'repo_url': 'https://mirror.example/cetrafs'},
    {'key_url': 'https://mirror.example/key.asc', 'key_fingerprint': 'AB' * 20},
    {'key_fingerprint': 'AB' * 20},
])
def test_the_settings_delegate_may_not_choose_the_repository_or_the_key(who, mgr, book, monkeypatch, extra):
    # the SSRF guard resolves names; without DNS it would refuse with a 400 and the test would
    # pass for the wrong reason
    monkeypatch.setattr(cetrafs_api, '_safe_repo_url', lambda u, d: u or d)
    r = who['delegate'].post(f'{BASE}/install', json=dict(ACK, **extra))
    assert r.status_code == 403, r.data
    assert 'global admin' in r.get_json()['error']
    assert book['opened'] == []


def test_the_admin_may_install_from_a_mirror_with_its_own_key(who, mgr, book, monkeypatch):
    monkeypatch.setattr(cetrafs_api, '_safe_repo_url', lambda u, d: u or d)
    book['answer'] = _installed
    body = dict(ACK, repo_url='https://mirror.example/cetrafs', key_url='https://mirror.example/key.asc',
                key_fingerprint='ab' * 20)
    r = who['admin'].post(f'{BASE}/install', json=body)
    assert r.status_code == 200, r.data
    script = book['runs'][0]['script']
    assert 'REPO_URL=https://mirror.example/cetrafs\n' in script
    assert 'KEY_URL=https://mirror.example/key.asc\n' in script
    assert f"KEY_FPR={'AB' * 20}\n" in script


@pytest.mark.parametrize('body,why', [
    ({'key_url': 'https://mirror.example/key.asc'}, 'fingerprint'),
    ({'key_url': 'http://mirror.example/key.asc', 'key_fingerprint': 'AB' * 20}, 'https'),
    ({'key_fingerprint': 'not hex'}, '40 hex'),
    ({'repo_url': "https://x.example/'; id #"}, ''),
    ({'repo_url': 42}, 'strings'),
    ({'force': 'yes'}, 'force'),
    ({'nodes': 'n1'}, 'list'),
])
def test_what_the_admin_sends_is_checked_before_any_login(who, mgr, book, monkeypatch, body, why):
    monkeypatch.setattr(cetrafs_api, '_safe_repo_url', lambda u, d: u or d)
    r = who['admin'].post(f'{BASE}/install', json=dict(ACK, **body))
    assert r.status_code == 400, r.data
    assert why in r.get_json()['error']
    assert book['opened'] == []


@pytest.mark.parametrize('url', ['https://169.254.169.254/latest/meta-data/key.asc',
                                 'https://[fd00:ec2::254]/key.asc'])
def test_the_ssrf_guard_keeps_the_key_off_the_metadata_service(who, mgr, book, url):
    r = who['admin'].post(f'{BASE}/install', json=dict(ACK, key_url=url, key_fingerprint='AB' * 20))
    assert r.status_code == 400, r.data
    assert 'SSRF' in r.get_json()['error'] or 'unsafe' in r.get_json()['error']
    assert book['opened'] == []


def test_the_install_is_proxmox_only(who, api, book):
    m = api.make_fake_manager(CID, cluster_type='xcpng')
    m.is_connected = True
    api.set_manager(CID, m)
    assert who['admin'].post(f'{BASE}/install', json=ACK).status_code == 400
    assert book['opened'] == []


def test_a_refusal_on_a_node_keeps_its_code(who, mgr, book):
    book['answer'] = lambda node, script, data: (3, 'PP_ERR kernel-unsupported 6.8.12-4-pve\n', '')
    body = who['admin'].post(f'{BASE}/install', json=ACK).get_json()
    assert not body['success'] and {r['error_code'] for r in body['results']} == {'kernel-unsupported'}


def test_every_install_is_audited(who, mgr, book, monkeypatch):
    seen = []
    monkeypatch.setattr(cetrafs_api, 'log_audit', lambda *a, **kw: seen.append((a, kw)))
    book['answer'] = _installed
    who['admin'].post(f'{BASE}/install', json=ACK)
    assert len(seen) == 1
    (user, action, details), kw = seen[0]
    assert action == 'storage.cetrafs_install' and cetrafs.KEY_FINGERPRINT in details and kw['cluster_id'] == CID


# --- the CAW check ----------------------------------------------------------------------------

DEV = '/dev/disk/by-id/wwn-0x6001405abcdef0123456789abcdef012'


def test_the_caw_check_without_the_acknowledgement_does_nothing(who, mgr, book):
    r = who['admin'].post(f'{BASE}/caw-probe', json={'node': 'n1', 'device': DEV})
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_experimental_needs_ack'
    assert book['opened'] == []


def test_the_device_goes_on_stdin_and_the_exit_of_the_probe_is_the_answer(who, mgr, book):
    book['answer'] = lambda node, script, data: (0, 'PP_PROBE\nwwn: atomic CAW available\nPP_PROBE_RC 0\n', '')
    r = who['admin'].post(f'{BASE}/caw-probe', json=dict(ACK, node='n1', device=DEV))
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert body['caw'] == 'yes' and body['node'] == 'n1' and body['device'] == DEV
    run = book['runs'][0]
    assert run['data'] == DEV + '\n' and DEV not in run['script'] and run['script'] == cetrafs.CAW_SCRIPT


@pytest.mark.parametrize('dev', ['/dev/sdb', '/dev/dm-3', '/dev/mapper/a;reboot', '/dev/mapper/../sdb', None])
def test_a_device_without_a_stable_path_is_refused_before_any_login(who, mgr, book, dev):
    r = who['admin'].post(f'{BASE}/caw-probe', json=dict(ACK, node='n1', device=dev))
    assert r.status_code == 400, r.data
    assert book['opened'] == []


@pytest.mark.parametrize('node,status', [('n9', 400), ('10.0.0.66', 400), ('n3', 409), (None, 400),
                                         ('n1; id', 400)])
def test_the_check_runs_on_a_node_of_the_cluster_that_is_online(who, mgr, book, node, status):
    r = who['admin'].post(f'{BASE}/caw-probe', json=dict(ACK, node=node, device=DEV))
    assert r.status_code == status, r.data
    assert book['opened'] == []


def test_the_caw_check_wants_admin_settings(who, mgr, book):
    for kind in ('operator', 'viewer'):
        assert who[kind].post(f'{BASE}/caw-probe', json=dict(ACK, node='n1', device=DEV)).status_code == 403
    r = who['confined'].post(f'{BASE}/caw-probe', json=dict(ACK, node='n1', device=DEV))
    assert r.status_code == 403 and 'whole cluster' in r.get_json()['error']
    assert book['opened'] == []
    book['answer'] = lambda node, script, data: (0, 'PP_PROBE\nPP_PROBE_RC 1\n', '')
    r = who['delegate'].post(f'{BASE}/caw-probe', json=dict(ACK, node='n1', device=DEV))
    assert r.status_code == 200 and r.get_json()['caw'] == 'no'


def test_the_caw_check_is_proxmox_only(who, api, book):
    m = api.make_fake_manager(CID, cluster_type='xcpng')
    m.is_connected = True
    api.set_manager(CID, m)
    assert who['admin'].post(f'{BASE}/caw-probe', json=dict(ACK, node='n1', device=DEV)).status_code == 400


def test_no_login_is_a_502_with_the_reason(who, mgr, monkeypatch):
    from pegaprox.core import nodejobs

    def refuse(mgr, node):
        raise nodejobs.NodeError(f'node {node}: PegaProx cannot log in over SSH (auth)')
    monkeypatch.setattr(cetrafs_api, '_opener', refuse)
    r = who['admin'].post(f'{BASE}/caw-probe', json=dict(ACK, node='n1', device=DEV))
    assert r.status_code == 502 and 'cannot log in' in r.get_json()['error']


# --- the permissions as the routes declare them ----------------------------------------------

def test_the_routes_ask_for_what_the_guide_says(api):
    # the datastores path serves the list and the add: one rule each, told apart by the method
    auth = {(m, r.rule.split('/storage/cetrafs/', 1)[1]): api.app.view_functions[r.endpoint]._pp_auth
            for r in api.app.url_map.iter_rules() if '/storage/cetrafs/' in r.rule
            for m in r.methods - {'HEAD', 'OPTIONS'}}
    assert auth == {
        ('GET', 'status'): {'roles': [], 'perms': ['storage.view']},
        ('POST', 'install'): {'roles': [], 'perms': ['admin.settings']},
        ('POST', 'scripts'): {'roles': [], 'perms': ['admin.settings']},
        ('POST', 'caw-probe'): {'roles': [], 'perms': ['admin.settings']},
        ('POST', 'datastores'): {'roles': [], 'perms': ['admin.settings', 'storage.create']},
        ('DELETE', 'datastores/<storage_id>'): {'roles': [], 'perms': ['admin.settings', 'storage.delete']},
        ('GET', 'datastores'): {'roles': [], 'perms': ['storage.view']},
        ('GET', 'guests'): {'roles': [], 'perms': ['storage.view']},
        ('POST', 'datastores/<storage_id>/restart'): {'roles': [], 'perms': ['admin.settings']},
        # MK Dec 2026 - the guided add: the SAN of every node read as the OCFS2 LUN list reads it, and a
        # format as the datastore add and the list (its refusal says what the nodes found on the LUN)
        ('GET', 'luns'): {'roles': [], 'perms': ['cluster.admin']},
        ('POST', 'luns/<wwid>/format'): {'roles': [], 'perms': ['admin.settings', 'cluster.admin']},
    }


# --- an install the fan-out gave up on ---------------------------------------------------------

def test_an_install_waits_for_the_nodes_an_earlier_one_still_runs_on(who, mgr, book):
    mark = (CID, 'install-node', 'n2')
    with cetrafs_api._busy_lock:
        cetrafs_api._busy.add(mark)
    try:
        book['answer'] = _installed
        r = who['admin'].post(f'{BASE}/install', json=ACK)
        assert r.status_code == 409, r.data
        assert r.get_json()['error_code'] == 'cetrafs_install_busy' and r.get_json()['nodes'] == ['n2']
        assert book['opened'] == []
    finally:
        with cetrafs_api._busy_lock:
            cetrafs_api._busy.discard(mark)
    r = who['admin'].post(f'{BASE}/install', json=ACK)
    assert r.status_code == 200, r.data


def test_a_node_that_never_had_its_turn_is_not_called_still_running(who, mgr, book, monkeypatch):
    book['answer'] = _installed
    seen_marks = []

    def budget_ran_out(nodes, fn, each):
        # n1 ran to its end, n2 started and gave no answer in time
        got = {'n1': fn('n1')}
        orig = book['answer']
        book['answer'] = lambda node, script, data: (seen_marks.append(set(cetrafs_api._busy)), orig(node, script, data))[1]
        fn('n2')
        return got
    monkeypatch.setattr(cetrafs_api, '_fan_out', budget_ran_out)
    r = who['admin'].post(f'{BASE}/install', json=dict(ACK, nodes=['n1', 'n2']))
    by = {x['node']: x for x in r.get_json()['results']}
    assert by['n1']['success'] is True
    assert by['n2']['error_code'] == 'timeout' and 'may still be running' in by['n2']['error']
    # the node held its mark while its script ran, and gave it back after
    assert (CID, 'install-node', 'n2') in seen_marks[0]
    assert not any(k[:2] == (CID, 'install-node') for k in cetrafs_api._busy)


def test_an_online_node_left_out_by_the_budget_is_not_started(who, mgr, book, monkeypatch):
    book['answer'] = _installed
    monkeypatch.setattr(cetrafs_api, '_fan_out', lambda nodes, fn, each: {'n1': fn('n1')})
    r = who['admin'].post(f'{BASE}/install', json=dict(ACK, nodes=['n1', 'n2']))
    by = {x['node']: x for x in r.get_json()['results']}
    assert by['n2']['error_code'] == 'not_started' and 'nothing ran' in by['n2']['error']
    assert set(book['opened']) == {'n1'}


# --- the node scripts ------------------------------------------------------------------------

def test_the_node_scripts_go_out_only_with_the_acknowledgement_and_admin_settings(who, mgr, book):
    assert who['admin'].post(f'{BASE}/scripts', json={}).get_json()['error_code'] == 'cetrafs_experimental_needs_ack'
    for kind in ('operator', 'viewer'):
        assert who[kind].post(f'{BASE}/scripts', json=ACK).status_code == 403, kind
    r = who['confined'].post(f'{BASE}/scripts', json=ACK)
    assert r.status_code == 403 and 'whole cluster' in r.get_json()['error']
    assert book['opened'] == []


def test_the_node_scripts_reach_every_online_node_with_the_manifest_on_stdin(who, mgr, book, monkeypatch):
    seen = []
    monkeypatch.setattr(cetrafs_api, 'log_audit', lambda *a, **kw: seen.append(a))
    book['answer'] = lambda node, script, data: (0, BUNDLED, '')
    r = who['delegate'].post(f'{BASE}/scripts', json=ACK)
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert body['success'] and body['updated'] == 2 and body['bundle'] == cetrafs.shipped()
    assert {(x['node'], x['changed']) for x in body['results']} == {('n1', 3), ('n2', 3)}
    assert {(x['script'], x['data']) for x in book['runs']} == {(cetrafs.BUNDLE_SCRIPT, cetrafs.bundle_manifest())}
    assert seen and seen[0][1] == 'storage.cetrafs_scripts'


def test_a_node_the_scripts_did_not_reach_says_why(who, mgr, book):
    book['answer'] = lambda node, script, data: (3, 'PP_ERR link-refused /etc/systemd/system/x\n', '') \
        if node == 'n2' else (0, BUNDLED, '')
    body = who['admin'].post(f'{BASE}/scripts', json=dict(ACK, nodes=['n1', 'n2', 'n3'])).get_json()
    by = {x['node']: x for x in body['results']}
    assert by['n1']['ok'] and by['n2']['error_code'] == 'link-refused' and by['n3']['error_code'] == 'offline'
    assert not body['success']


# --- the datastores --------------------------------------------------------------------------

@pytest.fixture
def cluster(api, book, monkeypatch):
    """The fake manager answering from a FakeCluster, and the node logins going to its nodes."""
    cl = FakeCluster(nodes=('n1', 'n2', 'n3'), offline=('n3',))
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.host, m.api_port = '192.0.2.10', 8006
    m.config.name = CID
    m._api_get.side_effect = cl._get
    m._api_post.side_effect = lambda url, **kw: cl._write('POST', url, kw)
    m._api_put.side_effect = lambda url, **kw: cl._write('PUT', url, kw)
    m._api_delete.side_effect = lambda url, **kw: cl._write('DELETE', url, kw)
    cl.mgr = m
    api.set_manager(CID, m)

    def answer_(node, script, data):
        got, _why = cl.run(node, [(script, data, 60)])
        rc, out = got[0]
        return rc, out, ''
    book['answer'] = answer_
    return cl


DS = {'storage': 'cetra1', 'device': LUN}


def test_a_datastore_add_without_the_acknowledgement_does_nothing(who, cluster, book):
    for body in (DS, dict(DS, experimental_ack='true')):
        r = who['admin'].post(f'{BASE}/datastores', json=body)
        assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_experimental_needs_ack'
    assert book['opened'] == [] and cluster.pve() == []


def test_a_datastore_add_wants_admin_settings_and_storage_create(who, cluster, book):
    for kind in ('operator', 'viewer', 'delegate', 'confined'):
        assert who[kind].post(f'{BASE}/datastores', json=dict(ACK, **DS)).status_code == 403, kind
    assert book['opened'] == [] and cluster.pve() == []


def test_a_confined_caller_with_both_permissions_is_refused_before_any_login(api, seed, who, cluster, book):
    u = seed.user('cleo', role='user', tenant_id='t_elsewhere',
                  permissions=['admin.settings', 'storage.create', 'storage.delete'])
    seed.vm_acl(CID, 101, users=['cleo'])
    cleo = api.as_user(u)
    r = cleo.post(f'{BASE}/datastores', json=dict(ACK, **DS))
    assert r.status_code == 403 and 'whole cluster' in r.get_json()['error'], r.data
    cluster.with_datastore('cetra1', nodes=['n1', 'n2'])
    r = cleo.delete(f'{BASE}/datastores/cetra1')
    assert r.status_code == 403 and 'whole cluster' in r.get_json()['error'], r.data
    assert book['opened'] == [] and cluster.pve() == []


def test_a_bad_value_is_refused_before_any_login(who, cluster, book):
    for extra in ({'device': '/dev/sdb'}, {'storage': 'bundle'}, {'snapshot_mode': 'volume-chain',
                                                                 'preallocation': 'full'}):
        r = who['admin'].post(f'{BASE}/datastores', json=dict(ACK, **dict(DS, **extra)))
        assert r.status_code == 400 and r.get_json()['error_code'] == 'cetrafs_bad_request', extra
    assert book['opened'] == []


def test_the_admin_adds_a_datastore_on_the_online_nodes_and_it_is_audited(who, cluster, book, monkeypatch):
    seen = []
    monkeypatch.setattr(cetrafs_api, 'log_audit', lambda *a, **kw: seen.append((a, kw)))
    r = who['admin'].post(f'{BASE}/datastores', json=dict(ACK, **DS))
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert body['success'] and body['nodes'] == ['n1', 'n2'] and body['experimental'] is True
    post = cluster.pve('POST')[0][3]
    assert post['type'] == 'dir' and post['nodes'] == 'n1,n2' and 'experimental_ack' not in post
    (user, action, details), kw = seen[0]
    assert action == 'storage.cetrafs_datastore_add' and 'cetra1' in details and LUN in details
    assert kw['cluster_id'] == CID
    # the status reads it as a datastore of PegaProx now
    st = who['admin'].get(f'{BASE}/status').get_json()
    assert [d['storage'] for d in st['datastores']] == ['cetra1']


def test_a_refused_add_answers_with_the_refusals_of_each_node(who, cluster, book):
    cluster.check_facts['n2'] = {'fstype': '-', 'uuid': '-'}
    r = who['admin'].post(f'{BASE}/datastores', json=dict(ACK, **DS))
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_precheck_failed'
    assert [(x['node'], x['code']) for x in r.get_json()['refusals']] == [('n2', 'not_cetrafs')]
    assert cluster.pve() == []


def test_a_datastore_remove_wants_admin_settings_and_storage_delete(who, cluster, book):
    cluster.with_datastore('cetra1', nodes=['n1', 'n2'])
    for kind in ('operator', 'viewer', 'delegate'):
        assert who[kind].delete(f'{BASE}/datastores/cetra1').status_code == 403, kind
    assert who['confined'].delete(f'{BASE}/datastores/cetra1').status_code == 403
    assert book['opened'] == [] and cluster.pve() == []


def test_the_admin_removes_a_datastore_nothing_uses(who, cluster, book, monkeypatch):
    seen = []
    monkeypatch.setattr(cetrafs_api, 'log_audit', lambda *a, **kw: seen.append(a))
    cluster.with_datastore('cetra1', nodes=['n1', 'n2'])
    r = who['admin'].delete(f'{BASE}/datastores/cetra1')
    assert r.status_code == 200, r.data
    assert r.get_json()['success'] and not any(s['storage'] == 'cetra1' for s in cluster.storages)
    assert seen[0][1] == 'storage.cetrafs_datastore_remove'


def test_a_storage_of_the_plugin_type_is_not_removed_through_the_cetrafs_route(who, cluster, book):
    cluster.storages.append({'storage': 'old1', 'type': 'cetrafs', 'path': '/mnt/pve/old1'})
    r = who['admin'].delete(f'{BASE}/datastores/old1')
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_plugin_storage'
    assert cluster.pve() == [] and book['opened'] == []


@pytest.mark.parametrize('sid', ['bundle', 'a', 'x;id', 'x' * 70])
def test_a_storage_id_the_remove_does_not_take_is_refused(who, cluster, book, sid):
    r = who['admin'].delete(f'{BASE}/datastores/{sid}')
    assert r.status_code == 400 and book['opened'] == []


def test_one_datastore_change_per_cluster_at_a_time(who, cluster, book):
    with cetrafs_api._OneAtATime(CID, 'datastore'):
        r = who['admin'].post(f'{BASE}/datastores', json=dict(ACK, **DS))
        assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_datastore_busy'
        r = who['admin'].delete(f'{BASE}/datastores/cetra1')
        assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_datastore_busy'
    assert book['opened'] == []


def test_the_datastore_routes_are_proxmox_only(who, api, book):
    m = api.make_fake_manager(CID, cluster_type='xcpng')
    m.is_connected = True
    api.set_manager(CID, m)
    assert who['admin'].post(f'{BASE}/datastores', json=dict(ACK, **DS)).status_code == 400
    assert who['admin'].delete(f'{BASE}/datastores/cetra1').status_code == 400
    assert who['admin'].post(f'{BASE}/scripts', json=ACK).status_code == 400
    assert book['opened'] == []


@pytest.mark.parametrize('value', [False, 0, [], {}])
def test_an_override_that_is_there_but_no_string_is_refused_not_read_as_left_out(who, mgr, book, value):
    # repo_url false used to count as not given, and the defaults were installed instead
    r = who['admin'].post(f'{BASE}/install', json=dict(ACK, repo_url=value))
    assert r.status_code == 400 and 'strings' in r.get_json()['error'], r.data
    assert book['opened'] == []


def test_a_delegate_keeps_what_a_global_admin_chose_and_the_admin_does_not(who, mgr, book):
    # a source or key a global admin set on a node stays when someone else installs (with force too)
    book['answer'] = _installed
    who['delegate'].post(f'{BASE}/install', json=dict(ACK, force=True))
    who['admin'].post(f'{BASE}/install', json=dict(ACK, force=True))
    keep = [run['script'].split('KEEP=', 1)[1][:1] for run in book['runs'] if 'KEEP=' in run['script']]
    assert keep and set(keep[:len(keep) // 2]) == {'1'} and set(keep[len(keep) // 2:]) == {'0'}, keep


# --- the datastores PegaProx keeps: the generic delete, a status read, late node steps ----------

def _rows_clean():
    from pegaprox.core import cetrafs_state
    for sid in cetrafs_state.managed(CID):
        cetrafs_state.forget(CID, sid)
    return cetrafs_state


def _session(cl):
    s = MagicMock()
    s.get.side_effect = lambda url, **kw: cl._get(url, **kw)
    s.delete.side_effect = lambda url, **kw: cl._write('DELETE', url, kw)
    return s


def test_an_added_datastore_is_kept_and_the_generic_delete_refuses_it(who, cluster, book):
    # deleting only its storage entry leaves the units mounted, and they mount it again at boot
    state = _rows_clean()
    assert who['admin'].post(f'{BASE}/datastores', json=dict(ACK, **DS)).status_code == 200
    assert 'cetra1' in state.managed(CID)
    cluster.mgr._create_session = lambda: _session(cluster)
    r = who['admin'].delete(f'/api/clusters/{CID}/datacenter/storage/cetra1')
    assert r.status_code == 409 and r.get_json()['code'] == 'CETRAFS_DATASTORE', r.data
    assert not cluster.pve('DELETE')
    # its own remove takes the row away
    assert who['admin'].delete(f'{BASE}/datastores/cetra1').status_code == 200
    assert 'cetra1' not in state.managed(CID)


def test_a_row_whose_storage_has_another_shape_now_lets_the_delete_through(who, cluster, book):
    state = _rows_clean()
    state.record(CID, 'nas1')
    cluster.storages.append({'storage': 'nas1', 'type': 'nfs', 'path': '/mnt/pve/nas1'})
    cluster.mgr._create_session = lambda: _session(cluster)
    r = who['admin'].delete(f'/api/clusters/{CID}/datacenter/storage/nas1')
    assert r.status_code == 200, r.data
    assert 'nas1' not in state.managed(CID) and cluster.pve('DELETE')


def test_a_storage_whose_shape_cannot_be_read_stays_guarded(who, cluster, book):
    state = _rows_clean()
    state.record(CID, 'cetra2')
    s = MagicMock()
    s.get.side_effect = ConnectionError('down')
    cluster.mgr._create_session = lambda: s
    r = who['admin'].delete(f'/api/clusters/{CID}/datacenter/storage/cetra2')
    assert r.status_code == 409 and 'cetra2' in state.managed(CID)
    state.forget(CID, 'cetra2')


def test_a_status_read_fills_in_a_datastore_older_than_the_table(who, cluster, book):
    state = _rows_clean()
    cluster.with_datastore('old1', nodes=['n1', 'n2'])
    assert 'old1' not in state.managed(CID)
    assert who['admin'].get(f'{BASE}/status').status_code == 200
    assert 'old1' in state.managed(CID)
    state.forget(CID, 'old1')


def test_a_late_step_of_an_earlier_change_holds_the_next_change(who, cluster, book):
    # the fan-out gave up on it, the step still runs on n2: a new add or remove waits for it
    with cetrafs_api._busy_lock:
        cetrafs_api._node_work[(CID, 'n2')] = 1
    try:
        r = who['admin'].post(f'{BASE}/datastores', json=dict(ACK, **DS))
        assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_datastore_busy'
        assert r.get_json()['nodes'] == ['n2']
        r = who['admin'].delete(f'{BASE}/datastores/cetra1')
        assert r.status_code == 409 and r.get_json()['nodes'] == ['n2']
    finally:
        with cetrafs_api._busy_lock:
            cetrafs_api._node_work.pop((CID, 'n2'), None)
    assert book['opened'] == [] and cluster.pve() == []


def test_a_tracked_step_counts_until_it_is_back():
    import threading
    gate, started = threading.Event(), threading.Event()

    def run(node, steps):
        started.set()
        gate.wait(5)
        return [(0, '')], None
    go = cetrafs_api._tracked('cx', run)
    t = threading.Thread(target=go, args=('n1', []), daemon=True)
    t.start()
    try:
        assert started.wait(5)
        assert cetrafs_api._still_working('cx') == ['n1']
    finally:
        gate.set()
        t.join(5)
    assert not t.is_alive()
    assert cetrafs_api._still_working('cx') == []


# --- the review round of the rows ----------------------------------------------------------------

def test_a_status_read_that_began_before_a_remove_does_not_put_its_row_back(who, cluster, book):
    state = _rows_clean()
    cluster.with_datastore('old2', nodes=['n1', 'n2'])
    state.record(CID, 'old2')
    real = book['answer']

    def answer_(node, script, data):
        # the remove of old2 ends while this read is on the nodes
        if node == 'n2' and 'old2' in state.managed(CID):
            cetrafs_api._remember(CID, 'old2', gone=True)
        return real(node, script, data)
    book['answer'] = answer_
    assert who['admin'].get(f'{BASE}/status').status_code == 200
    assert 'old2' not in state.managed(CID)
    # the next read, after it, notes it again: the nodes still name it in this fake
    book['answer'] = real
    who['admin'].get(f'{BASE}/status')
    assert 'old2' in state.managed(CID)
    state.forget(CID, 'old2')


def test_a_row_whose_storage_is_gone_lets_the_delete_through_and_the_remove_clears_it(who, cluster, book):
    state = _rows_clean()
    state.record(CID, 'gone1')
    cluster.mgr._create_session = lambda: _session(cluster)
    r = who['admin'].delete(f'/api/clusters/{CID}/datacenter/storage/gone1')
    assert r.status_code != 409 and 'gone1' not in state.managed(CID), r.data
    # the same through the cetrafs remove: neither Proxmox VE nor a node has it
    state.record(CID, 'gone2')
    r = who['admin'].delete(f'{BASE}/datastores/gone2')
    assert r.status_code == 404 and r.get_json()['error_code'] == 'cetrafs_not_a_datastore'
    assert 'gone2' not in state.managed(CID)


def test_a_failed_add_whose_rollback_did_not_finish_keeps_its_row(who, cluster, book):
    state = _rows_clean()
    cluster.answers[('n2', 'up')] = (5, 'PP_ERR start-failed 1\n')
    cluster.busy.add('n1')
    r = who['admin'].post(f'{BASE}/datastores', json=dict(ACK, **DS))
    body = r.get_json()
    assert r.status_code == 502 and body['step'] == 'mount' and any(not x['ok'] for x in body['rollback']), body
    assert 'cetra1' in state.managed(CID)
    state.forget(CID, 'cetra1')


def test_a_row_the_database_refused_is_said_in_the_answer(who, cluster, book, monkeypatch):
    state = _rows_clean()
    monkeypatch.setattr(state, 'record', lambda *a, **kw: (_ for _ in ()).throw(RuntimeError('locked')))
    r = who['admin'].post(f'{BASE}/datastores', json=dict(ACK, **DS))
    assert r.status_code == 200 and r.get_json()['success']
    assert 'could not note cetra1' in ' '.join(r.get_json()['warnings'])


def test_the_generic_delete_leaves_the_id_of_a_running_cetrafs_change_alone(who, cluster, book):
    _rows_clean()
    cluster.storages.append({'storage': 'cetra3', 'type': 'dir', 'path': '/mnt/pve/cetra3'})
    cluster.mgr._create_session = lambda: _session(cluster)
    with cetrafs_api._busy_lock:
        cetrafs_api._changing[CID] = 'cetra3'
    try:
        r = who['admin'].delete(f'/api/clusters/{CID}/datacenter/storage/cetra3')
        assert r.status_code == 409 and r.get_json()['code'] == 'cetrafs_datastore_busy', r.data
        assert not cluster.pve('DELETE')
    finally:
        with cetrafs_api._busy_lock:
            cetrafs_api._changing.pop(CID, None)


def test_a_datastore_change_waits_for_an_install_still_running_on_a_node(who, cluster, book):
    mark = (CID, 'install-node', 'n1')
    with cetrafs_api._busy_lock:
        cetrafs_api._busy.add(mark)
    try:
        r = who['admin'].post(f'{BASE}/datastores', json=dict(ACK, **DS))
        assert r.status_code == 409 and r.get_json()['nodes'] == ['n1']
    finally:
        with cetrafs_api._busy_lock:
            cetrafs_api._busy.discard(mark)


# --- the second bot round: who writes rows, and the generic routes under the datastore mark -----

def _session_rw(cl):
    s = _session(cl)
    s.put.side_effect = lambda url, **kw: cl._write('PUT', url, kw)
    s.post.side_effect = lambda url, **kw: cl._write('POST', url, kw)
    return s


def test_a_status_read_of_a_caller_who_may_only_look_writes_no_row(who, cluster, book):
    # a row keeps a storage from the generic delete and the HA heartbeat
    state = _rows_clean()
    cluster.with_datastore('old3', nodes=['n1', 'n2'])
    assert who['viewer'].get(f'{BASE}/status').status_code == 200
    assert who['operator'].get(f'{BASE}/status').status_code == 200
    assert 'old3' not in state.managed(CID)
    assert who['admin'].get(f'{BASE}/status').status_code == 200
    assert 'old3' in state.managed(CID)
    state.forget(CID, 'old3')


def test_the_row_of_an_add_is_written_while_the_change_still_counts_as_running(who, cluster, book, monkeypatch):
    # between the end of the change and its row the generic delete would see neither
    state = _rows_clean()
    seen = []
    real = state.record

    # record runs under the busy lock: the marker is read as it is, without taking that lock again
    def record(cid, sid, *a, **kw):
        seen.append(cetrafs_api._changing.get(cid))
        return real(cid, sid, *a, **kw)
    monkeypatch.setattr(state, 'record', record)
    assert who['admin'].post(f'{BASE}/datastores', json=dict(ACK, **DS)).status_code == 200
    assert seen == ['cetra1'] and cetrafs_api.changing(CID) is None
    gone = []
    real_forget = state.forget
    monkeypatch.setattr(state, 'forget', lambda cid, sid: (gone.append(cetrafs_api._changing.get(cid)),
                                                           real_forget(cid, sid)))
    assert who['admin'].delete(f'{BASE}/datastores/cetra1').status_code == 200
    assert gone == ['cetra1']


def test_the_generic_delete_waits_while_a_datastore_change_holds_the_cluster(who, cluster, book):
    _rows_clean()
    cluster.storages.append({'storage': 'nfs9', 'type': 'nfs', 'path': '/mnt/pve/nfs9'})
    cluster.mgr._create_session = lambda: _session_rw(cluster)
    for hold in ('mark', 'late'):
        if hold == 'mark':
            with cetrafs_api._busy_lock:
                cetrafs_api._busy.add((CID, 'datastore'))
        else:
            with cetrafs_api._busy_lock:
                cetrafs_api._node_work[(CID, 'n2')] = 1
        try:
            r = who['admin'].delete(f'/api/clusters/{CID}/datacenter/storage/nfs9')
            assert r.status_code == 409 and r.get_json()['code'] == 'cetrafs_datastore_busy', (hold, r.data)
            assert not cluster.pve('DELETE')
        finally:
            with cetrafs_api._busy_lock:
                cetrafs_api._busy.discard((CID, 'datastore'))
                cetrafs_api._node_work.pop((CID, 'n2'), None)
    r = who['admin'].delete(f'/api/clusters/{CID}/datacenter/storage/nfs9')
    assert r.status_code == 200, r.data
    assert (CID, 'datastore') not in cetrafs_api._busy


def test_a_datastore_change_waits_while_a_generic_delete_holds_the_cluster(who, cluster, book):
    _rows_clean()
    with cetrafs_api.StorageChange(CID):
        r = who['admin'].post(f'{BASE}/datastores', json=dict(ACK, **DS))
        assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_datastore_busy'
        assert 'storage delete' in r.get_json()['error']
    assert book['opened'] == [] and cluster.pve() == []
    with pytest.raises(cetrafs_api.Busy):
        with cetrafs_api.StorageChange(CID):
            with cetrafs_api.StorageChange(CID):
                pass


def test_a_generic_delete_whose_cetrafs_state_cannot_be_read_deletes_nothing(who, cluster, book, monkeypatch):
    state = _rows_clean()
    cluster.storages.append({'storage': 'nfs8', 'type': 'nfs', 'path': '/mnt/pve/nfs8'})
    cluster.mgr._create_session = lambda: _session_rw(cluster)
    monkeypatch.setattr(state, 'managed', lambda cid: (_ for _ in ()).throw(RuntimeError('locked')))
    r = who['admin'].delete(f'/api/clusters/{CID}/datacenter/storage/nfs8')
    assert r.status_code == 503 and not cluster.pve('DELETE')
    assert (CID, 'datastore') not in cetrafs_api._busy


@pytest.mark.parametrize('body,fields', [
    ({'nodes': 'n1'}, ['nodes']),
    ({'delete': 'is_mountpoint'}, ['is_mountpoint']),
    ({'shared': 0, 'content': 'images'}, ['shared']),
    ({'mkdir': 1, 'delete': 'nodes,prune-backups'}, ['mkdir', 'nodes']),
])
def test_a_generic_change_keeps_what_the_mounts_of_a_datastore_depend_on(who, cluster, book, body, fields):
    state = _rows_clean()
    cluster.with_datastore('cetra5', nodes=['n1', 'n2'])
    state.record(CID, 'cetra5')
    cluster.mgr._create_session = lambda: _session_rw(cluster)
    r = who['admin'].put(f'/api/clusters/{CID}/datacenter/storage/cetra5', json=body)
    assert r.status_code == 409 and r.get_json()['code'] == 'CETRAFS_DATASTORE', r.data
    assert r.get_json()['fields'] == fields and not cluster.pve('PUT')
    state.forget(CID, 'cetra5')


def test_a_generic_change_may_disable_a_datastore_or_give_it_content_types(who, cluster, book):
    state = _rows_clean()
    cluster.with_datastore('cetra6', nodes=['n1', 'n2'])
    state.record(CID, 'cetra6')
    cluster.mgr._create_session = lambda: _session_rw(cluster)
    for body in ({'disable': 1}, {'content': 'images,iso'}, {'delete': 'disable'}):
        r = who['admin'].put(f'/api/clusters/{CID}/datacenter/storage/cetra6', json=body)
        assert r.status_code == 200, (body, r.data)
    assert len(cluster.pve('PUT')) == 3
    # a row whose storage is something else now guards nothing
    state.record(CID, 'nas7')
    cluster.storages.append({'storage': 'nas7', 'type': 'nfs', 'path': '/mnt/pve/nas7'})
    r = who['admin'].put(f'/api/clusters/{CID}/datacenter/storage/nas7', json={'nodes': 'n1'})
    assert r.status_code == 200, r.data
    state.forget(CID, 'cetra6')
    state.forget(CID, 'nas7')


def test_a_generic_create_or_change_of_an_id_a_cetrafs_change_works_on_waits(who, cluster, book):
    _rows_clean()
    cluster.mgr._create_session = lambda: _session_rw(cluster)
    with cetrafs_api._busy_lock:
        cetrafs_api._changing[CID] = 'cetra4'
    try:
        r = who['admin'].post(f'/api/clusters/{CID}/datacenter/storage',
                              json={'type': 'dir', 'storage': 'cetra4', 'path': '/srv/x'})
        assert r.status_code == 409 and r.get_json()['code'] == 'cetrafs_datastore_busy', r.data
        r = who['admin'].put(f'/api/clusters/{CID}/datacenter/storage/cetra4', json={'content': 'iso'})
        assert r.status_code == 409 and r.get_json()['code'] == 'cetrafs_datastore_busy', r.data
        assert not cluster.pve('POST') and not cluster.pve('PUT')
    finally:
        with cetrafs_api._busy_lock:
            cetrafs_api._changing.pop(CID, None)


# --- the generic change under the datastore mark (PEG-FD-39), rows with a node unread -------------

def test_no_cetrafs_add_comes_between_the_check_and_the_put_of_a_generic_change(who, cluster, book):
    # the check passes for an id that is no datastore yet; an add of it must not start before the
    # PUT is through, or the PUT gives the new datastore another path or other nodes
    _rows_clean()
    cluster.storages.append({'storage': 'cetra8', 'type': 'dir', 'path': '/mnt/pve/cetra8'})
    s = _session_rw(cluster)
    tried = []

    def put(url, **kw):
        try:
            with cetrafs_api._OneAtATime(CID, 'datastore'):
                tried.append('started')
        except cetrafs_api.Busy:
            tried.append('waited')
        return cluster._write('PUT', url, kw)
    s.put.side_effect = put
    cluster.mgr._create_session = lambda: s
    r = who['admin'].put(f'/api/clusters/{CID}/datacenter/storage/cetra8', json={'path': '/srv/x', 'nodes': 'n1'})
    assert r.status_code == 200 and tried == ['waited'], (r.data, tried)
    with cetrafs_api._busy_lock:
        assert (CID, 'datastore') not in cetrafs_api._busy
    # and while an add runs, the change waits for it
    with cetrafs_api._busy_lock:
        cetrafs_api._busy.add((CID, 'datastore'))
    try:
        r = who['admin'].put(f'/api/clusters/{CID}/datacenter/storage/cetra8', json={'content': 'iso'})
        assert r.status_code == 409 and r.get_json()['code'] == 'cetrafs_datastore_busy', r.data
    finally:
        with cetrafs_api._busy_lock:
            cetrafs_api._busy.discard((CID, 'datastore'))
    assert len(cluster.pve('PUT')) == 1


def test_a_remove_that_could_not_read_a_node_keeps_the_row(who, cluster, book):
    # no node it read names the datastore, but the one it could not read may: the row stays and
    # keeps the generic delete off it
    state = _rows_clean()
    state.record(CID, 'cetra9')
    cluster.storages.append({'storage': 'cetra9', 'type': 'dir', 'path': '/mnt/pve/cetra9'})
    real = book['answer']
    book['answer'] = lambda node, script, data: (255, '', 'down') if node == 'n2' else real(node, script, data)
    r = who['admin'].delete(f'{BASE}/datastores/cetra9')
    assert r.status_code == 404 and r.get_json()['error_code'] == 'cetrafs_not_a_datastore', r.data
    assert 'n2' in r.get_json()['unread'] and 'cetra9' in state.managed(CID)
    cluster.mgr._create_session = lambda: _session(cluster)
    r = who['admin'].delete(f'/api/clusters/{CID}/datacenter/storage/cetra9')
    assert r.status_code == 409 and r.get_json()['code'] == 'CETRAFS_DATASTORE' and not cluster.pve('DELETE')
    state.forget(CID, 'cetra9')


def test_a_remove_whose_row_the_database_kept_says_the_generic_delete_stays_refused(who, cluster, book, monkeypatch):
    # the add's wording ("a status read notes it again") would be wrong for a remove
    state = _rows_clean()
    assert who['admin'].post(f'{BASE}/datastores', json=dict(ACK, **DS)).status_code == 200
    monkeypatch.setattr(state, 'forget', lambda *a, **kw: (_ for _ in ()).throw(RuntimeError('locked')))
    r = who['admin'].delete(f'{BASE}/datastores/cetra1')
    assert r.status_code == 200 and r.get_json()['success'], r.data
    text = ' '.join(r.get_json()['warnings'])
    assert 'could not drop its note of cetra1' in text and 'notes it again' not in text
    monkeypatch.undo()
    _rows_clean()
