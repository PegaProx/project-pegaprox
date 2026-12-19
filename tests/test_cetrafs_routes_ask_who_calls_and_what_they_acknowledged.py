"""The cetrafs routes (api/cetrafs.py) through the whole app: who may call them, that a confined
caller is refused before any login, that they are Proxmox-only, that the install and the CAW
check do nothing without experimental_ack, and that another repository or key is the global
admin's alone.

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

CID = 'cluster_1'
BASE = f'/api/clusters/{CID}/storage/cetrafs'
KERNEL = '7.0.14-26-pve'
ACK = {'experimental_ack': True}


def _resp(status, data):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = {'data': data}
    return r


def status_answer(**over):
    single = {'pve': '9', 'kernel': KERNEL, 'pkg.cetrafs-dkms': '0.11.1', 'pkg.cetrafs-tools': '0.11.1',
              'pkg.pve-storage-cetrafs': '0.4.2', 'pkg.pve-storage-cetrafs-ui': '-', 'source': 'pegaprox',
              'keyring': 'yes', 'plugin': 'yes', 'dkms_rc': '0', 'module': 'yes', 'module_version': '0.11.1',
              'param.stale_secs': '120', 'param.hb_interval_secs': '15', 'mounts_rc': '0', 'cfg_rc': '0',
              'boot_rc': '0'}
    single.update(over)
    lines = [cetrafs.HEADER] + [f'{k}={v}' for k, v in single.items()]
    lines += [f'dkms=cetrafs/0.11.1, {KERNEL}, x86_64: installed', 'mount=dm-3 /mnt/pve/san1', 'info_rc=dm-3 0',
              'info=dm-3 fenced no', 'info=dm-3 stopped no', 'info=dm-3 corruptions 0', 'cfg=san1',
              f'boot=running {KERNEL}', 'boot=nextpin -', f'boot=pin {KERNEL}', 'boot=grubdefault 0',
              'boot=grubenv - -', f'boot=kernel {KERNEL} 1 -', 'boot=done', cetrafs.SENTINEL]
    return '\n'.join(lines) + '\n'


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
    storages = [{'storage': 'san1', 'type': 'cetrafs', 'cetrafs-device': '/dev/mapper/san1', 'path': '/mnt/pve/san1',
                 'content': 'images'},
                {'storage': 'local', 'type': 'dir', 'path': '/var/lib/vz'}]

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
    assert [s['storage'] for s in body['storages']] == ['san1']
    assert [i['code'] for i in body['items']] == ['cetrafs_experimental']


def test_a_viewer_of_the_cluster_reads_codes_and_fixed_texts_only(who, mgr, book):
    book['answer'] = lambda node, script, data: (0, status_answer(kernel='6.8.12-4-pve'), '')
    r = who['viewer'].get(f'{BASE}/status')
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert body['details'] is False
    assert 'cetrafs_kernel_unsupported' in [i['code'] for i in body['items']]
    text = r.get_data(as_text=True)
    for secret in ('6.8.12', '0.11.1', '/dev/mapper', '/mnt/pve', 'dm-3'):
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
    book['answer'] = lambda node, script, data: (0, 'Welcome!\nplugin=yes\n', '') if node == 'n2' else \
        (0, status_answer(), '')
    body = who['admin'].get(f'{BASE}/status').get_json()
    assert body['nodes']['n2']['readable'] is False
    assert body['state'] == 'unknown'


def test_a_node_that_does_not_finish_is_unknown(who, mgr, book):
    book['answer'] = lambda node, script, data: (124, '', 'no answer within 60 s')
    body = who['admin'].get(f'{BASE}/status').get_json()
    assert body['nodes']['n1'] == {'node': 'n1', 'readable': False, 'error': 'no answer within 60 s'}


def test_the_status_script_is_the_read_only_one(who, mgr, book):
    who['admin'].get(f'{BASE}/status')
    assert {r['script'] for r in book['runs']} == {cetrafs.STATUS_SCRIPT}


def test_a_second_read_of_the_same_cluster_waits(who, mgr, book):
    with cetrafs_api._OneAtATime(CID, 'status'):
        r = who['admin'].get(f'{BASE}/status')
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_read_busy'


# --- the install ------------------------------------------------------------------------------

def _installed(node, script, data):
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
    assert sorted(book['opened']) == ['n1', 'n2']
    script = book['runs'][0]['script']
    assert f'KEY_FPR={cetrafs.KEY_FINGERPRINT}\n' in script and 'trusted=yes' not in script


def test_an_offline_node_named_is_reported_not_logged_in_to(who, mgr, book):
    book['answer'] = _installed
    body = who['admin'].post(f'{BASE}/install', json=dict(ACK, nodes=['n1', 'n3'])).get_json()
    by = {r['node']: r for r in body['results']}
    assert by['n1']['success'] and by['n3']['error_code'] == 'offline'
    assert book['opened'] == ['n1']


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
    rules = {r.rule: r.endpoint for r in api.app.url_map.iter_rules() if '/storage/cetrafs/' in r.rule}
    auth = {rule: api.app.view_functions[ep]._pp_auth for rule, ep in rules.items()}
    assert auth['/api/clusters/<cluster_id>/storage/cetrafs/status']['perms'] == ['storage.view']
    assert auth['/api/clusters/<cluster_id>/storage/cetrafs/install']['perms'] == ['admin.settings']
    assert auth['/api/clusters/<cluster_id>/storage/cetrafs/caw-probe']['perms'] == ['admin.settings']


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
    assert book['opened'] == ['n1']
