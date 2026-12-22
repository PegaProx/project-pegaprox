"""The routes of the guided cetrafs add (api/cetrafs.py) through the whole app: GET .../luns reads
the nodes once each and lists what they see, POST .../luns/<wwid>/format reads them again under
the datastore mark and formats an empty LUN on the first picked node, then reads the volume back
on all of them. Who may call them, what each refuses before any login, the codes of a LUN that
is no longer empty, the steps of a format that failed, and the audit.

MK Dec 2026
"""
from unittest.mock import MagicMock

import pytest

import pegaprox.api.cetrafs as cetrafs_api
from pegaprox.core import cetrafs, cetrafs_flows
from test_cetrafs_lun_list_says_why_a_lun_cannot_be_picked import GIB, LAB, OTHER, UUID, node_text, path_of

CID = 'cluster_1'
BASE = f'/api/clusters/{CID}/storage/cetrafs'
NEW = '0f1e2d3c-4b5a-4968-8776-655443322110'
EMPTY = {'wwid': LAB, 'paths': ['sdo']}
# what mkfs.cetra 0.11 says of 4 GiB (Block Groups of 512 MiB there): the first dry run with -M
# 64 counts 7 Block Groups, so the node takes -M 7 and runs the dry run again with it
SUMMARY = 'ZGs: 7, BGs: 7, BG size: 131072 blocks (512 MiB)'
FORMATTED = ('step check\ndev sdo 4294967296\nstep dry\ndry rc 0\n'
             'log: note: -z 64 exceeds what this device can back (7 Block Group(s)); using -z 7 instead\n'
             f'log: cetrafs mkfs (DRY-RUN)\nlog:   {SUMMARY}\nslots 7\ndry rc 0\nlog: cetrafs mkfs (DRY-RUN)\n'
             f'log:   {SUMMARY}\nstep mkfs\nmkfs rc 0\nlog: mkfs.cetra: done\nPP_OK formatted\n')
READ_BACK = f'fstype=cetrafs\nuuid={NEW}\nlabel=\nlink=same\nPP_OK read\n'


def _resp(status, data):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = {'data': data}
    return r


class FakeShell:
    def __init__(self, node, book):
        self.node, self.book = node, book

    def run(self, script, data=None, timeout=60, limit=None):
        self.book['runs'].append({'node': self.node, 'script': script, 'data': data, 'timeout': timeout,
                                  'limit': limit})
        if script == cetrafs.LUNS_SCRIPT:
            return 0, node_text(**self.book['luns'].get(self.node, {'luns': [EMPTY]})), ''
        if script == cetrafs.FORMAT_SCRIPT:
            return self.book['format'](self.node, data)
        if script == cetrafs.UUID_SCRIPT:
            return self.book['read'](self.node, data)
        raise AssertionError('a script the LUN routes do not send')

    def close(self):
        self.book['closed'].append(self.node)


@pytest.fixture
def book(monkeypatch):
    b = {'runs': [], 'opened': [], 'closed': [], 'luns': {},
         'format': lambda node, data: (0, FORMATTED, ''), 'read': lambda node, data: (0, READ_BACK, '')}

    def opener(mgr, node):
        b['opened'].append(node)
        return FakeShell(node, b)
    monkeypatch.setattr(cetrafs_api, '_opener', opener)
    return b


@pytest.fixture
def storages():
    return [{'storage': 'local', 'type': 'dir', 'path': '/var/lib/vz'}]


@pytest.fixture
def mgr(api, storages):
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.host, m.api_port = '192.0.2.10', 8006
    m.config.name = CID

    def get(url, **kw):
        if url.endswith('/api2/json/nodes'):
            return _resp(200, [{'node': 'n1', 'status': 'online'}, {'node': 'n2', 'status': 'online'},
                               {'node': 'n3', 'status': 'offline'}])
        if url.endswith('/api2/json/storage'):
            return _resp(200, storages) if storages is not None else _resp(500, None)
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
                              'permissions': ['admin.settings', 'cluster.view', 'storage.view']},
        'lun_delegate': {'name': 'lun_delegate',
                         'permissions': ['admin.settings', 'cluster.admin', 'cluster.view', 'storage.view']}}}})
    rbac.invalidate_roles_cache()
    users = {
        'admin': seed.user('root9', role='admin'),
        'operator': seed.user('opal', role='user', tenant_id='t_own'),
        'delegate': seed.user('dele', role='settings_delegate', tenant_id='t_own'),
        'lun_delegate': seed.user('lune', role='lun_delegate', tenant_id='t_own'),
        'confined': seed.user('cora', role='user', tenant_id='t_elsewhere',
                              permissions=['admin.settings', 'cluster.admin']),
    }
    seed.vm_acl(CID, 100, users=['cora'])
    try:
        yield {k: api.as_user(u) for k, u in users.items()}
    finally:
        rbac.save_custom_roles({'global': {}, 'tenants': {}})
        rbac.invalidate_roles_cache()


def _ran(book, script):
    return [r for r in book['runs'] if r['script'] == script]


def _body(**over):
    b = {'nodes': ['n1', 'n2'], 'experimental_ack': True, 'confirm': LAB}
    b.update(over)
    return b


# --- the list ----------------------------------------------------------------------------------

def test_the_admin_lists_what_every_online_node_sees(who, mgr, book):
    r = who['admin'].get(f'{BASE}/luns')
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert body['experimental'] is True and body['truncated'] is False
    assert body['nodes'] == {'n1': {'readable': True, 'error': None}, 'n2': {'readable': True, 'error': None}}
    assert [x['wwid'] for x in body['luns']] == [LAB]
    lab = body['luns'][0]
    assert lab['state'] == 'empty' and lab['path'] == path_of(LAB) and lab['seen_on'] == ['n1', 'n2']
    # one read-only login per online node, with the cap the read needs
    runs = _ran(book, cetrafs.LUNS_SCRIPT)
    assert sorted(x['node'] for x in runs) == ['n1', 'n2'] and sorted(book['closed']) == ['n1', 'n2']
    assert all(x['data'] is None and x['timeout'] == cetrafs.LUNS_TIMEOUT and x['limit'] == cetrafs.LUNS_OUT_MAX
               for x in runs)


def test_the_nodes_asked_for_are_read_and_an_offline_one_without_a_login(who, mgr, book):
    book['luns'] = {'n1': {'luns': [EMPTY]}}
    body = who['admin'].get(f'{BASE}/luns?nodes=n1,n3').get_json()
    assert body['nodes']['n3'] == {'readable': False, 'error': 'n3 is not online in Proxmox VE'}
    assert book['opened'] == ['n1']
    assert ('node_unreadable', 'n3') in {(x['code'], x['node']) for x in body['luns'][0]['reasons']}


@pytest.mark.parametrize('query', ['nodes=', 'nodes=n1,n1', 'nodes=n1,bad%20name', 'nodes=n1,n9'])
def test_a_bad_node_list_is_refused_before_any_login(who, mgr, book, query):
    r = who['admin'].get(f'{BASE}/luns?{query}')
    assert r.status_code == 400 and r.get_json()['error_code'] == 'cetrafs_bad_request', r.data
    assert book['opened'] == []


def test_the_list_wants_cluster_admin_and_the_whole_cluster(who, mgr, book):
    assert who['operator'].get(f'{BASE}/luns').status_code == 403
    r = who['confined'].get(f'{BASE}/luns')
    assert r.status_code == 403 and 'whole cluster' in r.get_json()['error']
    assert book['opened'] == []


def test_one_lun_read_per_cluster_at_a_time(who, mgr, book):
    with cetrafs_api._OneAtATime(CID, 'luns'):
        r = who['admin'].get(f'{BASE}/luns')
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_read_busy'
    assert book['opened'] == []
    # a status read is another mark
    with cetrafs_api._OneAtATime(CID, 'status'):
        assert who['admin'].get(f'{BASE}/luns').status_code == 200


@pytest.mark.parametrize('storages', [None])
def test_without_the_storages_of_the_cluster_nothing_looks_free(who, mgr, book):
    r = who['admin'].get(f'{BASE}/luns')
    assert r.status_code == 502 and r.get_json()['error_code'] == 'cetrafs_pve_unreadable'
    assert 'luns' not in r.get_json()


def test_without_the_datastores_pegaprox_keeps_nothing_looks_free(who, mgr, book, monkeypatch):
    def boom(*a):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(cetrafs_flows, 'datastore_rows', boom)
    r = who['admin'].get(f'{BASE}/luns')
    assert r.status_code == 503 and r.get_json()['error_code'] == 'cetrafs_rows_unreadable'


def test_a_datastore_of_this_cluster_in_the_database_blocks_its_lun(who, mgr, book):
    from pegaprox.core import cetrafs_state
    vol = dict(EMPTY, cid={'ID_FS_TYPE': 'cetrafs', 'ID_FS_UUID': UUID})
    book['luns'] = {'n1': {'luns': [vol]}, 'n2': {'luns': [vol]}}
    assert who['admin'].get(f'{BASE}/luns').get_json()['luns'][0]['state'] == 'cetrafs'
    cetrafs_state.record(CID, 'san1', path_of(LAB), UUID)
    try:
        lab = who['admin'].get(f'{BASE}/luns').get_json()['luns'][0]
        assert lab['state'] == 'blocked' and [x['code'] for x in lab['reasons']] == ['datastore']
    finally:
        cetrafs_state.forget(CID, 'san1')


def test_a_lun_of_an_ocfs2_domain_is_blocked(who, mgr, book, monkeypatch):
    from pegaprox.core import ocfs2_state
    monkeypatch.setattr(ocfs2_state, 'wwids_in_use', lambda: {LAB: {'cluster_id': CID, 'domain': 'pp1',
                                                                    'role': 'datastore', 'storeid': 'ds1'}})
    lab = who['admin'].get(f'{BASE}/luns').get_json()['luns'][0]
    assert [x['code'] for x in lab['reasons']] == ['ocfs2_domain'] and 'ds1' in lab['reasons'][0]['text']


# --- the format --------------------------------------------------------------------------------

@pytest.mark.parametrize('body, status, code', [
    (_body(experimental_ack=None), 409, 'cetrafs_experimental_needs_ack'),
    (_body(experimental_ack='true'), 409, 'cetrafs_experimental_needs_ack'),
    (_body(confirm=None), 400, 'cetrafs_bad_request'),
    (_body(confirm=LAB.upper()), 400, 'cetrafs_bad_request'),
    (_body(nodes=None), 400, 'cetrafs_bad_request'),
    (_body(nodes=[]), 400, 'cetrafs_bad_request'),
    (_body(nodes=['n1', 'n9']), 400, 'cetrafs_bad_request'),
    (_body(label='a b'), 400, 'cetrafs_bad_request'),
    (_body(label='x' * 33), 400, 'cetrafs_bad_request'),
    (_body(label=''), 400, 'cetrafs_bad_request'),
    (_body(nodes=['n1', 'n3']), 409, 'cetrafs_node_offline'),
])
def test_a_format_it_cannot_take_is_refused_before_any_login(who, mgr, book, body, status, code):
    r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=body)
    assert r.status_code == status and r.get_json()['error_code'] == code, r.data
    assert book['opened'] == []


def test_a_bad_wwid_is_refused(who, mgr, book):
    r = who['admin'].post(f'{BASE}/luns/x%20y/format', json=_body(confirm='x y'))
    assert r.status_code == 400 and r.get_json()['error_code'] == 'cetrafs_bad_request'
    assert book['opened'] == []


def test_the_format_wants_admin_settings_cluster_admin_and_the_whole_cluster(who, mgr, book):
    assert who['operator'].post(f'{BASE}/luns/{LAB}/format', json=_body()).status_code == 403
    r = who['confined'].post(f'{BASE}/luns/{LAB}/format', json=_body())
    assert r.status_code == 403 and 'whole cluster' in r.get_json()['error']
    # admin.settings alone does not: a refusal names what the nodes found on the LUN (a label, a
    # volume group, the UUID of a volume), which the LUN list keeps for cluster.admin
    assert who['delegate'].post(f'{BASE}/luns/{LAB}/format', json=_body()).status_code == 403
    assert book['opened'] == []
    # a custom role with both may
    assert who['lun_delegate'].post(f'{BASE}/luns/{LAB}/format', json=_body()).status_code == 200


def test_an_empty_lun_is_formatted_on_the_first_picked_node_and_read_back_on_all(who, mgr, book, monkeypatch):
    seen = []
    monkeypatch.setattr(cetrafs_api, 'log_audit', lambda *a, **kw: seen.append((a, kw)))
    held = []

    def fmt(node, data):
        # the generic storage delete or change waits while the format runs; no storage id is changing
        try:
            with cetrafs_api.StorageChange(CID):
                held.append('free')
        except cetrafs_api.Busy:
            held.append('busy')
        held.append(cetrafs_api.changing(CID))
        return 0, FORMATTED, ''
    book['format'] = fmt
    r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body(nodes=['n2', 'n1'], label='vmstore'))
    assert r.status_code == 200, r.data
    body = r.get_json()
    # max_writers: the -M the node took, not the three nodes the cluster has today
    assert body == {'success': True, 'wwid': LAB, 'path': path_of(LAB), 'node': 'n1', 'uuid': NEW,
                    'max_writers': 7, 'zone_groups': 7, 'block_groups': 7, 'experimental': True,
                    'log': ['note: -z 64 exceeds what this device can back (7 Block Group(s)); using -z 7 instead',
                            'cetrafs mkfs (DRY-RUN)', SUMMARY, 'cetrafs mkfs (DRY-RUN)', SUMMARY, 'mkfs.cetra: done']}
    assert held == ['busy', None]
    # read again on both, formatted on n1 only, the three nodes of the cluster as the -M the node
    # falls back to, read back on both
    assert sorted(x['node'] for x in _ran(book, cetrafs.LUNS_SCRIPT)) == ['n1', 'n2']
    fmts = _ran(book, cetrafs.FORMAT_SCRIPT)
    assert [x['node'] for x in fmts] == ['n1'] and fmts[0]['timeout'] == cetrafs.FORMAT_TIMEOUT
    assert fmts[0]['data'] == f'WWID={LAB}\nDEVICE={path_of(LAB)}\nSIZE={4 * GIB}\nNODES=3\nLABEL=vmstore\n'
    reads = _ran(book, cetrafs.UUID_SCRIPT)
    assert sorted(x['node'] for x in reads) == ['n1', 'n2']
    assert all(x['data'] == f'WWID={LAB}\nDEVICE={path_of(LAB)}\n' for x in reads)
    assert cetrafs_api.changing(CID) is None and CID not in cetrafs_api._changing
    (args, kw), = seen
    assert args[1] == 'storage.cetrafs_format' and LAB in args[2] and 'formatted on n1' in args[2]
    assert kw['cluster_id'] == CID


@pytest.mark.parametrize('answer, writers', [
    # a node that names no -M of its own made the volume with the nodes of the cluster
    (FORMATTED.replace('slots 7\n', ''), 3),
    # nor any count: the estimate of the list (4 GiB), capped by that -M
    ('step check\nstep dry\ndry rc 0\nstep mkfs\nmkfs rc 0\nPP_OK formatted\n', 3),
    (FORMATTED.replace('slots 7', 'slots 5'), 5),
])
def test_the_writers_of_the_answer_are_the_m_the_volume_was_made_with(who, mgr, book, answer, writers):
    book['format'] = lambda node, data: (0, answer, '')
    r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body())
    assert r.status_code == 200, r.data
    assert r.get_json()['max_writers'] == writers


@pytest.mark.parametrize('lun, code', [
    (dict(EMPTY, cid={'ID_FS_TYPE': 'cetrafs', 'ID_FS_UUID': UUID}), 'cetrafs_lun_not_empty'),
    (dict(EMPTY, blkid={'TYPE': 'ext4'}), 'cetrafs_lun_not_empty'),
    (dict(EMPTY, mounted=True), 'cetrafs_lun_in_use'),
    (dict(EMPTY, holders=['dm-9']), 'cetrafs_lun_in_use'),
    # sizes that differ, no stable path: never empty in the list either, so not "changed"
    (dict(EMPTY, sizes={'sdo': 8 * GIB}), 'cetrafs_lun_unfit'),
    (dict(EMPTY, links=[]), 'cetrafs_lun_unfit'),
    ({'wwid': OTHER, 'paths': ['sdq']}, 'cetrafs_lun_unseen'),
])
def test_a_lun_that_is_not_empty_on_every_picked_node_now_is_not_formatted(who, mgr, book, lun, code):
    book['luns'] = {'n1': {'luns': [EMPTY]}, 'n2': {'luns': [lun]}}
    r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body())
    body = r.get_json()
    assert r.status_code == 409 and body['error_code'] == code, body
    assert body['success'] is False and 'Nothing was formatted' in body['error']
    assert body['reasons'] and all(x['text'] for x in body['reasons'])
    if code == 'cetrafs_lun_unseen':
        # n1 alone sees it now
        assert [(x['code'], x['node']) for x in body['reasons']] == [('local_disk', None)]
    assert _ran(book, cetrafs.FORMAT_SCRIPT) == [] and _ran(book, cetrafs.UUID_SCRIPT) == []


def test_a_lun_no_picked_node_sees_any_more_names_each_node(who, mgr, book):
    book['luns'] = {'n1': {'luns': []}, 'n2': {'luns': []}}
    body = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body()).get_json()
    assert body['error_code'] == 'cetrafs_lun_unseen'
    assert [(x['code'], x['node']) for x in body['reasons']] == [('not_seen', 'n1'), ('not_seen', 'n2')]


def test_a_storage_of_the_cluster_that_names_the_lun_keeps_it_from_the_format(who, mgr, book, storages):
    storages.append({'storage': 'old1', 'type': 'cetrafs', 'cetrafs-device': path_of(LAB)})
    r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body())
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_lun_in_use'
    assert _ran(book, cetrafs.FORMAT_SCRIPT) == []


def test_the_format_waits_for_another_datastore_change_and_a_late_node_step(who, mgr, book):
    with cetrafs_api._OneAtATime(CID, 'datastore'):
        r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body())
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_datastore_busy'
    with cetrafs_api._busy_lock:
        cetrafs_api._node_work[(CID, 'n2')] = 1
    try:
        r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body())
    finally:
        with cetrafs_api._busy_lock:
            cetrafs_api._node_work.pop((CID, 'n2'), None)
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_datastore_busy'
    assert r.get_json()['nodes'] == ['n2'] and book['opened'] == []


def test_a_format_step_still_running_on_its_node_keeps_the_next_change_waiting(who, mgr, book):
    def fmt(node, data):
        with cetrafs_api._busy_lock:
            book['work'] = dict(cetrafs_api._node_work)
        return 0, FORMATTED, ''
    book['format'] = fmt
    assert who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body()).status_code == 200
    assert book['work'] == {(CID, 'n1'): 1} and cetrafs_api._node_work == {}


@pytest.mark.parametrize('answer, step, formatted', [
    ('step check\ndev sdo 4294967296\nhit holder dm-9 of sdo\nPP_ERR refused\n', 'check', False),
    ('step check\nstep dry\ndry rc 1\nlog: -M 3 needs 3 block groups\nPP_ERR dry-failed\n', 'dry', False),
    ('step check\nstep dry\ndry rc 0\nstep mkfs\nmkfs rc 1\nlog: write failed\nPP_ERR mkfs-failed\n', 'mkfs', None),
    ('step check\nstep dry\ndry rc 0\nstep mkfs\nmkfs rc 3\nPP_ERR mkfs-failed\n', 'mkfs', False),
    ('step check\nstep dry\ndry rc 0\nstep mkfs\n', 'mkfs', None),
])
def test_a_format_that_fails_says_its_step_and_whether_mkfs_may_have_written(who, mgr, book, monkeypatch,
                                                                              answer, step, formatted):
    seen = []
    monkeypatch.setattr(cetrafs_api, 'log_audit', lambda *a, **kw: seen.append(a))
    book['format'] = lambda node, data: (0 if 'PP_ERR' in answer else 124, answer, '')
    r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body())
    body = r.get_json()
    assert r.status_code == 502 and body['error_code'] == 'cetrafs_format_failed', body
    assert body['step'] == step and body['formatted'] is formatted and body['success'] is False
    assert isinstance(body['log'], list) and len(body['log']) <= 30
    assert _ran(book, cetrafs.UUID_SCRIPT) == []
    assert f'step {step}' in seen[0][2]
    if step == 'check':
        assert body['log'] == ['hit holder dm-9 of sdo'] and 'holder dm-9 of sdo' in body['error']


def test_no_login_to_the_format_node_formats_nothing(who, mgr, book, monkeypatch):
    real = cetrafs_api._opener

    def opener(m, node):
        if node == 'n1' and _ran(book, cetrafs.LUNS_SCRIPT) and len(book['opened']) >= 2:
            raise RuntimeError('ssh refused')
        return real(m, node)
    monkeypatch.setattr(cetrafs_api, '_opener', opener)
    r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body())
    body = r.get_json()
    assert r.status_code == 502 and body['step'] == 'check' and body['formatted'] is False, body


def test_a_node_that_does_not_read_the_new_volume_fails_the_read_step_with_the_volume_named(who, mgr, book):
    book['read'] = lambda node, data: (0, READ_BACK if node == 'n1' else
                                       'fstype=-\nuuid=-\nlabel=\nlink=none\nPP_OK read\n', '')
    r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body())
    body = r.get_json()
    assert r.status_code == 502 and body['step'] == 'read' and body['formatted'] is True
    assert body['uuid'] == NEW and 'n2' in body['error'] and any(ln.startswith('n2: ') for ln in body['log'])


def test_a_node_whose_udev_names_the_volume_elsewhere_is_said_with_the_success(who, mgr, book):
    book['read'] = lambda node, data: (0, READ_BACK.replace('link=same', 'link=other') if node == 'n2'
                                       else READ_BACK, '')
    body = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body()).get_json()
    assert body['success'] is True and 'n2' in body['warnings'][0]


def test_a_format_script_that_could_not_be_built_runs_nothing(who, mgr, book, monkeypatch):
    monkeypatch.setattr(cetrafs, 'FORMAT_SCRIPT', None)
    r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body())
    assert r.status_code == 500 and r.get_json()['error_code'] == 'cetrafs_format_failed'
    assert book['opened'] == []


# --- the review round: the refusal of a LUN that was never empty, and the audit of every try ------

@pytest.mark.parametrize('why, code', [
    ('too_small', 'cetrafs_lun_unfit'), ('size_differs', 'cetrafs_lun_unfit'), ('path_differs', 'cetrafs_lun_unfit'),
    ('no_stable_path', 'cetrafs_lun_unfit'), ('size_unknown', 'cetrafs_lun_unfit'),
    ('signature_unread', 'cetrafs_lun_unread'), ('tools_missing', 'cetrafs_lun_unread'),
    ('pvs_unread', 'cetrafs_lun_unread'), ('others_unread', 'cetrafs_lun_unread'),
    ('something_new', 'cetrafs_lun_changed'),
])
def test_a_lun_that_was_never_empty_is_not_refused_as_changed(why, code):
    lun = {'wwid': LAB, 'state': 'blocked', 'reasons': [{'code': why, 'node': 'n1', 'text': f'{why} on n1.'}],
           'seen_on': ['n1', 'n2']}
    got = cetrafs_flows.format_refusal(lun, LAB, ['n1', 'n2'], {'n1': {'readable': True}, 'n2': {'readable': True}})
    assert got is not None and got[0] == code, got


def test_every_try_of_a_format_that_reached_the_mark_is_in_the_audit(who, mgr, book, monkeypatch):
    seen = []
    monkeypatch.setattr(cetrafs_api, 'log_audit', lambda *a, **kw: seen.append(a[2]))
    with cetrafs_api.StorageChange(CID):
        r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body())
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_datastore_busy'
    assert seen and LAB in seen[-1] and 'refused (cetrafs_datastore_busy)' in seen[-1]
    # it broke off after the node may have written: the audit says the outcome is not known
    monkeypatch.setattr(cetrafs_flows, 'format_lun', lambda *a, **kw: (_ for _ in ()).throw(RuntimeError('lost')))
    r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=_body())
    assert r.status_code == 500 and r.get_json()['formatted'] is None
    assert 'broke off (RuntimeError), formatted: unknown' in seen[-1] and LAB in seen[-1]


@pytest.mark.parametrize('body, code', [
    (_body(experimental_ack=False), 'cetrafs_experimental_needs_ack'),
    (_body(confirm=LAB + 'x'), 'cetrafs_bad_request'),
    (_body(nodes=['n1', 'n9']), 'cetrafs_bad_request'),
    (_body(nodes=['n1', 'n3']), 'cetrafs_node_offline'),
])
def test_a_format_refused_before_the_mark_is_in_the_audit_too(who, mgr, book, monkeypatch, body, code):
    seen = []
    monkeypatch.setattr(cetrafs_api, 'log_audit', lambda *a, **kw: seen.append(a[2]))
    r = who['admin'].post(f'{BASE}/luns/{LAB}/format', json=body)
    assert r.status_code in (400, 409) and r.get_json()['error_code'] == code, r.data
    assert len(seen) == 1 and LAB in seen[0] and f'refused ({code}' in seen[0], seen
    assert book['opened'] == []


def test_a_caller_who_does_not_reach_the_whole_cluster_is_in_the_audit_too(who, mgr, book, monkeypatch):
    seen = []
    monkeypatch.setattr(cetrafs_api, 'log_audit', lambda *a, **kw: seen.append(a[2]))
    r = who['confined'].post(f'{BASE}/luns/{LAB}/format', json=_body())
    assert r.status_code == 403, r.data
    assert len(seen) == 1 and LAB in seen[0] and 'refused (403)' in seen[0], seen
    assert book['opened'] == []


def test_the_audit_of_a_wwid_out_of_shape_does_not_repeat_it(who, mgr, book, monkeypatch):
    seen = []
    monkeypatch.setattr(cetrafs_api, 'log_audit', lambda *a, **kw: seen.append(a[2]))
    r = who['admin'].post(f'{BASE}/luns/forged!wwid/format', json=_body(confirm='forged!wwid'))
    assert r.status_code == 400 and r.get_json()['error_code'] == 'cetrafs_bad_request', r.data
    assert len(seen) == 1 and '(not a WWID)' in seen[0] and 'forged' not in seen[0]
