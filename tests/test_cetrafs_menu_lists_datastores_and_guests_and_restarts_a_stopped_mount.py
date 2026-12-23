"""The routes of the cetrafs menu (api/cetrafs.py, core/cetrafs_flows.py) through the whole app:
the list of the datastores PegaProx keeps, the guests with a disk on them and the aio of those
disks, and the restart of a mount cetrafs stopped on one node.

The list logs in to no node. The guests are read from the content list of each datastore and the
configs of those guests only, 8 at a time and 400 in all, and a caller sees the guests the VM
ACLs give it. The restart runs under the datastore mark of the cluster like the add and the
remove, refuses a mount that runs, a guest with a disk on it running on that node and whatever
it cannot read, and never starts after a stop the mount refused.

MK Dec 2026
"""
import pytest

import pegaprox.api.cetrafs as cetrafs_api
from pegaprox.core import cetrafs, cetrafs_flows, cetrafs_state
from _cetrafs_fakes import _resp
# the identities, the node logins and the cluster of the other route tests
from test_cetrafs_routes_ask_who_calls_and_what_they_acknowledged import (  # noqa: F401
    ACK, BASE, CID, book, cluster, who)

SID = 'cetra1'


@pytest.fixture
def menu(cluster):
    """The cluster with the datastore cetra1 on n1 and n2 that PegaProx keeps, guests on it, and
    content lists and configs that answer per node."""
    # the rows as they are, also when a test breaks their reads
    managed = cetrafs_state.managed
    for sid in managed(CID):
        cetrafs_state.forget(CID, sid)
    cluster.with_datastore(SID, nodes=['n1', 'n2'], content='images,rootdir')
    cetrafs_state.record(CID, SID)
    cluster.guests = [
        {'vmid': 100, 'node': 'n1', 'type': 'qemu', 'status': 'running', 'name': 'web1'},
        {'vmid': 101, 'node': 'n2', 'type': 'qemu', 'status': 'stopped', 'name': 'db1'},
        {'vmid': 102, 'node': 'n2', 'type': 'lxc', 'status': 'running', 'name': 'ct1'},
        {'vmid': 200, 'node': 'n1', 'type': 'qemu', 'status': 'running', 'name': 'elsewhere'},
    ]
    cluster.configs.update({
        100: {'name': 'web1', 'scsi0': f'{SID}:100/vm-100-disk-0.qcow2,aio=threads,iothread=1',
              'scsi10': f'{SID}:100/vm-100-disk-2.qcow2', 'scsi1': 'local:100/vm-100-disk-1.qcow2,aio=threads',
              'ide2': f'{SID}:iso/x.iso,media=cdrom', 'efidisk0': f'{SID}:100/vm-100-disk-3.qcow2'},
        101: {'name': 'db1', 'virtio0': f'{SID}:101/vm-101-disk-0.qcow2,aio=native', 'unused0': f'{SID}:101/u.qcow2'},
        102: {'hostname': 'ct1', 'rootfs': f'{SID}:102/vm-102-disk-0.raw,size=8G'},
        200: {'name': 'elsewhere', 'scsi0': 'local:200/vm-200-disk-0.qcow2'},
    })
    st = {'content': {SID: {'images': [100, 101, 103], 'rootdir': [102]}}, 'fail': set(), 'reads': []}
    plain = cluster._get

    def get(url, **kw):
        path = url.split('/api2/json', 1)[1]
        st['reads'].append(path)
        if '/content?content=' in path:
            node, sid, kind = path.split('/')[2], path.split('/')[4], path.split('=', 1)[1]
            if node in st['fail'] or path in st['fail']:
                return _resp(500, None)
            return _resp(200, [{'volid': f'{sid}:{v}/vm-{v}-disk-0', 'vmid': v, 'content': kind}
                               for v in st['content'].get(sid, {}).get(kind, [])])
        if path.endswith('/config') and path in st['fail']:
            return _resp(500, None)
        if path in st['fail']:
            return _resp(500, None)
        return plain(url, **kw)
    cluster.mgr._api_get.side_effect = get
    cluster.st = st
    yield cluster
    for sid in managed(CID):
        cetrafs_state.forget(CID, sid)


def configs_read(menu):
    return sorted(int(p.split('/')[4]) for p in menu.st['reads'] if p.endswith('/config'))


# --- the list of the datastores -----------------------------------------------------------------

def test_the_list_names_the_rows_and_whether_proxmox_lists_them_without_a_node_login(who, menu, book):
    cetrafs_state.record(CID, 'gone1')
    cetrafs_state.record(CID, 'moved1')
    menu.storages.append({'storage': 'moved1', 'type': 'dir', 'path': '/srv/moved1'})
    menu.with_datastore('off1', nodes=['n1'], disable='1')
    cetrafs_state.record(CID, 'off1')
    menu.storages.append({'storage': 'old1', 'type': 'cetrafs', 'path': '/mnt/pve/old1'})
    r = who['viewer'].get(f'{BASE}/datastores')
    assert r.status_code == 200, r.data
    assert r.get_json() == {
        'datastores': [{'storage': SID, 'listed': True, 'disabled': False},
                       {'storage': 'gone1', 'listed': False, 'disabled': False},
                       {'storage': 'moved1', 'listed': False, 'disabled': False},
                       {'storage': 'off1', 'listed': True, 'disabled': True}],
        'plugin_storages': ['old1'], 'experimental': True}
    assert book['opened'] == [] and menu.st['reads'] == ['/storage']


def test_the_list_of_a_cluster_without_cetrafs_is_empty(who, cluster, book):
    for sid in cetrafs_state.managed(CID):
        cetrafs_state.forget(CID, sid)
    r = who['operator'].get(f'{BASE}/datastores')
    assert r.get_json() == {'datastores': [], 'plugin_storages': [], 'experimental': True}


def test_rows_that_cannot_be_read_are_a_503_never_an_empty_list(who, menu, book, monkeypatch):
    def broken(cid):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(cetrafs_state, 'managed', broken)
    for route in ('datastores', 'guests'):
        r = who['admin'].get(f'{BASE}/{route}')
        assert r.status_code == 503 and r.get_json()['error_code'] == 'cetrafs_rows_unreadable', route
    r = who['admin'].post(f'{BASE}/datastores/{SID}/restart', json=dict(ACK, node='n1'))
    assert r.status_code == 503 and r.get_json()['error_code'] == 'cetrafs_rows_unreadable'
    assert book['opened'] == []


def test_a_storage_list_proxmox_did_not_give_is_a_502(who, menu, book):
    menu.st['fail'].add('/storage')
    for route in ('datastores', 'guests'):
        r = who['admin'].get(f'{BASE}/{route}')
        assert r.status_code == 502 and r.get_json()['error_code'] == 'cetrafs_pve_unreadable', route


def test_a_confined_caller_reads_neither_list_and_nothing_is_asked(who, menu, book):
    for route in ('datastores', 'guests'):
        r = who['confined'].get(f'{BASE}/{route}')
        assert r.status_code == 403, (route, r.data)
    assert menu.st['reads'] == [] and book['opened'] == []


def test_the_lists_are_proxmox_only(who, api, book):
    m = api.make_fake_manager(CID, cluster_type='xcpng')
    m.is_connected = True
    api.set_manager(CID, m)
    for route in ('datastores', 'guests'):
        assert who['admin'].get(f'{BASE}/{route}').status_code == 400, route


# --- the guests --------------------------------------------------------------------------------

def test_the_guests_of_a_datastore_come_with_the_aio_of_their_disks_there(who, menu, book):
    r = who['admin'].get(f'{BASE}/guests')
    assert r.status_code == 200, r.data
    assert r.get_json() == {'datastores': [{'storage': SID, 'read': True, 'guests': [
        {'vmid': 100, 'name': 'web1', 'node': 'n1', 'type': 'qemu', 'status': 'running',
         'disks': [{'key': 'scsi0', 'aio': 'threads'}, {'key': 'scsi10', 'aio': None}], 'threads': True},
        {'vmid': 101, 'name': 'db1', 'node': 'n2', 'type': 'qemu', 'status': 'stopped',
         'disks': [{'key': 'virtio0', 'aio': 'native'}], 'threads': False},
        {'vmid': 102, 'name': 'ct1', 'node': 'n2', 'type': 'lxc', 'status': 'running', 'disks': [], 'threads': False},
    ]}], 'truncated': False, 'experimental': True}
    assert book['opened'] == []


def test_only_the_configs_of_the_guests_on_a_datastore_are_read(who, menu, book):
    # 103 has a volume and no guest, 200 a guest and no volume there: neither config is asked for
    who['admin'].get(f'{BASE}/guests')
    assert configs_read(menu) == [100, 101, 102]
    contents = [p for p in menu.st['reads'] if '/content' in p]
    assert contents == [f'/nodes/n1/storage/{SID}/content?content=images',
                        f'/nodes/n1/storage/{SID}/content?content=rootdir']


def test_a_guest_with_only_an_unused_volume_there_is_not_on_the_datastore(who, menu, book):
    # its disk is elsewhere; the content list still names the volume it left behind
    menu.guests.append({'vmid': 104, 'node': 'n1', 'type': 'qemu', 'status': 'running', 'name': 'leftover'})
    menu.configs[104] = {'name': 'leftover', 'scsi0': 'local:104/vm-104-disk-0.qcow2',
                         'unused0': f'{SID}:104/vm-104-disk-1.qcow2'}
    menu.st['content'][SID]['images'].append(104)
    ds = who['admin'].get(f'{BASE}/guests').get_json()['datastores'][0]
    assert ds['read'] is True and [g['vmid'] for g in ds['guests']] == [100, 101, 102]


def test_a_container_is_found_only_where_the_storage_takes_root_disks(who, menu, book):
    entry = next(s for s in menu.storages if s['storage'] == SID)
    entry['content'] = 'images'
    body = who['admin'].get(f'{BASE}/guests').get_json()
    assert [g['vmid'] for g in body['datastores'][0]['guests']] == [100, 101]
    entry['content'] = 'images,rootdir'
    body = who['admin'].get(f'{BASE}/guests').get_json()
    assert [g['vmid'] for g in body['datastores'][0]['guests']] == [100, 101, 102]


def test_a_node_that_does_not_list_the_content_hands_over_to_the_next(who, menu, book):
    menu.st['fail'].add('n1')
    body = who['admin'].get(f'{BASE}/guests').get_json()
    assert body['datastores'][0]['read'] is True and len(body['datastores'][0]['guests']) == 3
    assert any(p.startswith(f'/nodes/n2/storage/{SID}/content') for p in menu.st['reads'])


def test_a_datastore_no_node_lists_is_not_read_and_says_so(who, menu, book):
    menu.st['fail'].update({'n1', 'n2'})
    body = who['admin'].get(f'{BASE}/guests').get_json()
    assert body['datastores'] == [{'storage': SID, 'read': False, 'guests': []}]
    assert configs_read(menu) == []


def test_the_content_is_asked_of_three_nodes_at_most(menu, monkeypatch):
    menu.st['fail'].update({'n1', 'n2'})
    asked = []
    monkeypatch.setattr(cetrafs_flows, '_list', lambda mgr, path: asked.append(path) or None)
    nodes = [f'x{i}' for i in range(10)]
    assert cetrafs_flows._content_vmids(menu.mgr, SID, {'content': 'images'}, nodes) is None
    assert [p.split('/')[2] for p in asked] == ['x0', 'x1', 'x2']


def test_a_config_that_cannot_be_read_leaves_its_datastore_unread_and_the_rest_listed(who, menu, book):
    menu.st['fail'].add('/nodes/n2/qemu/101/config')
    ds = who['admin'].get(f'{BASE}/guests').get_json()['datastores'][0]
    assert ds['read'] is False and [g['vmid'] for g in ds['guests']] == [100, 102]


def test_past_400_guests_the_list_is_cut_and_says_so(who, menu, book, monkeypatch):
    monkeypatch.setattr(cetrafs_flows, 'GUESTS_MAX', 2)
    body = who['admin'].get(f'{BASE}/guests').get_json()
    assert body['truncated'] is True and [g['vmid'] for g in body['datastores'][0]['guests']] == [100, 101]
    assert configs_read(menu) == [100, 101]


def test_the_reads_go_out_8_at_a_time(who, menu, book, monkeypatch):
    from pegaprox.utils import concurrent
    seen = []
    real = concurrent.run_per_node

    def counted(calls, max_concurrent=8, timeout=120, whole=False):
        seen.append((len(calls), max_concurrent, whole))
        return real(calls, max_concurrent=max_concurrent, timeout=timeout, whole=whole)
    monkeypatch.setattr(concurrent, 'run_per_node', counted)
    who['admin'].get(f'{BASE}/guests')
    assert seen and all(mc == 8 and whole for _n, mc, whole in seen), seen
    assert cetrafs_flows.GUESTS_MAX == 400 and cetrafs_flows.GUEST_FANOUT == 8


def test_a_caller_whose_role_shows_no_guests_reads_the_datastores_without_them(who, menu, book):
    # the delegate reaches the whole cluster but has no vm.view: no guest is named, and no config
    # of one is read for it
    r = who['delegate'].get(f'{BASE}/guests')
    assert r.status_code == 200, r.data
    assert r.get_json()['datastores'] == [{'storage': SID, 'read': True, 'guests': []}]
    assert configs_read(menu) == []


def test_a_caller_with_a_guest_denied_does_not_see_it(who, menu, book, monkeypatch):
    import pegaprox.api.cetrafs as api_mod

    def only_100(cluster_id, rows):
        return [r for r in rows if r['vmid'] == 100]
    monkeypatch.setattr(api_mod, 'scope_vm_rows', only_100)
    body = who['operator'].get(f'{BASE}/guests').get_json()
    assert [g['vmid'] for g in body['datastores'][0]['guests']] == [100]
    assert configs_read(menu) == [100]


def test_a_row_proxmox_does_not_list_is_no_datastore_of_the_guests(who, menu, book):
    cetrafs_state.record(CID, 'gone1')
    body = who['admin'].get(f'{BASE}/guests').get_json()
    assert [d['storage'] for d in body['datastores']] == [SID]


def test_without_a_datastore_nothing_is_read_at_all(who, cluster, book):
    for sid in cetrafs_state.managed(CID):
        cetrafs_state.forget(CID, sid)
    r = who['admin'].get(f'{BASE}/guests')
    assert r.get_json() == {'datastores': [], 'truncated': False, 'experimental': True}


def test_a_guest_list_proxmox_did_not_give_is_a_502(who, menu, book):
    menu.st['fail'].add('/cluster/resources?type=vm')
    r = who['admin'].get(f'{BASE}/guests')
    assert r.status_code == 502 and r.get_json()['error_code'] == 'cetrafs_pve_unreadable'


def test_one_guest_read_per_cluster_at_a_time(who, menu, book):
    with cetrafs_api._OneAtATime(CID, 'guests'):
        r = who['admin'].get(f'{BASE}/guests')
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_read_busy'
    # the status read is another kind of read
    with cetrafs_api._OneAtATime(CID, 'status'):
        assert who['admin'].get(f'{BASE}/guests').status_code == 200


# --- the restart -------------------------------------------------------------------------------

def stopped_on(menu, node='n1', reason='lease'):
    """The mount of cetra1 on node as cetrafs leaves it once it stopped it."""
    menu.over[node] = {'info': ['dm-3 fenced yes', f'dm-3 stopped {reason}', 'dm-3 corruptions 0']}
    menu.guests = [g for g in menu.guests if g['vmid'] != 100]


def restart(who, kind='admin', node='n1', sid=SID, **body):
    return who[kind].post(f'{BASE}/datastores/{sid}/restart', json=dict(ACK, node=node, **body))


def test_a_mount_cetrafs_stopped_is_stopped_and_started_again_and_audited(who, menu, book, monkeypatch):
    seen = []
    monkeypatch.setattr(cetrafs_api, 'log_audit', lambda *a, **kw: seen.append(a))
    stopped_on(menu)
    r = restart(who)
    assert r.status_code == 200, r.data
    assert r.get_json() == {'success': True, 'storage': SID, 'node': 'n1', 'result': 'mounted', 'experimental': True}
    assert menu.steps() == [('n1', 'status'), ('n1', 'stop'), ('n1', 'start')]
    assert seen and seen[0][1] == 'storage.cetrafs_datastore_restart' and 'mounted again' in seen[0][2]
    assert not menu.pve('PUT') and not menu.pve('POST') and not menu.pve('DELETE')


@pytest.mark.parametrize('unit', ['failed', 'inactive'])
def test_a_mount_whose_unit_failed_is_started_again(who, menu, book, unit):
    menu.mounted['n1'].discard(SID)
    menu.over['n1'] = {'unit': [f'pegaprox-cetrafs@{SID}.service {unit} enabled']}
    menu.guests = [g for g in menu.guests if g['vmid'] != 100]
    r = restart(who)
    assert r.status_code == 200, r.data
    assert menu.steps('start') == [('n1', 'start')]


def test_without_the_acknowledgement_nothing_is_done(who, menu, book):
    for body in ({'node': 'n1'}, {'node': 'n1', 'experimental_ack': 'true'}):
        r = who['admin'].post(f'{BASE}/datastores/{SID}/restart', json=body)
        assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_experimental_needs_ack'
    assert book['opened'] == [] and menu.st['reads'] == []


@pytest.mark.parametrize('sid,node,status,code', [
    ('bundle', 'n1', 400, 'cetrafs_bad_request'),
    ('x;id', 'n1', 400, 'cetrafs_bad_request'),
    (SID, None, 400, 'cetrafs_bad_request'),
    (SID, 'n1;reboot', 400, 'cetrafs_bad_request'),
    (SID, 'n9', 400, 'cetrafs_bad_request'),
    (SID, 'n3', 409, 'cetrafs_node_offline'),
    ('other1', 'n1', 404, 'cetrafs_not_a_datastore'),
])
def test_what_the_restart_does_not_take_is_refused_before_any_login(who, menu, book, sid, node, status, code):
    r = restart(who, sid=sid, node=node)
    assert r.status_code == status and r.get_json()['error_code'] == code, r.data
    assert book['opened'] == []


def test_a_node_without_a_conf_of_it_is_no_node_of_the_datastore(who, menu, book):
    menu.confs['n2'].pop(SID)
    menu.mounted['n2'].discard(SID)
    r = restart(who, node='n2')
    assert r.status_code == 404 and r.get_json()['error_code'] == 'cetrafs_not_a_datastore'
    assert menu.steps() == [('n2', 'status')]


FAILED_UNIT = {'unit': [f'pegaprox-cetrafs@{SID}.service failed enabled']}


@pytest.mark.parametrize('over,why', [
    ({}, 'runs on n1'),                                                   # fenced no, active: it runs
    ({'unit': [f'pegaprox-cetrafs@{SID}.service activating enabled']}, 'runs on n1'),
    ({'info_rc': ['dm-3 hung'], 'info': []}, 'hangs'),                    # its device hangs
    (dict(FAILED_UNIT, info_rc=['dm-3 hung'], info=[]), 'hangs'),         # with its unit failed too
    ({'info_rc': ['dm-3 2'], 'info': []}, 'could not be read'),           # its state was not read
])
def test_a_mount_that_runs_starts_or_cannot_be_told_is_not_restarted(who, menu, book, over, why):
    menu.over['n1'] = over
    menu.guests = []
    r = restart(who)
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_not_stopped', r.data
    assert why in r.get_json()['error']
    assert menu.steps() == [('n1', 'status')]


@pytest.mark.parametrize('over', [FAILED_UNIT, dict(FAILED_UNIT, info_rc=['dm-3 2'], info=[])])
def test_a_mount_left_by_a_failed_unit_is_stopped_and_started_whatever_its_info_says(who, menu, book, over):
    # a stop the mount refused earlier leaves the unit failed and the mount there
    menu.over['n1'] = over
    menu.guests = []
    r = restart(who)
    assert r.status_code == 200, r.data
    assert menu.steps() == [('n1', 'status'), ('n1', 'stop'), ('n1', 'start')]


def test_a_unit_that_starts_without_a_mount_yet_is_waited_for(who, menu, book):
    menu.mounted['n1'].discard(SID)
    menu.over['n1'] = {'unit': [f'pegaprox-cetrafs@{SID}.service activating enabled'], 'watching': 'yes'}
    r = restart(who)
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_not_stopped'


@pytest.mark.parametrize('over', [{'confs_rc': '1'}, {'mounts_rc': '3'}, {'units_rc': '1'}])
def test_a_node_whose_confs_mounts_or_unit_could_not_be_read_is_left_alone(who, menu, book, over):
    stopped_on(menu)
    menu.over['n1'].update(over)
    r = restart(who)
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_node_unreachable', r.data
    assert not menu.steps('stop')


def test_a_node_that_does_not_answer_is_left_alone(who, menu, book):
    real = book['answer']
    book['answer'] = lambda node, script, data: (255, '', 'down') if node == 'n1' else real(node, script, data)
    r = restart(who)
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_node_unreachable'


def test_a_guest_with_a_disk_on_it_running_on_that_node_refuses_the_restart(who, menu, book):
    stopped_on(menu)
    menu.guests.append({'vmid': 100, 'node': 'n1', 'type': 'qemu', 'status': 'running', 'name': 'web1'})
    r = restart(who)
    assert r.status_code == 409, r.data
    body = r.get_json()
    assert body['error_code'] == 'cetrafs_in_use_on_node' and body['guests'] == [{'vmid': 100, 'name': 'web1'}]
    assert not menu.steps('stop')


@pytest.mark.parametrize('key,value', [('efidisk0', f'{SID}:100/e.qcow2'), ('ide2', f'{SID}:iso/x.iso,media=cdrom'),
                                       ('tpmstate0', f'{SID}:100/t.raw')])
def test_whatever_a_running_vm_keeps_open_there_counts(who, menu, book, key, value):
    stopped_on(menu)
    menu.guests.append({'vmid': 300, 'node': 'n1', 'type': 'qemu', 'status': 'running', 'name': 'x'})
    menu.configs[300] = {key: value}
    assert restart(who).get_json()['error_code'] == 'cetrafs_in_use_on_node'


def test_a_running_container_with_a_mount_point_there_counts(who, menu, book):
    stopped_on(menu)
    menu.guests.append({'vmid': 301, 'node': 'n1', 'type': 'lxc', 'status': 'running', 'name': 'c'})
    menu.configs[301] = {'rootfs': 'local:301/r.raw', 'mp0': f'{SID}:301/m.raw,mp=/data'}
    assert restart(who).get_json()['guests'] == [{'vmid': 301, 'name': 'c'}]


def test_guests_elsewhere_stopped_or_without_a_disk_there_do_not_count(who, menu, book):
    stopped_on(menu)
    # 102 runs on n2, 101 is stopped, 200 runs on n1 with nothing there, 302 has an unused disk only
    menu.guests.append({'vmid': 302, 'node': 'n1', 'type': 'qemu', 'status': 'running', 'name': 'u'})
    menu.configs[302] = {'unused0': f'{SID}:302/vm-302-disk-0.qcow2', 'scsi0': 'local:302/a.qcow2'}
    r = restart(who)
    assert r.status_code == 200, r.data
    assert configs_read(menu) == [200, 302]


def test_a_guest_whose_state_proxmox_does_not_say_counts_as_running(who, menu, book):
    stopped_on(menu)
    menu.guests.append({'vmid': 100, 'node': 'n1', 'type': 'qemu', 'name': 'web1'})
    assert restart(who).get_json()['error_code'] == 'cetrafs_in_use_on_node'


def test_guests_that_cannot_be_read_refuse_the_restart(who, menu, book):
    stopped_on(menu)
    menu.st['fail'].add('/nodes/n1/qemu/200/config')
    r = restart(who)
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_guests_unread', r.data
    menu.st['fail'] = {'/cluster/resources?type=vm'}
    r = restart(who)
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_guests_unread'
    assert not menu.steps('stop')


def test_more_guests_on_the_node_than_it_reads_refuse_rather_than_guess(who, menu, book, monkeypatch):
    stopped_on(menu)
    monkeypatch.setattr(cetrafs_flows, 'NODE_GUESTS_MAX', 0)
    r = restart(who)
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_guests_unread'
    assert configs_read(menu) == []


def test_the_names_of_the_guests_in_the_way_are_the_callers_own(who, menu, book):
    # the delegate may restart (admin.settings) but sees no guest: still refused, nobody named
    stopped_on(menu)
    menu.guests.append({'vmid': 100, 'node': 'n1', 'type': 'qemu', 'status': 'running', 'name': 'web1'})
    r = restart(who, kind='delegate')
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_in_use_on_node', r.data
    assert r.get_json()['guests'] == [] and 'web1' not in r.get_data(as_text=True)


def test_the_refusal_counts_the_guests_in_the_way_only_for_a_caller_who_sees_them_all(who, menu, book):
    stopped_on(menu)
    menu.guests.append({'vmid': 100, 'node': 'n1', 'type': 'qemu', 'status': 'running', 'name': 'web1'})
    r = restart(who)
    assert r.get_json()['error'].startswith('1 guest(s) with a disk on'), r.data
    r = restart(who, kind='delegate')
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_in_use_on_node'
    assert r.get_json()['error'].startswith('Guests with a disk on') and 'guest(s)' not in r.get_json()['error']


def test_a_guest_whose_config_cannot_be_read_is_not_named_in_the_refusal(who, menu, book):
    stopped_on(menu)
    menu.st['fail'].add('/nodes/n1/qemu/200/config')
    r = restart(who, kind='delegate')
    assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_guests_unread', r.data
    assert '200' not in r.get_json()['error'] and 'a guest on n1' in r.get_json()['error']


def test_a_mount_that_stays_busy_is_not_started_and_names_its_holders(who, menu, book):
    stopped_on(menu)
    menu.busy.add('n1')
    r = restart(who)
    assert r.status_code == 502, r.data
    body = r.get_json()
    assert body['error_code'] == 'cetrafs_restart_failed' and body['step'] == 'stop' and body['success'] is False
    assert body['holders'] and 'qemu-system-x86' in body['holders'][0]
    assert not menu.steps('start')


def test_a_start_that_fails_says_so_with_the_last_line_of_the_journal(who, menu, book):
    stopped_on(menu)
    menu.answers[('n1', 'start')] = (5, 'log: the cetrafs module could not be loaded\nPP_ERR start-failed 1\n')
    r = restart(who)
    assert r.status_code == 502
    body = r.get_json()
    assert body['step'] == 'start' and body['error_code'] == 'cetrafs_restart_failed' and body['holders'] == []
    assert 'the cetrafs module could not be loaded' in body['error']


def test_the_restart_wants_admin_settings_and_the_whole_cluster(who, menu, book):
    stopped_on(menu)
    for kind in ('operator', 'viewer', 'confined'):
        assert restart(who, kind=kind).status_code == 403, kind
    assert book['opened'] == []
    assert restart(who, kind='delegate').status_code == 200


def test_the_restart_is_proxmox_only(who, api, book):
    m = api.make_fake_manager(CID, cluster_type='xcpng')
    m.is_connected = True
    api.set_manager(CID, m)
    assert who['admin'].post(f'{BASE}/datastores/{SID}/restart', json=dict(ACK, node='n1')).status_code == 400


# --- the restart under the datastore mark -------------------------------------------------------

def test_the_restart_waits_for_another_change_a_generic_one_or_a_late_step(who, menu, book):
    stopped_on(menu)
    with cetrafs_api._OneAtATime(CID, 'datastore'):
        r = restart(who)
        assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_datastore_busy'
    with cetrafs_api.StorageChange(CID):
        r = restart(who)
        assert r.status_code == 409 and r.get_json()['error_code'] == 'cetrafs_datastore_busy'
    with cetrafs_api._busy_lock:
        cetrafs_api._node_work[(CID, 'n2')] = 1
    try:
        r = restart(who)
        assert r.status_code == 409 and r.get_json()['nodes'] == ['n2']
    finally:
        with cetrafs_api._busy_lock:
            cetrafs_api._node_work.pop((CID, 'n2'), None)
    assert book['opened'] == []
    assert restart(who).status_code == 200


def test_a_generic_storage_change_or_delete_waits_while_a_restart_runs(who, menu, book):
    # the generic update and delete hold the same mark (api/storage.py): neither comes between
    # the checks of the restart and its node steps
    stopped_on(menu)
    tried = []
    real = book['answer']

    def answer(node, script, data):
        if data and data.startswith('stop '):
            try:
                with cetrafs_api.StorageChange(CID):
                    tried.append('got in')
            except cetrafs_api.Busy:
                tried.append('waited')
            tried.append(cetrafs_api.changing(CID))
        return real(node, script, data)
    book['answer'] = answer
    assert restart(who).status_code == 200
    assert tried == ['waited', SID]
    assert cetrafs_api.changing(CID) is None
    with cetrafs_api._busy_lock:
        assert (CID, 'datastore') not in cetrafs_api._busy


def test_the_steps_of_a_restart_count_as_running_until_they_are_back(who, menu, book):
    stopped_on(menu)
    seen = []
    real = book['answer']

    def answer(node, script, data):
        if data and data.startswith(('stop ', 'start ')):
            seen.append(cetrafs_api._still_working(CID))
        return real(node, script, data)
    book['answer'] = answer
    assert restart(who).status_code == 200
    assert seen == [['n1'], ['n1']] and cetrafs_api._still_working(CID) == []


# --- the integration round: the node's clock, the stop reason, the note of a remove -------------

def test_the_status_carries_the_clock_of_the_node_for_the_ages_of_its_cluster_lines():
    from _cetrafs_fakes import answer as _answer
    assert '_p now "$(date +%s)"' in cetrafs.STATUS_SCRIPT
    assert cetrafs.node_facts('n1', _answer(now='1766300000'))['read_at'] == 1766300000
    for bad in ('5', '0', 'abc', '', '01766300000', '9' * 12, '1766300000 1'):
        assert cetrafs.node_facts('n1', _answer(now=bad))['read_at'] is None, bad
    assert cetrafs.node_facts('n1', _answer())['read_at'] is None
    res = cetrafs.evaluate({'n1': True}, {'n1': cetrafs.node_facts('n1', _answer(now='1766300000'))}, [], cetrafs.shipped())
    pub = cetrafs.public_view(dict(res, nodes={'n1': cetrafs.node_facts('n1', _answer(now='1766300000'))},
                                   bundle=cetrafs.shipped(), experimental=True, details=True))
    assert pub['nodes']['n1']['read_at'] == 1766300000


def test_a_mount_cetrafs_gave_a_stop_reason_is_one_to_mount_again_whatever_fenced_says():
    # the UI offers Mount again on a stop reason as well; the server takes it by the same rule
    from _cetrafs_fakes import SID, answer as _answer
    f = cetrafs.node_facts('n1', _answer(info=['dm-3 fenced no', 'dm-3 stopped lease', 'dm-3 corruptions 0']))
    assert cetrafs_flows.restartable(f, SID, 'n1') is None
    f = cetrafs.node_facts('n1', _answer())
    assert cetrafs_flows.restartable(f, SID, 'n1')[1] == 'cetrafs_not_stopped'
