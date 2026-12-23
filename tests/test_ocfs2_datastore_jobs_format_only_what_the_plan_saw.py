"""The datastore jobs (core/ocfs2_flows.py) against a whole fake cluster (_ocfs2_flows).

A datastore is formatted only when the LUN reads on every node right before mkfs exactly as
the plan saw it; its files, unit and mount come next, the O_DIRECT and io_uring probe, and
the Proxmox VE storage last, then the database row. A failure after mkfs takes back the
files, the unit, the mount and the storage and names the LUN that now carries a filesystem;
the unit goes off before the unmount, so the retry timer cannot mount it again in between.
An import formats nothing and takes over only an OCFS2 of this domain whose slot map every
node read, under the name it is mounted with if it is, and a failed one leaves a datastore in
use as it was. A removal is refused while anything still uses the storage, disables it
first, unmounts without force (busy stops it and kills nothing), and deletes the storage
before the row; one that ends in between says so, and a second removal finishes it.
Mounting the missing nodes starts units and mounts, nothing else; updating the node scripts
reports the nodes it could not reach.

MK Nov 2026
"""
import re

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, PLAIN, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.core import ocfs2_files as F, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_state

NEW = {'wwid': N.FREE, 'storeid': 'ocfsnew', 'slots': 0, 'snapshot_mode': 'internal'}


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    # the datastore job alone: with online region changes on, a create also moves the regions,
    # which the region tests cover
    ocfs2_state.save_switch('ocfs2_online_regions', False)
    return e


def _storage(env, sid):
    return next((e for e in env.pve.data['/storage'] if e.get('storage') == sid), None)


def _gone(env, sid='ocfsnew'):
    for n, node in env.c.nodes.items():
        assert F.datastore_conf_path(sid) not in node.files and sid not in node.fstab, n
        assert sid not in node.mounts, n
        assert node.units.get(f'pegaprox-ocfs2@{sid}.service', ['disabled'])[0] != 'enabled', n
    assert _storage(env, sid) is None
    assert sid not in {s['storeid'] for s in ocfs2_state.list_domains(CID)[0]['datastores']}


# --- create ---------------------------------------------------------------------------------

def test_a_new_datastore_is_formatted_mounted_probed_and_its_storage_comes_last(env):
    row = run_job(env, 'datastore-create', NEW)
    assert row['state'] == 'done', row
    mkfs = env.c.called('mkfs')
    assert [(c[0], c[2]['KIND'], c[2]['WWID'], c[2]['LABEL'], c[2]['SLOTS']) for c in mkfs] == \
        [('node1', 'data', N.FREE, 'ocfsnew', '11')]
    uuid = env.c.formatted[N.FREE]['uuid']
    # a new datastore gets write barriers
    line = F.fstab_line('ocfsnew', N.FREE, 4096, barrier=True)
    for n, node in env.c.nodes.items():
        assert node.mounts.get('ocfsnew') == N.FREE and node.fstab['ocfsnew'] == line
        assert f'UUID={uuid}' in node.files[F.datastore_conf_path('ocfsnew')]
        assert node.units['pegaprox-ocfs2@ocfsnew.service'][0] == 'enabled'
    assert _storage(env, 'ocfsnew') == {'storage': 'ocfsnew', 'type': 'dir', 'path': '/mnt/pve/ocfsnew',
                                        'content': 'images', 'is_mountpoint': 'yes', 'shared': 1,
                                        'preallocation': 'metadata', 'format': 'qcow2', 'nodes': 'node1,node2,node3'}
    calls = [c[1] for c in env.c.calls]
    storage_at = calls.index('POST /storage')
    assert max(i for i, c in enumerate(calls) if c in ('mount:ocfsnew', 'probe')) < storage_at
    ds = [s for s in ocfs2_state.list_domains(CID)[0]['datastores'] if s['storeid'] == 'ocfsnew'][0]
    assert (ds['wwid'], ds['fs_uuid'], ds['slots'], ds['localalloc_mb'], ds['snapshot_mode'], ds['cluster_size']) == \
        (N.FREE, uuid, 11, 4096, 'internal', 1048576)
    probe = [s for s in row['steps'] if s['step'] == 'probe' and s['state'] == 'warning']
    assert probe and 'EIO' in probe[0]['message']


def test_a_volume_chain_datastore_says_so_to_proxmox(env, monkeypatch):
    env.c.pve.update({n: '9.3.1' for n in ('node1', 'node2', 'node3')})
    row = run_job(env, 'datastore-create', dict(NEW, snapshot_mode='volume-chain'))
    assert row['state'] == 'done', row
    assert _storage(env, 'ocfsnew')['snapshot-as-volume-chain'] == 1


def test_volume_chains_need_proxmox_9_on_every_node(env):
    env.c.pve['node3'] = '8.4.14'
    p = plan(env, 'datastore-create', dict(NEW, snapshot_mode='volume-chain')).public()
    assert 'volume_chain_needs_pve9' in {r['code'] for r in p['refusals']}
    assert plan(env, 'datastore-create', NEW).public()['ok']


def test_the_plan_tells_slots_sizes_and_the_local_alloc_window(env):
    p = plan(env, 'datastore-create', dict(NEW, slots=12)).public()
    f = p['facts']
    assert (f['slots'], f['size_bytes'], f['localalloc_mb'], f['snapshot_mode']) == (12, 100 * N.GIB, 4096, 'internal')
    assert f['journal_bytes'] == 12 * 128 * 1024 ** 2 and f['localalloc_cost_bytes'] == 3 * 4096 * 1024 ** 2
    assert f['min_size_bytes'] == 12 * 128 * 1024 ** 2 * 20 + 1024 ** 3
    assert p['confirm']['type_text'] == [N.FREE[-8:]]
    # fewer slots than the nodes the domain is planned for and 8 more are raised to that
    assert plan(env, 'datastore-create', dict(NEW, slots=1)).public()['facts']['slots'] == 11


@pytest.mark.parametrize('change,code', [
    ({'slots': 255}, 'lun_too_small'),
    ({'storeid': 'ocfsdata'}, 'storeid_taken'),
    ({'storeid': 'local'}, 'storeid_taken'),
    ({'wwid': N.DATA}, 'lun_used_elsewhere'),
    ({'wwid': N.THICK}, 'lun_is_lvm_pv'),
    ({'wwid': N.HB[0]}, 'lun_used_elsewhere'),
])
def test_a_datastore_plan_refuses_without_an_override(env, change, code):
    p = plan(env, 'datastore-create', dict(NEW, **change)).public()
    assert p['ok'] is False and code in {r['code'] for r in p['refusals']}, p['refusals']


def test_a_domain_that_does_not_heartbeat_gets_no_datastore(env):
    env.c.nodes['node2'].online = False
    p = plan(env, 'datastore-create', NEW).public()
    assert p['ok'] is False and 'o2cb_not_running' in {r['code'] for r in p['refusals']}


def test_a_lun_that_changed_since_the_plan_is_not_formatted(env):
    def change(_p):
        env.c.deep_over[('node2', N.FREE)] = {'pr': {'state': 'ok', 'keys': ['0x1'], 'reservation': None}}
    row = run_job(env, 'datastore-create', NEW, before=change)
    assert row['state'] == 'failed' and env.c.called('mkfs') == []
    assert 'refused now' in row['error'] or 'otherwise than in the plan' in row['error']
    _gone(env)


def test_a_lun_that_reads_otherwise_without_a_refusal_is_not_formatted_either(env):
    def change(_p):
        # no longer answers persistent reservation queries: a warning, no refusal, but not
        # what the admin agreed to
        env.c.deep_over[('node3', N.FREE)] = {'pr': {'state': 'unsupported', 'keys': None, 'reservation': None}}
    row = run_job(env, 'datastore-create', NEW, before=change)
    assert row['state'] == 'failed' and env.c.called('mkfs') == []
    assert 'otherwise than in the plan' in row['error'] and 'node3' in row['error']


def test_a_warning_the_plan_had_already_does_not_stop_the_check_before_mkfs(env):
    env.c.deep_over[('node3', N.FREE)] = {'pr': {'state': 'unsupported', 'keys': None, 'reservation': None}}
    row = run_job(env, 'datastore-create', NEW)
    assert row['state'] == 'done', row


def _fail_storage(env):
    env.pve.fail_writes.add(('POST', '/storage'))


def _fail_db(monkeypatch):
    def broken(*a, **kw):
        raise ocfs2_state.Ocfs2StateError('The database refused it')
    monkeypatch.setattr(ocfs2_state, 'insert_datastore', broken)


FAILS = [
    ('mkfs', {('node1', 'mkfs'): 'mkfs.ocfs2 ended with exit 1'}, False),
    ('superblock', {('node2', 'superblock'): 'debugfs.ocfs2 hung'}, True),
    ('files', {('node2', 'install'): ['no space left on device']}, True),
    ('mount', {('node3', 'mount:ocfsnew'): 'the unit failed'}, True),
    ('probe', {('node2', 'probe'): 'O_DIRECT failed'}, True),
    ('storage', _fail_storage, True),
    ('database', 'db', True),
]


@pytest.mark.parametrize('step,fail,made', FAILS, ids=[f[0] for f in FAILS])
def test_a_failure_after_mkfs_takes_back_all_but_the_filesystem_and_names_its_lun(env, monkeypatch, step, fail, made):
    if fail == 'db':
        _fail_db(monkeypatch)
    elif callable(fail):
        fail(env)
    else:
        env.c.fail.update(fail)
    row = run_job(env, 'datastore-create', NEW)
    assert row['state'] == 'failed', row
    assert [s for s in row['steps'] if s['state'] == 'failed'][0]['step'] == step, row['steps']
    assert not [s for s in row['steps'] if s['step'] == 'rollback' and s['state'] == 'failed'], row['steps']
    _gone(env)
    assert (N.FREE in env.c.formatted) is made
    if step == 'mkfs':
        # mkfs ran and failed: what is on the LUN is not known, and the error says so
        assert 'mkfs.ocfs2 ended with exit 1' in row['error']
        assert N.FREE in row['error'] and 'may carry part of an OCFS2' in row['error']
        assert 'stays on the LUN' not in row['error']
    else:
        assert N.FREE in row['error'] and 'stays on the LUN' in row['error']
    # the other datastore is not touched
    assert all(node.mounts.get('ocfsdata') == N.DATA for node in env.c.nodes.values())


@pytest.mark.parametrize('step,fail', [('probe', {('node2', 'probe'): 'O_DIRECT failed'}),
                                       ('storage', _fail_storage)], ids=['probe', 'storage'])
def test_the_rollback_takes_the_unit_off_before_it_unmounts(env, step, fail):
    # the retry timer restarts an enabled datastore unit that has its conf and no mount:
    # unmounted first, the datastore would come straight back on a LUN nobody keeps
    env.c.retry_fires = True
    fail(env) if callable(fail) else env.c.fail.update(fail)
    row = run_job(env, 'datastore-create', NEW)
    assert row['state'] == 'failed', row
    assert [s for s in row['steps'] if s['state'] == 'failed'][0]['step'] == step
    _gone(env)
    calls = [c[:2] for c in env.c.calls]
    for n in env.c.nodes:
        off = calls.index((n, 'units:disable:pegaprox-ocfs2@ocfsnew.service'))
        assert off < calls.index((n, 'unmount:ocfsnew')), n


# --- import ---------------------------------------------------------------------------------

@pytest.fixture
def lost(db, monkeypatch):
    """The database lost the datastore; the nodes and Proxmox VE still have it."""
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain(datastore=False)
    ocfs2_state.save_switch('ocfs2_online_regions', False)
    return e


IMPORT = {'wwid': N.DATA, 'storeid': 'ocfsdata', 'snapshot_mode': 'internal'}


def test_an_import_formats_nothing_and_takes_the_storage_over(lost):
    before = {n: dict(node.files) for n, node in lost.c.nodes.items()}
    row = run_job(lost, 'datastore-import', IMPORT)
    assert row['state'] == 'done', row
    assert lost.c.called('mkfs') == [] and not [w for w in lost.pve.writes if w[1] == '/storage']
    ds = ocfs2_state.list_domains(CID)[0]['datastores'][0]
    assert (ds['storeid'], ds['wwid'], ds['fs_uuid'], ds['slots']) == ('ocfsdata', N.DATA, N.DATA_UUID, 8)
    for n, node in lost.c.nodes.items():
        assert node.files == before[n] and node.mounts['ocfsdata'] == N.DATA


@pytest.mark.parametrize('fail', [{('node2', 'probe'): 'O_DIRECT hung'},
                                  {('node3', 'units:enable:pegaprox-ocfs2@ocfsdata.service'): 'refused'}],
                         ids=['probe', 'unit'])
def test_a_failed_import_of_a_datastore_in_use_leaves_it_as_it_was(lost, fail):
    before = {n: (dict(node.files), dict(node.fstab), list(node.units['pegaprox-ocfs2@ocfsdata.service']),
                  dict(node.mounts)) for n, node in lost.c.nodes.items()}
    lost.c.fail.update(fail)
    row = run_job(lost, 'datastore-import', IMPORT)
    assert row['state'] == 'failed', row
    assert not [s for s in row['steps'] if s['step'] == 'rollback' and s['state'] == 'failed'], row['steps']
    for n, node in lost.c.nodes.items():
        assert (node.files, node.fstab, node.units['pegaprox-ocfs2@ocfsdata.service'], node.mounts) == before[n], n
    assert not [c for c in lost.c.calls if c[1] in ('unmount:ocfsdata', 'units:disable:pegaprox-ocfs2@ocfsdata.service')
                or (c[1] == 'install' and re.search(r'^(remove|fstab-remove) ', c[2], re.M))]
    assert _storage(lost, 'ocfsdata') is not None


def test_a_failed_import_keeps_the_fstab_entry_of_a_datastore_in_use_as_it_was(lost):
    # an entry from another local alloc window: the import writes its own there only once the
    # datastore is kept (MK Dec 2026), so a failure before leaves this one, never none
    older = F.fstab_line('ocfsdata', N.DATA, 2048)
    for node in lost.c.nodes.values():
        node.install(F.manifest(fstab_set={'ocfsdata': older})[0])
    lost.c.fail[('node2', 'probe')] = 'O_DIRECT hung'
    row = run_job(lost, 'datastore-import', IMPORT)
    assert row['state'] == 'failed', row
    assert not any(c[1] == 'install' and 'fstab-set ocfsdata' in c[2] for c in lost.c.calls)
    for n, node in lost.c.nodes.items():
        assert node.fstab.get('ocfsdata') == older, n
        assert F.datastore_conf_path('ocfsdata') in node.files and node.mounts['ocfsdata'] == N.DATA, n
        assert node.units['pegaprox-ocfs2@ocfsdata.service'][0] == 'enabled', n


def test_a_failed_import_leaves_a_node_set_up_but_not_mounted_as_it_was(lost):
    # node3 has conf, fstab entry and unit, but its mount failed at boot
    node3 = lost.c.nodes['node3']
    del node3.mounts['ocfsdata']
    before = (dict(node3.files), dict(node3.fstab), list(node3.units['pegaprox-ocfs2@ocfsdata.service']))
    lost.c.fail[('node2', 'probe')] = 'O_DIRECT hung'
    row = run_job(lost, 'datastore-import', IMPORT)
    assert row['state'] == 'failed', row
    assert (node3.files, node3.fstab, node3.units['pegaprox-ocfs2@ocfsdata.service']) == before
    # mounted by the job, so unmounted again
    assert ('node3', 'mount:ocfsdata') in [c[:2] for c in lost.c.calls] and 'ocfsdata' not in node3.mounts


def test_a_failed_import_takes_back_what_it_set_up_on_a_node_that_had_none(lost):
    node3 = lost.c.nodes['node3']
    del node3.mounts['ocfsdata']
    node3.install(F.manifest(removals=[F.datastore_conf_path('ocfsdata')], fstab_remove=['ocfsdata'])[0])
    node3.units['pegaprox-ocfs2@ocfsdata.service'] = ['disabled', 'inactive']
    lost.c.fail[('node2', 'probe')] = 'O_DIRECT hung'
    row = run_job(lost, 'datastore-import', IMPORT)
    assert row['state'] == 'failed', row
    assert F.datastore_conf_path('ocfsdata') not in node3.files and 'ocfsdata' not in node3.fstab
    assert 'ocfsdata' not in node3.mounts and node3.units['pegaprox-ocfs2@ocfsdata.service'][0] == 'disabled'
    for n in ('node1', 'node2'):
        node = lost.c.nodes[n]
        assert node.mounts['ocfsdata'] == N.DATA and 'ocfsdata' in node.fstab, n
        assert node.units['pegaprox-ocfs2@ocfsdata.service'][0] == 'enabled', n


def test_an_ocfs2_in_use_is_not_taken_over_under_a_second_name(lost):
    p = plan(lost, 'datastore-import', dict(IMPORT, storeid='alias2')).public()
    assert p['ok'] is False
    codes = {r['code'] for r in p['refusals']}
    assert {'import_mounted_elsewhere', 'import_set_up_elsewhere'} <= codes
    assert {r['node'] for r in p['refusals'] if r['code'] == 'import_mounted_elsewhere'} == set(N.NODES)
    # unmounted everywhere, its conf still names it: the next boot would mount it twice
    for node in lost.c.nodes.values():
        node.mounts.clear()
    p = plan(lost, 'datastore-import', dict(IMPORT, storeid='alias2')).public()
    assert {r['code'] for r in p['refusals']} >= {'import_set_up_elsewhere'}
    assert 'import_mounted_elsewhere' not in {r['code'] for r in p['refusals']}
    assert plan(lost, 'datastore-import', IMPORT).ok


def test_a_mount_list_the_probe_had_to_cut_does_not_tell_where_else_it_is_mounted(lost):
    real = lost.c.nodes['node2'].bodies

    def cut(full):
        text = real(full)
        assert text.count('\n|mounts 1\n') == 1
        return text.replace('\n|mounts 1\n', '\n|more\n|mounts 2\n')
    lost.c.nodes['node2'].bodies = cut
    p = plan(lost, 'datastore-import', IMPORT).public()
    assert [(r['code'], r['node']) for r in p['refusals']] == [('import_mounts_unreadable', 'node2')]


def _swap(text):
    assert text.count('|done\n~~e blockdev') == 1
    return text.replace('|done\n~~e blockdev', f'|swap /dev/{N.dm_of(2, N.DATA)}\n|done\n~~e blockdev')


@pytest.mark.parametrize('how,code', [('swap', 'import_lun_is_swap'), ('mounts unread', 'import_mounts_unreadable')])
def test_an_import_refuses_a_node_whose_use_of_the_lun_it_cannot_tell(lost, how, code):
    node2 = lost.c.nodes['node2']
    if how == 'swap':
        real = node2.bodies
        node2.bodies = lambda full: _swap(real(full))
    else:
        node2.section_rc['mounts'] = 1
    p = plan(lost, 'datastore-import', IMPORT).public()
    assert (code, 'node2') in [(r['code'], r['node']) for r in p['refusals']], p['refusals']


def test_another_ocfs2_at_the_mountpoint_refuses_a_new_datastore(env):
    # the mount step would read it as mounted already: probe and storage would land on it
    env.c.nodes['node2'].mounts['ocfsnew'] = N.DATA
    p = plan(env, 'datastore-create', NEW).public()
    assert [(r['code'], r['node']) for r in p['refusals'] if r['code'] == 'mountpoint_in_use'] == \
        [('mountpoint_in_use', 'node2')]


def test_a_mountpoint_that_cannot_be_read_refuses_a_new_datastore(env):
    env.c.nodes['node2'].section_rc['mounts'] = 1
    p = plan(env, 'datastore-create', NEW).public()
    assert ('mountpoint_unreadable', 'node2') in [(r['code'], r['node']) for r in p['refusals']]


def test_another_ocfs2_at_the_mountpoint_refuses_an_import(lost):
    lost.c.formatted[N.FREE] = {'uuid': 'E' * 32, 'label': 'other', 'cluster': N.CLUSTER, 'kind': 'data', 'slots': 8}
    lost.c.nodes['node2'].mounts['ocfsdata'] = N.FREE
    p = plan(lost, 'datastore-import', IMPORT).public()
    assert ('mountpoint_in_use', 'node2') in [(r['code'], r['node']) for r in p['refusals']]


def test_an_import_onto_a_new_storage_creates_it(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=PLAIN)
    db_domain(datastore=False)
    ocfs2_state.save_switch('ocfs2_online_regions', False)
    row = run_job(e, 'datastore-import', IMPORT)
    assert row['state'] == 'done', row
    assert _storage(e, 'ocfsdata')['path'] == '/mnt/pve/ocfsdata'


def test_a_foreign_cluster_name_stays_refused(lost):
    lost.c.formatted[N.FREE] = {'uuid': 'E' * 32, 'label': 'other', 'cluster': 'ppforeign0001', 'kind': 'data',
                                'slots': 8}
    p = plan(lost, 'datastore-import', {'wwid': N.FREE, 'storeid': 'other', 'snapshot_mode': 'internal'}).public()
    assert 'import_foreign_cluster' in {r['code'] for r in p['refusals']}


def test_an_ocfs2_mounted_outside_the_domain_is_refused(lost):
    lost.c.mounted_elsewhere[N.DATA] = ['node9']
    p = plan(lost, 'datastore-import', IMPORT).public()
    assert 'import_mounted_outside' in {r['code'] for r in p['refusals']}


def test_a_slot_map_no_node_could_read_does_not_pass_for_mounted_nowhere(lost):
    # node9 holds it outside the domain, and mounted.ocfs2 -f gives no answer on any domain node
    lost.c.mounted_elsewhere[N.DATA] = ['node9']
    lost.c.slotmap_unread.update(N.NODES)
    p = plan(lost, 'datastore-import', IMPORT).public()
    assert [(r['code'], r['node']) for r in p['refusals']] == [('import_mounts_unreadable', n) for n in sorted(N.NODES)]


def test_a_slot_map_that_goes_unread_after_the_plan_stops_the_import_before_it_writes(lost):
    # mounted nowhere when the plan read it; the job's read of the slot map gets no answer on node2
    for node in lost.c.nodes.values():
        node.mounts.clear()
    before = {n: (dict(node.files), dict(node.fstab)) for n, node in lost.c.nodes.items()}
    row = run_job(lost, 'datastore-import', IMPORT, before=lambda _p: lost.c.slotmap_unread.add('node2'))
    assert row['state'] == 'failed' and 'otherwise than in the plan on node2' in row['error'], row
    assert {n: (dict(node.files), dict(node.fstab)) for n, node in lost.c.nodes.items()} == before
    assert not [c for c in lost.c.calls if c[1].startswith(('install', 'units:', 'mount:'))] and lost.pve.writes == []
    assert ocfs2_state.list_domains(CID)[0]['datastores'] == []


def test_a_datastore_the_database_has_is_not_imported_again(env):
    p = plan(env, 'datastore-import', IMPORT).public()
    codes = {r['code'] for r in p['refusals']}
    assert {'storeid_taken', 'lun_used_elsewhere', 'import_uuid_known'} <= codes


def test_an_adopted_storage_keeps_its_snapshot_mode(lost):
    p = plan(lost, 'datastore-import', dict(IMPORT, snapshot_mode='volume-chain')).public()
    assert 'snapshot_mode_fixed' in {r['code'] for r in p['refusals']}


def test_too_few_slots_for_the_domain_are_refused(lost):
    lost.c.formatted[N.DATA]['slots'] = 2
    p = plan(lost, 'datastore-import', IMPORT).public()
    assert 'import_slots' in {r['code'] for r in p['refusals']}


# --- remove ---------------------------------------------------------------------------------

def test_a_removal_disables_unmounts_removes_files_and_deletes_the_storage_before_the_row(env):
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'done', row
    _gone(env, 'ocfsdata')
    calls = [c[1] for c in env.c.calls]
    disable, delete = calls.index('PUT /storage/ocfsdata'), calls.index('DELETE /storage/ocfsdata')
    unmounts = [i for i, c in enumerate(calls) if c == 'unmount:ocfsdata']
    unit_off = [i for i, c in enumerate(calls) if c == 'units:disable:pegaprox-ocfs2@ocfsdata.service']
    assert disable < min(unit_off) and max(unit_off) < min(unmounts) and max(unmounts) < delete
    assert ocfs2_state.list_domains(CID)[0]['datastores'] == []
    assert N.DATA in row['steps'][-1]['message'] and N.DATA in env.c.formatted


def test_a_removal_that_ends_after_the_storage_went_says_so_and_a_second_one_finishes_it(env, monkeypatch):
    real = ocfs2_state.delete_datastore
    locked = ['database is locked']

    def delete(*a, **kw):
        if locked:
            raise ocfs2_state.Ocfs2StateError(locked.pop())
        return real(*a, **kw)
    monkeypatch.setattr(ocfs2_state, 'delete_datastore', delete)
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed' and 'the storage ocfsdata is deleted' in row['error'], row
    assert 'nothing changed' not in row['error'] and _storage(env, 'ocfsdata') is None
    assert [s['storeid'] for s in ocfs2_state.list_domains(CID)[0]['datastores']] == ['ocfsdata']
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'done', row
    _gone(env, 'ocfsdata')


def test_a_removal_switched_off_once_the_storage_went_keeps_the_row(env):
    def off(method, path):
        if (method, path) == ('DELETE', '/storage/ocfsdata'):
            ocfs2_state.save_switch('ocfs2_enabled', False)
    env.pve.before_write = off
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed' and row['error'].startswith(J.SWITCHED_OFF), row
    assert [s['step'] for s in row['steps'] if s['state'] == 'failed'] == ['database']
    assert [s['storeid'] for s in ocfs2_state.list_domains(CID)[0]['datastores']] == ['ocfsdata']


def _guest(env, vmid, cfg, snaps=None):
    env.pve.data['/cluster/resources?type=vm'] = [{'vmid': vmid, 'node': 'node2', 'type': 'qemu', 'name': 'g'}]
    env.pve.data[f'/nodes/node2/qemu/{vmid}/config'] = cfg
    env.pve.data[f'/nodes/node2/qemu/{vmid}/snapshot'] = [{'name': s} for s in (snaps or {})] + [{'name': 'current'}]
    for s, scfg in (snaps or {}).items():
        env.pve.data[f'/nodes/node2/qemu/{vmid}/config?snapshot={s}'] = scfg


@pytest.mark.parametrize('cfg,snaps', [
    ({'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,aio=native'}, None),
    ({'scsi0': 'local-lvm:vm-101-disk-0', 'unused0': 'ocfsdata:101/vm-101-disk-1.qcow2'}, None),
    ({'scsi0': 'local-lvm:vm-101-disk-0'}, {'before': {'scsi1': 'ocfsdata:101/vm-101-disk-2.qcow2'}}),
], ids=['disk', 'unused', 'snapshot'])
def test_a_disk_a_guest_still_names_blocks_the_removal(env, cfg, snaps):
    _guest(env, 101, cfg, snaps)
    p = plan(env, 'datastore-delete', {'storeid': 'ocfsdata'}).public()
    assert 'guest_uses_storage' in {r['code'] for r in p['refusals']}


def test_a_backup_job_and_an_ha_resource_block_the_removal(env):
    _guest(env, 101, {'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2'})
    env.pve.data['/cluster/backup'] = [{'id': 'backup-1', 'storage': 'ocfsdata'}]
    env.pve.data['/cluster/ha/resources'] = [{'sid': 'vm:101'}]
    codes = {r['code'] for r in plan(env, 'datastore-delete', {'storeid': 'ocfsdata'}).public()['refusals']}
    assert {'backup_job_uses_storage', 'ha_resource_uses_storage', 'guest_uses_storage'} <= codes


def test_volumes_left_on_the_storage_or_a_storage_inside_it_block_the_removal(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=N.STORAGES)
    db_domain()
    e.pve.data['/nodes/node1/storage/ocfsdata/content'] = [{'volid': 'ocfsdata:999/vm-999-disk-0.qcow2',
                                                            'content': 'images', 'vmid': 999}]
    codes = {r['code'] for r in plan(e, 'datastore-delete', {'storeid': 'ocfsdata'}).public()['refusals']}
    assert {'storage_inside', 'storage_has_volumes'} <= codes


def test_guests_that_cannot_be_read_block_the_removal(env):
    env.pve.data['/cluster/resources?type=vm'] = [{'vmid': 101, 'node': 'node2', 'type': 'qemu'}]
    codes = {r['code'] for r in plan(env, 'datastore-delete', {'storeid': 'ocfsdata'}).public()['refusals']}
    assert 'refs_unreadable' in codes
    env.pve.fail.add('/cluster/backup')
    del env.pve.data['/cluster/resources?type=vm']
    codes = {r['code'] for r in plan(env, 'datastore-delete', {'storeid': 'ocfsdata'}).public()['refusals']}
    assert 'refs_unreadable' in codes


def test_a_busy_mount_stops_the_removal_kills_nothing_and_puts_the_datastore_back(env):
    env.c.nodes['node2'].busy.add('ocfsdata')
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed' and 'kvm (4711, root)' in row['error'] and 'Nothing was killed' in row['error']
    assert not [s for s in row['steps'] if s['step'] == 'rollback' and s['state'] == 'failed'], row['steps']
    for n, node in env.c.nodes.items():
        assert node.mounts.get('ocfsdata') == N.DATA, n
        assert node.units['pegaprox-ocfs2@ocfsdata.service'][0] == 'enabled'
        assert F.datastore_conf_path('ocfsdata') in node.files
    assert 'disable' not in _storage(env, 'ocfsdata')
    assert ocfs2_state.list_domains(CID)[0]['datastores']


def test_a_storage_delete_that_fails_brings_mounts_files_and_storage_back(env):
    env.pve.fail_writes.add(('DELETE', '/storage/ocfsdata'))
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed'
    for node in env.c.nodes.values():
        assert node.mounts.get('ocfsdata') == N.DATA and node.fstab.get('ocfsdata')
    assert 'disable' not in _storage(env, 'ocfsdata')


# --- mount the missing, update the scripts, options ----------------------------------------

@pytest.mark.parametrize('o2cb', ['active', 'inactive'])
def test_mount_missing_starts_units_and_mounts_where_it_is_missing_only(env, o2cb):
    # active: taken offline by hand (o2cb.init offline), which leaves o2cb.service active, so
    # a plain start would do nothing; inactive: stopped through systemd
    n2 = env.c.nodes['node2']
    del n2.mounts['ocfsdata']
    n2.online = False
    n2.units['o2cb.service'][1] = o2cb
    p = plan(env, 'datastore-mount', {'storeid': 'ocfsdata'}).public()
    assert p['facts']['nodes'] == ['node2'] and p['confirm']['password'] is False
    row = run_job(env, 'datastore-mount', {'storeid': 'ocfsdata'})
    assert row['state'] == 'done', row
    assert n2.mounts['ocfsdata'] == N.DATA and n2.online
    touched = {c[0] for c in env.c.calls if c[1].startswith(('units:', 'mount:', 'install', 'mkfs')) or c[1] == 'probe'}
    assert touched == {'node2'}
    assert not env.c.called('mkfs') and not env.c.called('install') and not env.c.called('probe')
    assert env.pve.writes == []


def test_mount_missing_leaves_a_node_with_another_cluster_conf_alone(env):
    n2 = env.c.nodes['node2']
    del n2.mounts['ocfsdata']
    n2.files[F.CLUSTER_CONF] += '\n'
    p = plan(env, 'datastore-mount', {'storeid': 'ocfsdata'}).public()
    assert 'cluster_conf_differs' in {r['code'] for r in p['refusals']}


def test_mount_missing_does_not_mount_where_configfs_differs(env):
    n2 = env.c.nodes['node2']
    del n2.mounts['ocfsdata']
    n2.online = False
    n2.configfs_text = lambda: 'cluster other\n'
    row = run_job(env, 'datastore-mount', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed' and 'ocfsdata' not in n2.mounts


def test_new_node_scripts_go_where_a_node_answers_and_the_rest_stays_drift(env):
    env.c.fail[('node3', 'login')] = 'refused'
    for node in env.c.nodes.values():
        node.files[F.BUNDLE_CONF] = node.files[F.BUNDLE_CONF].replace('VERSION=', 'VERSION=0')
    p = plan(env, 'scripts-update', {}).public()
    assert p['ok'] and 'node_unreadable' in {w['code'] for w in p['warnings']}
    row = run_job(env, 'scripts-update', {})
    assert row['state'] == 'partial' and 'node3' in row['error']
    shipped = F.bundle_files()
    for n in ('node1', 'node2'):
        assert env.c.nodes[n].files[F.BUNDLE_CONF] == shipped[F.BUNDLE_CONF].decode()
    assert not env.c.called('mount') and not env.c.called('unmount')


def test_the_ha_maintenance_option_rewrites_domain_conf_on_every_node(env):
    from pegaprox.core import ocfs2_jobs as J
    d = ocfs2_state.list_domains(CID)[0]
    run = J.Run(CID, 'domain-options', domain=d['name'], user='root')
    run.start()
    FL.run_domain_options(run, d, False)
    assert run.row()['state'] == 'done'
    for node in env.c.nodes.values():
        assert 'HA_MAINTENANCE=0' in node.files[F.DOMAIN_CONF]
    assert ocfs2_state.list_domains(CID)[0]['ha_maintenance'] is False


def test_a_storage_that_reads_back_otherwise_is_taken_back(env):
    real = env.pve._write

    def lossy(method, url, data=None, **kw):
        if method == 'POST' and url.endswith('/storage'):
            data = {k: v for k, v in data.items() if k != 'is_mountpoint'}
        return real(method, url, data=data, **kw)
    env.pve._write = lossy
    row = run_job(env, 'datastore-create', NEW)
    assert row['state'] == 'failed' and 'is_mountpoint' in row['error']
    _gone(env)


def test_another_cluster_whose_storages_went_unreadable_since_the_plan_stops_mkfs(env):
    from _ocfs2_pve import Pve
    from pegaprox.globals import cluster_managers

    def other(_p):
        cluster_managers['cluster_2'] = Pve().manager('cluster_2', connected=False)
    try:
        row = run_job(env, 'datastore-create', NEW, before=other)
    finally:
        cluster_managers.pop('cluster_2', None)
    assert row['state'] == 'failed' and env.c.called('mkfs') == [] and 'refused now' in row['error']


def test_a_node_whose_configfs_cannot_be_read_gets_no_datastore(env):
    env.c.nodes['node2'].section_rc['configfs'] = 1
    p = plan(env, 'datastore-create', NEW).public()
    assert 'node_unreadable' in {r['code'] for r in p['refusals']}


def test_a_cluster_without_a_domain_gets_no_datastore(db, monkeypatch):
    e = make_env(monkeypatch, Cluster())
    p = plan(e, 'datastore-create', NEW).public()
    assert {r['code'] for r in p['refusals']} == {'no_domain'}


def test_a_storage_inside_the_new_mountpoint_refuses_its_id(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True),
                 storages=WITH_DATASTORE + [{'storage': 'odd', 'type': 'dir', 'path': '/mnt/pve/ocfsnew/odd',
                                             'content': 'iso'}])
    db_domain()
    p = plan(e, 'datastore-create', NEW).public()
    assert 'mountpoint_taken' in {r['code'] for r in p['refusals']}


@pytest.mark.parametrize('features,refused', [('sparse refcount', True), ('sparse refcount unwritten', False),
                                              ('', False)])
def test_an_ocfs2_without_unwritten_extents_is_not_taken_over(lost, features, refused):
    # the direct I/O of the guests needs them; features nobody told are left to the status
    lost.c.formatted[N.DATA]['features'] = features
    p = plan(lost, 'datastore-import', IMPORT).public()
    said = [r['message'] for r in p['refusals'] if r['code'] == 'import_needs_unwritten']
    assert bool(said) is refused
    if refused:
        assert 'tunefs.ocfs2 --fs-features=unwritten' in said[0]


def test_a_datastore_without_unwritten_extents_is_named_in_the_status():
    from pegaprox.core import ocfs2_datapath as DP
    dom = {'datastores': [{'storeid': 'old', 'uuid': 'A' * 32, 'fs_features': 'sparse refcount'},
                          {'storeid': 'new', 'uuid': 'B' * 32, 'fs_features': 'sparse refcount unwritten'}]}
    items, view = DP.refcount_items(dom, {})
    assert [(i['code'], i['severity'], i['storage']) for i in items] == [('datastore_no_unwritten', 'warning', 'old')]
    assert view['old']['unwritten'] is False and view['new']['unwritten'] is True
    from pegaprox.background import ocfs2_health as H
    assert 'datastore_no_unwritten' in H.titles()


def test_an_ocfs2_for_local_heartbeat_is_not_taken_over(lost):
    lost.c.formatted[N.DATA]['global'] = False
    p = plan(lost, 'datastore-import', IMPORT).public()
    assert 'import_not_global' in {r['code'] for r in p['refusals']}
