"""Write barriers on the fstab line of a datastore (core/ocfs2_files.py, core/ocfs2_flows.py and the
node installer packaging/ocfs2/ocfs2-install).

OCFS2 mounts with barrier=0 unless told: no journal commit and no fsync of a guest then ends
in a cache flush of the LUN. The lab (18.12.2026) measured one flush per
fdatasync with barrier=1 and none with barrier=0, and a remount that re-reads the fstab
line: the option has to be on PegaProx's own line, or the next remount drops it.

  * a datastore with write barriers gets barrier=1 right after its local alloc window; one
    without keeps the line older versions wrote byte for byte, so an update of the node
    scripts rewrites nothing of a datastore from before
  * the manifest and the node installer take both lines and no other barrier option
  * a datastore PegaProx makes, takes over or formats with its domain gets them, and its
    plan says what they keep and cost as measured on the lab SAN; an import leaves a node
    that has it mounted as it is and says so, writes its fstab line there only once the
    datastore is kept, and asks for a new plan where a mount got them since the plan
  * rows from before have none and no acknowledgement of that

MK Dec 2026
"""
import os
import re
import subprocess

import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, PLAIN, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.core import ocfs2_files as F, ocfs2_flows as FL, ocfs2_state
from pegaprox.core.db import get_db

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD = ('/dev/disk/by-id/dm-uuid-mpath-{w} /mnt/pve/ocfsdata ocfs2 _netdev,noauto,noatime,nointr,errors=remount-ro,'
       'localalloc=4096,x-systemd.requires=o2cb.service,x-systemd.after=o2cb.service,'
       'x-systemd.before=pve-guests.service,x-systemd.before=pve-ha-lrm.service,X-fstrim.notrim 0 0')
NEW = {'wwid': N.FREE, 'storeid': 'ocfsnew', 'slots': 0, 'snapshot_mode': 'internal'}


# --- the line ---------------------------------------------------------------------------------

def test_barrier_1_goes_right_after_the_window_and_a_line_without_stays_as_it_was():
    assert F.fstab_line('ocfsdata', N.DATA, 4096) == OLD.format(w=N.DATA)
    on = F.fstab_line('ocfsdata', N.DATA, 4096, barrier=True)
    assert on == OLD.format(w=N.DATA).replace('localalloc=4096,', 'localalloc=4096,barrier=1,')
    assert F.datastore_files(N.CLUSTER, {'storeid': 'ocfsdata', 'wwid': N.DATA, 'fs_uuid': N.DATA_UUID,
                                         'size_bytes': N.GIB, 'localalloc_mb': 4096, 'write_barrier': True})[1] == on
    # a row from before has no such key and no barriers
    assert F.datastore_files(N.CLUSTER, {'storeid': 'ocfsdata', 'wwid': N.DATA, 'fs_uuid': N.DATA_UUID,
                                         'size_bytes': N.GIB, 'localalloc_mb': 4096})[1] == OLD.format(w=N.DATA)
    with pytest.raises(F.Ocfs2FilesError):
        F.fstab_line('ocfsdata', N.DATA, 4096, barrier=1)


@pytest.mark.parametrize('barrier', [False, True])
def test_the_manifest_takes_either_line(barrier):
    line = F.fstab_line('ocfsdata', N.DATA, 4096, barrier=barrier)
    text, keys = F.manifest(fstab_set={'ocfsdata': line})
    assert f'fstab-set ocfsdata {line}' in text and keys == ['fstab ocfsdata']


@pytest.mark.parametrize('opts', [
    'localalloc=4096,barrier=0,', 'localalloc=4096,barrier=1,barrier=1,', 'localalloc=4096,nobarrier,',
    'localalloc=4096,barrier=2,'])
def test_no_other_barrier_option_passes(opts):
    line = OLD.format(w=N.DATA).replace('localalloc=4096,', opts)
    with pytest.raises(F.Ocfs2FilesError):
        F.manifest(fstab_set={'ocfsdata': line})
    # nor one in another place than right after the window
    moved = F.fstab_line('ocfsdata', N.DATA, 4096, barrier=True).replace(',barrier=1', '').replace(
        'X-fstrim.notrim', 'X-fstrim.notrim,barrier=1')
    with pytest.raises(F.Ocfs2FilesError):
        F.manifest(fstab_set={'ocfsdata': moved})


def _installer_takes(options):
    """Whether the options pattern of the node installer, in bash, takes `options`."""
    with open(os.path.join(ROOT, 'packaging', 'ocfs2', 'ocfs2-install'), encoding='ascii') as fh:
        rx = next(ln for ln in fh.read().splitlines() if ln.startswith('OPTS_RX='))
    out = subprocess.run(['bash', '-c', rx + '\n[[ $1 =~ $OPTS_RX ]]', 'x', options], capture_output=True)
    return out.returncode == 0


def test_the_node_installer_takes_both_lines_and_nothing_else():
    def opts(line):
        return line.split(' ')[3]
    assert _installer_takes(opts(F.fstab_line('ocfsdata', N.DATA, 4096)))
    assert _installer_takes(opts(F.fstab_line('ocfsdata', N.DATA, 4096, barrier=True)))
    for bad in ('barrier=0', 'barrier=1,barrier=1', 'nobarrier'):
        assert not _installer_takes(opts(OLD.format(w=N.DATA)).replace('localalloc=4096', 'localalloc=4096,' + bad)), bad
    assert not _installer_takes(opts(OLD.format(w=N.DATA)) + ',barrier=1')


# --- the rows -------------------------------------------------------------------------------

def test_a_row_from_before_has_none_and_no_acknowledgement(db):
    db_domain()
    row = ocfs2_state.get_domain(N.CLUSTER, CID)['datastores'][0]
    assert (row['write_barrier'], row['barrier_ack']) == (False, False)
    cols = {r[1]: r[4] for r in get_db().conn.execute('PRAGMA table_info(ocfs2_datastores)').fetchall()}
    assert cols['write_barrier'] == '0' and cols['barrier_ack'] == '0'
    # the acknowledgement is of running without them
    with pytest.raises(ocfs2_state.Ocfs2StateError):
        ocfs2_state.update_datastore(CID, 'ocfsdata', write_barrier=True, barrier_ack=True)
    assert ocfs2_state.update_datastore(CID, 'ocfsdata', barrier_ack=True)
    assert ocfs2_state.get_domain(N.CLUSTER, CID)['datastores'][0]['barrier_ack'] is True


# --- the jobs that make a datastore --------------------------------------------------------------

@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    ocfs2_state.save_switch('ocfs2_online_regions', False)
    return e


def _store(sid):
    return next(s for s in ocfs2_state.get_domain(N.CLUSTER, CID)['datastores'] if s['storeid'] == sid)


def test_a_new_datastore_gets_them_on_every_node_and_in_its_row(env):
    p = plan(env, 'datastore-create', NEW)
    said = [i for i in p.items if i['code'] == 'write_barrier_planned']
    assert said and said[0]['severity'] == 'info' and said[0]['message'] == FL.BARRIER_TEXT
    assert p.facts['write_barrier'] is True
    assert 'with barrier=1' in next(s['text'] for s in p.steps if s['id'] == 'files')
    row = run_job(env, 'datastore-create', NEW)
    assert row['state'] == 'done', row
    line = F.fstab_line('ocfsnew', N.FREE, 4096, barrier=True)
    for n, node in env.c.nodes.items():
        assert node.fstab['ocfsnew'] == line, n
        assert node.barriers['ocfsnew'] is True, n
    assert (_store('ocfsnew')['write_barrier'], _store('ocfsnew')['barrier_ack']) == (True, False)
    # the datastore from before is untouched
    assert all(node.fstab['ocfsdata'] == OLD.format(w=N.DATA) for node in env.c.nodes.values())


def test_the_plan_says_what_they_keep_and_cost_as_the_lab_measured_it():
    text = FL.BARRIER_TEXT
    assert 'barrier=1' in text and 'power loss of the array' in text
    assert '18.12.2026' in text and 'lab SAN' in text
    assert '3460 against 1180' in text and '70 %' in text and '148 against 48 MB/s' in text
    assert 'never flushes pays nothing' in text and 'write through' in text
    # the figure names its workload and what was counted, and a disk that drops the flushes
    # of its guest keeps nothing of them
    assert '4 KiB writes into new space with an fdatasync after each came about 70 % fewer a second' in text
    assert 'not on a guest disk with cache=unsafe' in text
    assert 'Other arrays give other figures' in text
    assert 'power loss of the array' in FL.BARRIER_RISK and 'barrier=0' in FL.BARRIER_RISK


def test_an_update_of_the_node_scripts_writes_each_line_as_its_row_has_it(env):
    ocfs2_state.update_datastore(CID, 'ocfsdata', write_barrier=True)
    for node in env.c.nodes.values():
        node.files[F.BUNDLE_CONF] = node.files[F.BUNDLE_CONF].replace('VERSION=', 'VERSION=0')
    assert run_job(env, 'scripts-update', {})['state'] == 'done'
    for n, node in env.c.nodes.items():
        assert node.fstab['ocfsdata'] == F.fstab_line('ocfsdata', N.DATA, 4096, barrier=True), n


def test_an_update_leaves_a_datastore_from_before_byte_for_byte(env):
    for node in env.c.nodes.values():
        node.files[F.BUNDLE_CONF] = node.files[F.BUNDLE_CONF].replace('VERSION=', 'VERSION=0')
    assert run_job(env, 'scripts-update', {})['state'] == 'done'
    for n, node in env.c.nodes.items():
        assert node.fstab['ocfsdata'] == OLD.format(w=N.DATA), n
    sent = [c[2] for c in env.c.called('install') if 'fstab-set ocfsdata' in (c[2] or '')]
    assert sent and all('barrier' not in s for s in sent)


@pytest.fixture
def lost(db, monkeypatch):
    """The datastore on the nodes, mounted, its row gone from the database."""
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain(datastore=False)
    ocfs2_state.save_switch('ocfs2_online_regions', False)
    return e


IMPORT = {'wwid': N.DATA, 'storeid': 'ocfsdata', 'snapshot_mode': 'internal'}


def test_an_import_of_a_datastore_nobody_mounts_gets_them(lost):
    for node in lost.c.nodes.values():
        node.mounts.pop('ocfsdata')
    p = plan(lost, 'datastore-import', IMPORT)
    assert p.facts['write_barrier'] is True and [i for i in p.items if i['code'] == 'write_barrier_planned']
    row = run_job(lost, 'datastore-import', IMPORT)
    assert row['state'] == 'done', row
    for n, node in lost.c.nodes.items():
        assert node.fstab['ocfsdata'] == F.fstab_line('ocfsdata', N.DATA, 4096, barrier=True), n
    assert _store('ocfsdata')['write_barrier'] is True


def test_an_import_of_a_datastore_in_use_takes_them_over_as_its_mounts_run_them(lost):
    p = plan(lost, 'datastore-import', IMPORT)
    assert p.facts['write_barrier'] is False and not [i for i in p.items if i['code'] == 'write_barrier_planned']
    (note,) = [i for i in p.items if i['code'] == 'write_barrier_kept_off']
    assert note['severity'] == 'info' and 'node1, node2, node3' in note['message']
    assert 'Write barriers on' in note['message'] and 'changes no mount' in note['message']
    assert 'without barrier=1' in next(s['text'] for s in p.steps if s['id'] == 'files')
    row = run_job(lost, 'datastore-import', IMPORT)
    assert row['state'] == 'done', row
    # the line the nodes have, and no remount or unmount
    for n, node in lost.c.nodes.items():
        assert node.fstab['ocfsdata'] == OLD.format(w=N.DATA) and node.barriers['ocfsdata'] is False, n
    assert not lost.c.called('barrier') and not lost.c.called('unmount')
    assert (_store('ocfsdata')['write_barrier'], _store('ocfsdata')['barrier_ack']) == (False, False)


def test_one_mount_with_them_makes_them_on_and_names_the_mounts_without(lost):
    node1 = lost.c.nodes['node1']
    node1.install(F.manifest(fstab_set={'ocfsdata': F.fstab_line('ocfsdata', N.DATA, 4096, barrier=True)})[0])
    node1.barriers['ocfsdata'] = True
    p = plan(lost, 'datastore-import', IMPORT)
    assert p.facts['write_barrier'] is True
    (note,) = [i for i in p.items if i['code'] == 'write_barrier_after_import']
    assert 'node2, node3' in note['message'] and 'node1' not in note['message']
    row = run_job(lost, 'datastore-import', IMPORT)
    assert row['state'] == 'done', row
    for n, node in lost.c.nodes.items():
        assert node.fstab['ocfsdata'] == F.fstab_line('ocfsdata', N.DATA, 4096, barrier=True), n
    # mounted before, mounted the same way after
    assert [lost.c.nodes[n].barriers['ocfsdata'] for n in ('node1', 'node2', 'node3')] == [True, False, False]
    assert not lost.c.called('barrier') and not lost.c.called('unmount')


def test_a_failed_import_leaves_the_line_of_each_node_that_had_it_mounted(lost):
    # MK Dec 2026 - one mount with them makes them on, so the nodes without would get a line with
    # barrier=1. The rollback leaves a node in use alone, so that line comes only once the
    # datastore is kept
    with_them = F.fstab_line('ocfsdata', N.DATA, 4096, barrier=True)
    node1 = lost.c.nodes['node1']
    node1.install(F.manifest(fstab_set={'ocfsdata': with_them})[0])
    node1.barriers['ocfsdata'] = True
    lost.c.fail[('node3', 'probe')] = 'O_DIRECT write failed'
    row = run_job(lost, 'datastore-import', IMPORT)
    assert row['state'] == 'failed', row
    assert node1.fstab['ocfsdata'] == with_them
    for n in ('node2', 'node3'):
        assert lost.c.nodes[n].fstab['ocfsdata'] == OLD.format(w=N.DATA), n
    assert [lost.c.nodes[n].barriers['ocfsdata'] for n in ('node1', 'node2', 'node3')] == [True, False, False]
    assert all('ocfsdata' in node.mounts for node in lost.c.nodes.values())
    assert not lost.c.called('unmount') and not lost.c.called('barrier')
    assert not [s for s in ocfs2_state.get_domain(N.CLUSTER, CID)['datastores'] if s['storeid'] == 'ocfsdata']
    # the same import that goes through writes them there once the datastore is kept
    lost.c.fail.clear()
    row = run_job(lost, 'datastore-import', IMPORT)
    assert row['state'] == 'done', row
    assert all(node.fstab['ocfsdata'] == with_them for node in lost.c.nodes.values())
    names = [s['step'] for s in row['steps']]
    assert names.index('fstab') > names.index('database')


def test_a_line_a_node_in_use_does_not_take_after_the_import_is_named(lost):
    node1, node2 = lost.c.nodes['node1'], lost.c.nodes['node2']
    node1.install(F.manifest(fstab_set={'ocfsdata': F.fstab_line('ocfsdata', N.DATA, 4096, barrier=True)})[0])
    node1.barriers['ocfsdata'] = True
    real = node2.install

    def no_line(text):
        if 'fstab-set ocfsdata ' in text:
            return 1, '~~pp-ocfs2-install 1\nfailed disk full\n~~end pp-ocfs2-install failed 0\n', ''
        return real(text)
    node2.install = no_line
    row = run_job(lost, 'datastore-import', IMPORT)
    assert row['state'] == 'partial', row
    assert 'the fstab line of ocfsdata may still be the one from before on node2 (failed: disk full)' in row['error']
    assert 'Update node scripts writes it' in row['error']
    assert _store('ocfsdata')['write_barrier'] is True
    assert node2.fstab['ocfsdata'] == OLD.format(w=N.DATA)
    assert lost.c.nodes['node3'].fstab['ocfsdata'] == F.fstab_line('ocfsdata', N.DATA, 4096, barrier=True)


def test_a_mount_that_got_them_after_the_plan_makes_the_import_ask_for_a_new_one(lost):
    # MK Dec 2026 - the plan found no mount with them and writes a line without: a mount
    # remounted with them since would lose them at its next mount
    def remounted(p):
        assert p.facts['write_barrier'] is False
        lost.c.nodes['node2'].barriers['ocfsdata'] = True
    row = run_job(lost, 'datastore-import', IMPORT, before=remounted)
    assert row['state'] == 'failed', row
    assert 'runs with write barriers on node2 now' in row['error'] and 'make a new plan' in row['error']
    for n, node in lost.c.nodes.items():
        assert node.fstab['ocfsdata'] == OLD.format(w=N.DATA) and 'ocfsdata' in node.mounts, n
    assert lost.c.nodes['node2'].barriers['ocfsdata'] is True and not lost.c.called('unmount')
    assert not [s for s in ocfs2_state.get_domain(N.CLUSTER, CID)['datastores'] if s['storeid'] == 'ocfsdata']


def test_the_first_datastore_of_a_new_domain_gets_them(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(), storages=PLAIN)
    params = FR.create_params(hb=list(N.HB), arrays=['array-a', 'array-b', 'array-c'])
    p = plan(e, 'domain-create', params)
    assert [i for i in p.items if i['code'] == 'write_barrier_planned'] and p.facts['write_barrier'] is True
    row = run_job(e, 'domain-create', params)
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    (ds,) = d['datastores']
    assert ds['write_barrier'] is True
    for n, node in e.c.nodes.items():
        assert node.fstab[ds['storeid']] == F.fstab_line(ds['storeid'], ds['wwid'], ds['localalloc_mb'],
                                                         barrier=True), n
        assert node.barriers[ds['storeid']] is True, n


def test_the_lines_of_the_guide_are_the_ones_rendered():
    with open(os.path.join(ROOT, 'docs', 'ocfs2.md'), encoding='utf-8') as fh:
        guide = fh.read()
    shown = re.findall(r'^/dev/disk/by-id/dm-uuid-mpath-<wwid> /mnt/pve/<storeid> ocfs2 (\S+) 0 0$', guide, re.M)
    want = {F.fstab_options(4096, b).replace('localalloc=4096', 'localalloc=<mb>') for b in (False, True)}
    assert set(shown) == want
