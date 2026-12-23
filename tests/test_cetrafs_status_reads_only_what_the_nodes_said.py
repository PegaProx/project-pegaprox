"""The cetrafs status (core/cetrafs.py): what the read-only node script prints, how strictly it
is read, and the items that come of it.

A key the script did not print is unknown, never fine: a missing module line must not read as
"the module is there", and a cut answer must not read as a node with fewer mounts than it has.
The kernel range is 7.0 to 7.3, as DKMS builds it; what a node boots next comes from the OCFS2
probe's own reader. A datastore of PegaProx is a directory storage whose id and path the conf
of a node names; a storage of the upstream plugin type is reported and nothing more. A node
nobody could read says nothing worse than unknown.

MK Dec 2026
"""
import os
import shutil
import subprocess
import time

import pytest

from pegaprox.core import cetrafs, ocfs2_probe
from _cetrafs_fakes import DEV, KERNEL, MODVER, PLUGIN_STORAGE, SHIP, SID, STORAGE, UUID, answer, conf_line, facts

__all__ = ['KERNEL', 'answer']

NODES = {'n1': True, 'n2': True}


def codes(res):
    return sorted((i['code'], i['node']) for i in res['items'])


def items(res, code):
    return [i for i in res['items'] if i['code'] == code]


def both(**over):
    return {'n1': facts(**over), 'n2': facts(node='n2')}


def ev(fs=None, storages=None, ship=SHIP, nodes=NODES):
    return cetrafs.evaluate(nodes, both() if fs is None else fs, [STORAGE] if storages is None else storages, ship)


# --- the kernel range ------------------------------------------------------------------------

@pytest.mark.parametrize('release', ['7.0', '7.0.14-26-pve', '7.1.8+deb13-amd64', '7.2.11', '7.3', '7.3.6',
                                     '7.3.999-1-pve'])
def test_a_kernel_of_7_0_to_7_3_is_one_cetrafs_is_built_for(release):
    assert cetrafs.kernel_supported(release) is True


@pytest.mark.parametrize('release', ['6.8.12-4-pve', '6.17.2-1-pve', '7.4', '7.4.0-1-pve', '7.10.1', '8.0.1',
                                     '17.0.1', '70.1', '7', '7.', '7.0garbage', ' 7.0', '7.0 ', 'garbage', '',
                                     '7.0.1\n', '7.0;id', 'x' * 80])
def test_any_other_kernel_or_string_is_not(release):
    assert cetrafs.kernel_supported(release) is False


def test_a_kernel_nobody_read_is_unknown_not_unsupported():
    assert cetrafs.kernel_supported(None) is None
    assert cetrafs.kernel_supported(7.0) is False


# --- the answer and its frame ----------------------------------------------------------------

def test_a_node_with_everything_in_place_reads_whole():
    f = facts()
    assert f['readable'] and f['pve_major'] == 9 and f['kernel'] == KERNEL and f['kernel_supported']
    assert f['packages']['cetrafs-dkms'] == {'installed': True, 'version': '0.11.1'}
    assert f['packages']['pve-storage-cetrafs'] == {'installed': False, 'version': None}
    assert f['plugin'] is False and f['keyring'] is True and f['apt_source'] == 'pegaprox'
    assert f['module'] == {'loaded': True, 'version': MODVER, 'file': True, 'file_version': MODVER}
    assert f['params'] == {'stale_secs': 120, 'hb_interval_secs': 15}
    assert f['dkms']['running'] is True
    assert f['next_kernel'] == KERNEL and f['next_kernel_source'] == 'pin'
    assert f['mounts'] == [{'device': 'dm-3', 'target': f'/mnt/pve/{SID}', 'fenced': False, 'stopped': 'none',
                            'corruptions': 0, 'hung': False, 'paths': None, 'cluster': None}]
    assert f['bundle'] == {'present': True, 'version': SHIP['version'], 'sha256': SHIP['sha256']}
    assert f['confs'] == {SID: {'storage': SID, 'device': DEV, 'uuid': UUID, 'mountpoint': f'/mnt/pve/{SID}'}}
    assert f['units'] == {SID: {'active': 'active', 'enabled': 'enabled'}}
    assert f['watching'] is False
    assert f['storage_cfg'] == []


def test_an_answer_without_its_end_line_is_no_answer():
    cut = answer().replace(cetrafs.SENTINEL + '\n', '')
    assert facts(cut) == {'node': 'n1', 'readable': False, 'error': 'the answer did not come to its end'}


def test_an_answer_without_its_header_is_no_answer():
    assert facts(answer().replace(cetrafs.HEADER, 'hello'))['readable'] is False
    assert facts('')['readable'] is False
    assert cetrafs.node_facts('n1', None)['readable'] is False


def test_a_banner_before_the_header_is_not_part_of_the_answer():
    f = facts('module=no\nplugin=yes\n' + answer())
    assert f['readable'] and f['plugin'] is False and f['module']['loaded'] is True


def test_garbage_and_unknown_keys_are_left_out():
    f = facts(answer(extra=['garbage', '=yes', 'no key here', 'evil=rm -rf /', 'Plugin=yes', 'module yes',
                            '\x1b[31mplugin=yes']))
    assert f['readable'] and f['plugin'] is False and f['module']['loaded'] is True


def test_a_key_said_twice_is_unknown():
    f = facts(answer(extra=['plugin=yes', 'kernel=6.8.12-4-pve', 'watching=yes']))
    assert f['plugin'] is None and f['watching'] is None
    assert f['kernel'] is None and f['kernel_supported'] is None


@pytest.mark.parametrize('key,field', [
    ('plugin', lambda f: f['plugin']),
    ('module', lambda f: f['module']['loaded']),
    ('module_file', lambda f: f['module']['file']),
    ('kernel', lambda f: f['kernel_supported']),
    ('keyring', lambda f: f['keyring']),
    ('source', lambda f: f['apt_source']),
    ('pve', lambda f: f['pve_major']),
    ('bundle', lambda f: f['bundle']),
    ('confs_rc', lambda f: f['confs']),
    ('units_rc', lambda f: f['units']),
    ('watching', lambda f: f['watching']),
])
def test_a_missing_key_is_unknown_never_fine(key, field):
    assert field(facts(answer(drop=(key,)))) is None


@pytest.mark.parametrize('value', ['maybe', 'YES', 'yes ', '1', 'true', ''])
def test_a_flag_is_yes_or_no_and_nothing_else(value):
    assert facts(answer(plugin=value))['plugin'] is None


def test_a_package_with_an_odd_version_is_unknown():
    f = facts(answer(pkg__cetrafs_dash_dkms='0.11 1;id'))
    assert f['packages']['cetrafs-dkms'] == {'installed': None, 'version': None}


def test_the_mounts_are_unknown_when_findmnt_failed_or_said_too_much():
    assert facts(answer(mounts_rc='124'))['mounts'] is None
    assert facts(answer(drop=('mounts_rc',)))['mounts'] is None
    assert facts(answer(mount=[f'dm-{i} /mnt/pve/s{i}' for i in range(65)]))['mounts'] is None
    assert facts(answer(mounts_rc='1', mount=[], info=[], info_rc=[]))['mounts'] == []


def test_a_mount_whose_info_could_not_be_read_is_unknown():
    f = facts(answer(info_rc=['dm-3 2']))
    assert f['mounts'][0]['fenced'] is None and f['mounts'][0]['corruptions'] is None


def test_a_mount_whose_info_did_not_answer_hangs_and_that_is_critical():
    # the info waits for the device: a path that is down and queues holds the read
    f = facts(answer(info_rc=['dm-3 hung'], info=[]))
    assert f['mounts'][0]['hung'] is True and f['mounts'][0]['fenced'] is None
    res = ev(both(info_rc=['dm-3 hung'], info=[]))
    it = items(res, 'cetrafs_mount_hung')
    assert res['state'] == 'critical' and len(it) == 1 and items(res, 'cetrafs_mount_stopped') == []
    assert it[0]['node'] == 'n1' and it[0]['storage'] == SID and it[0]['severity'] == 'critical'
    assert it[0]['args']['device'] == 'dm-3' and 'did not answer within 5 s' in it[0]['text']
    # said once, as the item, not also as a part nobody could read
    assert not [u for u in res['unknown'] if u['node'] == 'n1' and u['what'] == 'mount']
    assert not facts(answer(info_rc=['dm-3 2']))['mounts'][0]['hung']
    assert items(ev(both(info_rc=['dm-3 2'], info=[])), 'cetrafs_mount_hung') == []


def test_the_storage_cfg_ids_are_kept_only_when_they_are_ids():
    f = facts(answer(cfg=['old1', 'bad id', '../x', 'old2']))
    assert f['storage_cfg'] == ['old1', 'old2']
    assert facts(answer(cfg_rc='absent', cfg=[]))['storage_cfg'] == []
    assert facts(answer(cfg_rc='124'))['storage_cfg'] is None


def test_a_conf_line_out_of_shape_keeps_only_what_has_its_form():
    f = facts(answer(conf=[conf_line(), conf_line('san2', device='/dev/sdb', uuid='nope'), 'bad id x y z w',
                           'san3 only three fields']))
    assert f['confs']['san2'] == {'storage': 'san2', 'device': None, 'uuid': None, 'mountpoint': '/mnt/pve/san2'}
    assert sorted(f['confs']) == [SID, 'san2']
    assert facts(answer(confs_more='yes'))['confs'] is None
    assert facts(answer(conf=[conf_line(f's{i:02d}') for i in range(65)]))['confs'] is None


def test_units_are_read_by_their_unit_name_only():
    f = facts(answer(conf=[conf_line(), conf_line('san2')],
                     unit=[f'pegaprox-cetrafs@{SID}.service activating enabled', 'sshd.service active enabled',
                           'pegaprox-cetrafs@san2.service weird enabled']))
    assert f['units'] == {SID: {'active': 'activating', 'enabled': 'enabled'},
                          'san2': {'active': None, 'enabled': 'enabled'}}
    assert facts(answer(units_rc='124'))['units'] is None
    # a node without confs asks systemd nothing
    assert facts(answer(conf=[], unit=[], drop=('units_rc',)))['units'] == {}


# --- dkms and info lines ---------------------------------------------------------------------

def test_dkms_lines_of_both_formats_are_read():
    got = cetrafs.parse_dkms([
        'cetrafs/0.11.1, 7.0.14-26-pve, x86_64: installed',
        'cetrafs, 0.11.0, 7.0.6-2-pve, x86_64: built',
        'cetrafs/0.11.1, 7.3.6-1-pve, amd64: installed (WARNING! Diff between built and installed module!)',
        'cetrafs/0.11.1: added',
        'zfs/2.3.1, 7.0.14-26-pve, x86_64: installed',
        'cetrafs/0.11.1, 7.0.14-26-pve, x86_64: installed; rm -rf /',
        'garbage',
    ])
    assert [(b['version'], b['kernel'], b['state'], b['warning']) for b in got] == [
        ('0.11.1', '7.0.14-26-pve', 'installed', False),
        ('0.11.0', '7.0.6-2-pve', 'built', False),
        ('0.11.1', '7.3.6-1-pve', 'installed', True),
    ]


def test_a_module_only_built_does_not_count_as_installed_for_the_kernel():
    builds = cetrafs.parse_dkms(['cetrafs/0.11.1, 7.0.14-26-pve, x86_64: built'])
    assert cetrafs.dkms_installed_for(builds, '7.0.14-26-pve') is False
    assert cetrafs.dkms_installed_for(None, '7.0.14-26-pve') is None
    assert cetrafs.dkms_installed_for([], None) is None


def test_the_three_info_lines_are_read_and_nothing_else():
    got = cetrafs.parse_info(['dm-3 fenced yes', 'dm-3 stopped lease', 'dm-3 corruptions 2',
                              'dm-3 secret hunter2', 'dm-4 fenced maybe', 'bad dev fenced yes', 'dm-5 corruptions -1'])
    assert got['dm-3'] == {'fenced': True, 'stopped': 'lease', 'corruptions': 2}
    assert got['dm-4']['fenced'] is None
    assert got['dm-5']['corruptions'] is None
    assert 'bad' not in got


def test_an_info_line_said_twice_otherwise_is_unknown():
    assert cetrafs.parse_info(['dm-3 fenced no', 'dm-3 fenced yes'])['dm-3']['fenced'] is None
    assert cetrafs.parse_info(['dm-3 fenced no', 'dm-3 fenced yes', 'dm-3 fenced no'])['dm-3']['fenced'] is None


def test_a_bind_mount_of_a_stopped_volume_still_reads_as_stopped():
    got = cetrafs.parse_info(['dm-6 fenced yes', 'dm-6 stopped lease', 'dm-6 corruptions 0',
                              'dm-6 fenced yes', 'dm-6 stopped lease', 'dm-6 corruptions 0'])
    assert got['dm-6'] == {'fenced': True, 'stopped': 'lease', 'corruptions': 0}
    rows = [('dm-6', f'/mnt/pve/{SID}'), ('dm-6', '/var/lib/lxc/101/rootfs/data')]
    f = facts(answer(mount=[f'{d} {t}' for d, t in rows], info_rc=['dm-6 0'],
                     info=['dm-6 fenced yes', 'dm-6 stopped lease', 'dm-6 corruptions 0']))
    assert [(m['target'], m['fenced'], m['stopped']) for m in f['mounts']] == [
        (f'/mnt/pve/{SID}', True, 'lease'), ('/var/lib/lxc/101/rootfs/data', True, 'lease')]


def test_the_status_script_reads_the_info_of_a_device_once():
    s = cetrafs.STATUS_SCRIPT
    loop = s[s.index('findmnt -rn -t cetrafs'):s.index("PegaProx's own")]
    assert 'seen' in loop and loop.index('_p mount') < loop.index('seen') < loop.index('_info "$d"')


def test_dkms_that_did_not_answer_and_no_modinfo_leave_the_module_unknown():
    f = facts(answer(dkms_rc='124', module='no', drop=('module_file',)))
    assert f['dkms']['readable'] is False and f['dkms']['running'] is None
    assert cetrafs.module_ready(f) is None


def test_without_dkms_or_a_module_file_there_is_no_module_for_any_kernel():
    f = facts(answer(dkms_rc='absent', dkms=[], module='no', module_file='-'))
    assert f['dkms']['tool'] is False and f['dkms']['running'] is False
    assert cetrafs.module_ready(f) is False


def test_a_module_installed_by_hand_without_dkms_counts():
    f = facts(answer(dkms_rc='absent', dkms=[], module='no', module_file='0.11.1'))
    assert cetrafs.module_ready(f) is True and cetrafs.running_version(f) == '0.11.1'


# --- the next kernel, through the OCFS2 reader ---------------------------------------------

def test_the_boot_reader_is_the_one_of_the_ocfs2_probe_and_stands_alone():
    assert cetrafs.BOOT_FUNCTION.startswith('_boot() {')
    assert cetrafs.BOOT_FUNCTION in ocfs2_probe._HEALTH_FUNCS
    assert cetrafs.BOOT_FUNCTION in cetrafs.STATUS_SCRIPT


def test_the_newest_kernel_without_a_pin_is_what_the_node_boots_next():
    boot = [f'running {KERNEL}', 'nextpin -', 'pin -', 'grubdefault 0', 'grubenv - -',
            f'kernel {KERNEL} 1 -', 'kernel 7.4.1-1-pve 1 ?', 'done']
    f = facts(answer(boot=boot))
    assert f['next_kernel'] == '7.4.1-1-pve' and f['next_kernel_supported'] is False


def test_a_boot_section_that_did_not_end_leaves_the_next_kernel_unknown():
    f = facts(answer(boot=[f'running {KERNEL}', 'nextpin -']))
    assert f['next_kernel'] is None and f['next_kernel_source'] == 'unknown'
    assert facts(answer(boot_rc='124'))['next_kernel'] is None


# --- what a datastore is ----------------------------------------------------------------------

def test_a_healthy_datastore_says_ok_with_the_experimental_note_alone():
    res = ev()
    assert res['state'] == 'ok', res
    assert codes(res) == [('cetrafs_experimental', None)]
    d = res['datastores'][0]
    assert (d['storage'], d['path'], d['device'], d['uuid'], d['snapshot_mode'], d['confs_on']) == \
        (SID, f'/mnt/pve/{SID}', DEV, UUID, 'qcow2', ['n1', 'n2'])


def test_a_cluster_without_cetrafs_has_no_items_and_says_unused():
    bare = dict(pkg__cetrafs_dash_dkms='-', pkg__cetrafs_dash_tools='-', module='no', module_file='-',
                dkms_rc='absent', dkms=[], mounts_rc='1', mount=[], info=[], info_rc=[], conf=[], unit=[],
                bundle='none')
    res = ev({'n1': facts(**bare), 'n2': facts(node='n2', **bare)}, storages=[])
    assert res['state'] == 'unused' and res['items'] == [] and res['unknown'] == []


def test_a_directory_storage_no_conf_names_is_no_datastore():
    plain = {'storage': 'nas', 'type': 'dir', 'path': '/mnt/pve/nas', 'shared': 1}
    other = dict(STORAGE, path='/srv/elsewhere')
    res = ev(storages=[plain, other])
    assert res['datastores'] == []
    # what the confs name without a storage of that id and path is an orphan
    assert res['orphans'] == [{'storage': SID, 'nodes': ['n1', 'n2']}]


def test_volume_chain_and_the_preallocation_come_from_the_storage():
    res = ev(storages=[dict(STORAGE, **{'snapshot-as-volume-chain': '1', 'preallocation': 'off'})])
    assert res['datastores'][0]['snapshot_mode'] == 'volume-chain'
    assert res['datastores'][0]['preallocation'] == 'off'


def test_a_storage_of_the_plugin_type_is_reported_as_info_and_held_to_nothing():
    fs = {'n1': facts(kernel='6.8.12-4-pve', module='no', module_file='-', dkms=[], conf=[], unit=[]),
          'n2': facts(node='n2', conf=[], unit=[])}
    res = ev(fs, storages=[PLUGIN_STORAGE])
    assert [(i['code'], i['storage'], i['severity']) for i in res['items'] if i['code'] != 'cetrafs_experimental'] \
        == [('cetrafs_plugin_storage', 'old1', 'info')]
    assert 'Veeam and Commvault' in items(res, 'cetrafs_plugin_storage')[0]['text']
    assert res['datastores'] == [] and res['state'] == 'ok'


def test_a_plugin_storage_only_storage_cfg_names_is_reported_too():
    res = ev({'n1': facts(cfg=['old2']), 'n2': facts(node='n2')})
    got = items(res, 'cetrafs_plugin_storage')
    assert [(i['storage'], i['args']['source']) for i in got] == [('old2', 'storage.cfg')]


# --- the items of a datastore node -------------------------------------------------------------

def test_a_kernel_outside_the_range_on_a_node_of_the_datastore_is_critical():
    res = ev(both(kernel='6.8.12-4-pve', dkms=[]))
    it = items(res, 'cetrafs_kernel_unsupported')[0]
    assert it['node'] == 'n1' and it['severity'] == 'critical' and it['args']['storages'] == [SID]
    assert res['state'] == 'critical'


def test_a_node_outside_the_nodes_of_the_datastore_is_not_held_to_it():
    st = dict(STORAGE, nodes='n2')
    fs = {'n1': facts(kernel='6.8.12-4-pve', module='no', module_file='-', dkms=[], bundle='none', conf=[], unit=[],
                      mount=[], info=[], info_rc=[]),
          'n2': facts(node='n2')}
    res = ev(fs, storages=[st])
    assert [c for c, n in codes(res) if n == 'n1'] == []


def test_a_disabled_datastore_holds_no_node():
    res = ev(both(kernel='6.8.12-4-pve', mount=[], info=[], info_rc=[]), storages=[dict(STORAGE, disable=1)])
    assert [c for c, _n in codes(res)] == ['cetrafs_experimental']


def test_no_module_loaded_built_or_found_for_the_running_kernel_is_critical():
    res = ev(both(module='no', module_file='-', dkms=['cetrafs/0.11.1, 7.0.6-2-pve, x86_64: installed']))
    assert ('cetrafs_module_missing', 'n1') in codes(res)


def test_a_loaded_module_is_there_even_without_a_dkms_line():
    assert 'cetrafs_module_missing' not in [c for c, _ in codes(ev(both(dkms=[])))]


def test_a_module_nobody_could_tell_about_is_unknown_not_missing():
    res = ev(both(drop=('module', 'module_file'), dkms_rc='124'))
    assert 'cetrafs_module_missing' not in [c for c, _ in codes(res)]
    assert any(u['node'] == 'n1' and u['what'] == 'module' for u in res['unknown'])
    assert res['state'] == 'unknown'


def test_a_next_kernel_outside_the_range_is_a_warning():
    boot = [f'running {KERNEL}', 'nextpin -', 'pin -', 'grubdefault 0', 'grubenv - -',
            f'kernel {KERNEL} 1 -', 'kernel 7.4.1-1-pve 1 ?', 'done']
    it = items(ev(both(boot=boot)), 'cetrafs_next_kernel_unsupported')[0]
    assert it['severity'] == 'warning' and it['args']['reason'] == 'outside_range' and it['node'] == 'n1'


def test_a_next_kernel_dkms_did_not_build_for_is_a_warning_too():
    boot = [f'running {KERNEL}', 'nextpin -', 'pin -', 'grubdefault 0', 'grubenv - -',
            f'kernel {KERNEL} 1 -', 'kernel 7.1.2-1-pve 1 ?', 'done']
    it = items(ev(both(boot=boot)), 'cetrafs_next_kernel_unsupported')[0]
    assert it['args'] == {'kernel': '7.1.2-1-pve', 'reason': 'not_built', 'storages': [SID]}
    # waiting builds nothing: on Proxmox VE headers that come after their kernel run no DKMS hook
    assert 'install proxmox-headers-7.1.2-1-pve and run dkms autoinstall -k 7.1.2-1-pve' in it['text']


def test_nodes_of_one_datastore_on_different_module_versions_are_a_warning():
    res = ev(both(module_version='0.10.2+src.1', module_file='0.10.2+src.1'))
    it = items(res, 'cetrafs_version_mixed')
    assert len(it) == 1 and it[0]['storage'] == SID and it[0]['severity'] == 'warning'
    assert it[0]['args']['versions'] == {'n1': '0.10.2+src.1', 'n2': MODVER}
    assert 'gets no updates' in it[0]['text']
    assert items(ev(), 'cetrafs_version_mixed') == []


def test_the_version_of_a_node_is_the_loaded_one_before_the_file():
    # an update put a new file in, the old module runs until it is unloaded
    assert cetrafs.running_version(facts(module_file='0.12.0')) == MODVER
    assert cetrafs.running_version(facts(module='no', module_file='0.12.0')) == '0.12.0'


def test_a_node_whose_unit_failed_has_no_mount_and_that_is_critical():
    res = ev(both(mount=[], info=[], info_rc=[], unit=[f'pegaprox-cetrafs@{SID}.service failed enabled']))
    it = items(res, 'cetrafs_mount_missing')[0]
    assert (it['node'], it['storage'], it['severity']) == ('n1', SID, 'critical')
    assert it['args'] == {'reason': 'unit_failed', 'unit': 'failed'}
    assert 'unit failed' in it['text'] and 'journalctl -u pegaprox-cetrafs@san1' in it['text']


def test_a_unit_that_is_not_running_is_said_with_its_state():
    res = ev(both(mount=[], info=[], info_rc=[], unit=[f'pegaprox-cetrafs@{SID}.service inactive disabled']))
    it = items(res, 'cetrafs_mount_missing')[0]
    assert it['args'] == {'reason': 'not_mounted', 'unit': 'inactive'} and 'inactive and disabled' in it['text']


def test_a_node_of_the_datastore_without_its_conf_is_named():
    res = ev(both(conf=[], unit=[], mount=[], info=[], info_rc=[]))
    it = items(res, 'cetrafs_mount_missing')[0]
    assert it['node'] == 'n1' and it['args']['reason'] == 'no_conf' and 'add it again' in it['text']


def test_a_unit_that_starts_while_the_module_watches_its_row_is_waiting_not_missing():
    res = ev(both(mount=[], info=[], info_rc=[], watching='yes',
                  unit=[f'pegaprox-cetrafs@{SID}.service activating enabled']))
    assert items(res, 'cetrafs_mount_missing') == []
    it = items(res, 'cetrafs_mount_waiting')[0]
    assert it['severity'] == 'warning' and it['args'] == {'reason': 'registration', 'unit': 'activating'}
    assert '2 minutes' in it['text'] and res['state'] == 'warning'


def test_a_unit_that_starts_before_any_watch_waits_for_its_device():
    res = ev(both(mount=[], info=[], info_rc=[], unit=[f'pegaprox-cetrafs@{SID}.service activating enabled']))
    assert items(res, 'cetrafs_mount_waiting')[0]['args']['reason'] == 'starting'


def test_a_unit_state_nobody_could_read_is_unknown_not_missing():
    res = ev(both(mount=[], info=[], info_rc=[], units_rc='124'))
    assert items(res, 'cetrafs_mount_missing') == []
    assert {'node': 'n1', 'what': 'unit', 'why': f'the state of the unit of {SID} could not be read'} in res['unknown']


@pytest.mark.parametrize('over,reason', [
    (dict(bundle='none'), 'missing'),
    (dict(bundle_file=[f'{cetrafs.MOUNT_SCRIPT} no', f'{cetrafs.UNIT_FILE} yes']), 'missing'),
    (dict(bundle=f"{SHIP['version'] + 1} {SHIP['sha256']}"), 'version'),
    (dict(bundle=f"{SHIP['version']} {'0' * 64}"), 'changed'),
])
def test_node_scripts_missing_of_another_version_or_changed_are_a_warning(over, reason):
    it = items(ev(both(**over)), 'cetrafs_scripts_outdated')
    assert [(i['node'], i['args']['reason']) for i in it] == [('n1', reason)]
    assert it[0]['severity'] == 'warning' and it[0]['args']['want'] == SHIP['version']


def test_the_shipped_bundle_that_cannot_be_read_is_unknown_not_outdated():
    res = ev(ship=None)
    assert items(res, 'cetrafs_scripts_outdated') == []
    assert any(u['what'] == 'bundle' and u['node'] is None for u in res['unknown'])


def test_a_fenced_mount_is_critical_with_its_reason_and_storage():
    it = items(ev(both(info=['dm-3 fenced yes', 'dm-3 stopped lease', 'dm-3 corruptions 0'])),
               'cetrafs_mount_stopped')[0]
    assert it['severity'] == 'critical' and it['storage'] == SID and it['args']['reason'] == 'lease'


def test_a_stop_reason_nobody_knows_is_said_as_unknown():
    it = items(ev(both(info=['dm-3 fenced yes', 'dm-3 stopped whatever', 'dm-3 corruptions 0'])),
               'cetrafs_mount_stopped')[0]
    assert it['args']['reason'] == 'unknown'


def test_corruptions_above_zero_are_critical():
    res = ev(both(info=['dm-3 fenced no', 'dm-3 stopped none', 'dm-3 corruptions 3']))
    it = items(res, 'cetrafs_corruptions')[0]
    assert it['args']['count'] == 3 and it['storage'] == SID and res['state'] == 'critical'


# --- what could not be read ------------------------------------------------------------------

def test_a_node_nobody_could_read_makes_the_state_unknown_and_says_nothing_worse():
    res = ev({'n1': facts(), 'n2': cetrafs.unreadable('n2', 'no login')})
    assert res['state'] == 'unknown'
    assert {'node': 'n2', 'what': 'node', 'why': 'no login'} in res['unknown']
    assert [n for _c, n in codes(res) if n == 'n2'] == []
    # and a node with no answer at all
    assert ev({'n1': facts()})['state'] == 'unknown'


def test_a_storage_list_that_could_not_be_read_is_unknown():
    res = cetrafs.evaluate(NODES, both(), None, SHIP)
    assert any(u['what'] == 'storages' for u in res['unknown'])
    assert res['state'] == 'unknown' and res['orphans'] == []


def test_confs_that_could_not_be_read_are_unknown():
    res = ev({'n1': facts(confs_rc='1'), 'n2': facts(node='n2')})
    assert any(u['node'] == 'n1' and u['what'] == 'confs' for u in res['unknown'])
    assert items(res, 'cetrafs_mount_missing') == []


def test_the_experimental_note_comes_once():
    res = ev(storages=[STORAGE, dict(STORAGE, storage='san2', path='/mnt/pve/san2')])
    assert [i['code'] for i in res['items']].count('cetrafs_experimental') == 1


def test_every_code_has_its_severity_and_a_public_text():
    assert set(cetrafs.ITEMS) == set(cetrafs.PUBLIC_TEXT)
    assert set(cetrafs.ITEMS.values()) <= {'info', 'warning', 'critical'}
    assert 'cetrafs_plugin_missing' not in cetrafs.ITEMS


def test_the_public_view_names_no_kernel_device_path_version_or_error():
    out = answer(kernel='6.8.12-4-pve', module_version='0.10.2', info=['dm-3 fenced yes', 'dm-3 stopped lease',
                                                                      'dm-3 corruptions 1'])
    fs = {'n1': facts(out), 'n2': cetrafs.unreadable('n2', 'login refused by 10.0.0.2')}
    res = ev(fs, storages=[STORAGE, PLUGIN_STORAGE])
    pub = cetrafs.public_view(dict(res, nodes=fs, bundle=SHIP))
    text = repr(pub)
    for secret in ('6.8.12', 'dm-3', '/mnt/pve', '/dev/', '0.11.1', '0.10.2', '10.0.0.2', 'login refused', UUID,
                   SHIP['sha256']):
        assert secret not in text, secret
    assert pub['details'] is False and pub['bundle'] == {'version': SHIP['version']}
    assert {i['code'] for i in pub['items']} >= {'cetrafs_kernel_unsupported', 'cetrafs_mount_stopped',
                                                 'cetrafs_corruptions', 'cetrafs_plugin_storage'}
    assert pub['nodes']['n2'] == {'readable': False}
    assert pub['nodes']['n1']['datastores'] == [SID] and pub['nodes']['n1']['bundle_current'] is True
    assert pub['datastores'] == [{'storage': SID, 'nodes': None, 'disabled': False, 'snapshot_mode': 'qcow2',
                                  'preallocation': 'metadata'}]


# --- the script itself ------------------------------------------------------------------------

def test_the_status_script_never_reads_the_device_or_changes_anything():
    s = cetrafs.STATUS_SCRIPT
    for word in ('dd ', 'blkid', 'wipefs', 'hexdump', 'od ', 'cat /dev', '< /dev/', 'modprobe', 'caw-probe',
                 'udevadm', 'systemctl start', 'systemctl stop', 'systemctl enable', 'mount -', 'umount'):
        assert word not in s, word
    assert '"/proc/fs/cetrafs/$1/$2"' in s and 'systemctl show -p Id,ActiveState,UnitFileState' in s
    # the two files of a mount it reads, and nothing else under it
    assert "_info \"$d\" info '^(fenced|stopped|corruptions):' 16" in s
    assert f"_info \"$d\" cluster '^node [0-9]{{1,4}}: ' {cetrafs.CLUSTER_ROWS + 1}" in s
    assert s.count('_info "$d"') == 2


def _info_run(tmp_path, grep_body):
    """INFO_FUNCTION through a real bash, with a grep of our own and a timeout that never kills it."""
    (tmp_path / 'timeout').write_text('#!/bin/bash\nshift 3\nexec "$@"\n')
    (tmp_path / 'grep').write_text('#!/bin/bash\n' + grep_body)
    for name in ('timeout', 'grep'):
        (tmp_path / name).chmod(0o755)
    t0 = time.monotonic()
    r = subprocess.run(['bash', '-c', cetrafs.INFO_FUNCTION + "_info sdx info '^(fenced|stopped|corruptions):' 16; "
                                                               'echo "rc=$INFO_RC"; printf %s "$INFO"'],
                       capture_output=True, text=True, timeout=20,
                       env={'PATH': f'{tmp_path}:/usr/bin:/bin', 'LC_ALL': 'C'})
    return r, time.monotonic() - t0


@pytest.mark.skipif(shutil.which('bash') is None, reason='no bash')
def test_an_info_that_answers_is_read_with_its_exit_code(tmp_path):
    r, _took = _info_run(tmp_path, "printf 'fenced: no\\nstopped: none\\ncorruptions: 0\\n'\n")
    assert r.stdout.splitlines() == ['rc=0', 'fenced: no', 'stopped: none', 'corruptions: 0'], r.stderr


@pytest.mark.skipif(shutil.which('bash') is None, reason='no bash')
def test_an_info_read_no_signal_ends_is_left_behind_and_the_script_goes_on(tmp_path):
    # a read waiting on a device whose path queues ends with no signal; it must hold nothing of
    # the script, or the answer of the node waits as long as the path hangs
    pid = tmp_path / 'pid'
    r, took = _info_run(tmp_path, f"echo $$ > {pid}\ntrap '' TERM INT HUP\nsleep 15\n")
    try:
        assert r.stdout.splitlines() == ['rc=hung'], r.stderr
        assert took < 12
    finally:
        if pid.exists():
            subprocess.run(['kill', '-9', pid.read_text().strip()], capture_output=True)


@pytest.mark.skipif(shutil.which('bash') is None, reason='no bash')
def test_the_status_script_runs_here_and_its_answer_reads_whole():
    """Read-only: what this host says is read as an answer, whatever it has installed."""
    r = subprocess.run(['bash', '-c', cetrafs.STATUS_SCRIPT], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-400:]
    f = cetrafs.node_facts('here', r.stdout)
    assert f['readable'], f
    assert f['kernel'] is not None and f['confs'] is not None


# --- what could not be read is unknown, never fine (bot round of PR 1451) ------------------------

def _unknown(res, node, what):
    return [u for u in res['unknown'] if u['node'] == node and u['what'] == what]


def test_a_next_kernel_nobody_could_read_is_unknown_not_fine():
    # the boot reader timed out: whether the next boot keeps cetrafs is not known
    res = ev(both(boot_rc='124'))
    assert _unknown(res, 'n1', 'next_kernel') and res['state'] == 'unknown', res
    assert not items(res, 'cetrafs_next_kernel_unsupported')
    assert not _unknown(ev(), 'n1', 'next_kernel')


def test_a_next_kernel_whose_build_nobody_could_read_is_unknown_not_fine():
    boot = [f'running {KERNEL}', 'nextpin -', 'pin -', 'grubdefault 0', 'grubenv - -',
            f'kernel {KERNEL} 1 -', 'kernel 7.1.2-1-pve 1 ?', 'done']
    res = ev(both(boot=boot, dkms_rc='124'))
    assert _unknown(res, 'n1', 'next_kernel') and res['state'] != 'ok', res
    # outside the range it is a warning whatever DKMS said
    out = [f'running {KERNEL}', 'nextpin -', 'pin -', 'grubdefault 0', 'grubenv - -',
           f'kernel {KERNEL} 1 -', 'kernel 7.4.1-1-pve 1 ?', 'done']
    res = ev(both(boot=out, dkms_rc='124'))
    assert items(res, 'cetrafs_next_kernel_unsupported') and not _unknown(res, 'n1', 'next_kernel')


def test_an_info_without_its_corruption_counter_is_unknown_not_none():
    res = ev(both(info=['dm-3 fenced no', 'dm-3 stopped none']))
    assert _unknown(res, 'n1', 'mount') and res['state'] == 'unknown', res
    assert not items(res, 'cetrafs_corruptions')


@pytest.mark.parametrize('rc', ['124', '137'])
def test_an_info_read_the_timeout_ended_hangs_as_well(rc):
    # killable at 5 s: still a read that waited that long for its device
    res = ev(both(info_rc=[f'dm-3 {rc}'], info=[]))
    assert items(res, 'cetrafs_mount_hung') and res['state'] == 'critical'
    assert not items(ev(both(info_rc=['dm-3 2'], info=[])), 'cetrafs_mount_hung')


def test_a_mount_list_past_its_cap_is_unknown_not_complete():
    # 64 rows and one more: the 65th could be a stopped mount, so the list is no list
    script = cetrafs.STATUS_SCRIPT
    assert 'if [ "$n" -gt 64 ]; then _p mount "- overflow"; break; fi' in script
    rows = [f'dm-{i} /mnt/pve/s{i}' for i in range(64)] + ['- overflow']
    assert facts(answer(mount=rows))['mounts'] is None


def test_the_info_reads_share_one_budget_inside_the_status_deadline():
    assert f'if [ $((SECONDS - t0)) -ge {cetrafs.INFO_BUDGET} ]; then _p info_rc "$d late"; continue; fi' in \
        cetrafs.STATUS_SCRIPT
    assert cetrafs.INFO_BUDGET + 2 * (cetrafs.INFO_WAIT + 1) < cetrafs.STATUS_TIMEOUT - 30
    # a mount past the budget is not read: unknown, never fine and never hung
    res = ev(both(info_rc=['dm-3 late'], info=[]))
    assert _unknown(res, 'n1', 'mount') and not items(res, 'cetrafs_mount_hung') and res['state'] == 'unknown'


# --- the paths of a multipath map under a mount (lab, stage 19) -------------------------------------

def test_the_paths_of_a_multipath_map_are_read_from_its_dm_status_never_the_device():
    script = cetrafs.STATUS_SCRIPT
    assert "grep -qs '^mpath-' \"/sys/block/$d/dm/uuid\"" in script
    assert 'timeout 5 dmsetup status --target multipath' in script
    # before the budget of the info reads: a mount past it still says its paths
    assert script.index('_p paths "$d') < script.index('if [ $((SECONDS - t0)) -ge')
    f = facts(answer(paths=['dm-3 1 2']))
    assert f['mounts'][0]['paths'] == {'active': 1, 'total': 2}
    assert facts(answer())['mounts'][0]['paths'] is None


@pytest.mark.parametrize('line', ['dm-3 3 2', 'dm-3 x 2', 'dm-3 1', 'sd;x 1 2', 'dm-3 -1 2', 'dm-3 1 99'])
def test_a_paths_line_out_of_shape_is_left_out(line):
    assert facts(answer(paths=[line]))['mounts'][0]['paths'] is None


def test_no_path_left_is_critical_although_cetrafs_calls_the_mount_fine():
    # all paths of the map failed: I/O waits while it queues, then fails; the info still says
    # fenced no, stopped none (lab, phase B of stage 19)
    res = ev(both(paths=['dm-3 0 2']))
    it = items(res, 'cetrafs_paths_down')
    assert res['state'] == 'critical' and len(it) == 1 and it[0]['node'] == 'n1' and it[0]['storage'] == SID
    assert it[0]['args']['active'] == 0 and it[0]['args']['total'] == 2 and it[0]['args']['device'] == 'dm-3'
    assert not items(res, 'cetrafs_mount_stopped')


def test_a_path_down_of_several_is_a_warning_and_all_up_is_nothing():
    res = ev(both(paths=['dm-3 1 2']))
    it = items(res, 'cetrafs_paths_degraded')
    assert res['state'] == 'warning' and len(it) == 1 and it[0]['severity'] == 'warning'
    assert (it[0]['args']['active'], it[0]['args']['total']) == (1, 2)
    res = ev(both(paths=['dm-3 2 2']))
    assert res['state'] == 'ok' and not items(res, 'cetrafs_paths_degraded') and not items(res, 'cetrafs_paths_down')


def test_the_public_view_keeps_the_path_counts_and_says_the_fixed_text():
    res = ev(both(paths=['dm-3 0 2']))
    pub = cetrafs.public_view(dict(res, nodes={}, bundle=SHIP, experimental=True, details=True))
    it = [i for i in pub['items'] if i['code'] == 'cetrafs_paths_down'][0]
    assert it['text'] == cetrafs.PUBLIC_TEXT['cetrafs_paths_down'] and it['args'].get('total') == 2
    assert 'device' not in it['args']


@pytest.mark.parametrize('status,said', [
    # what dmsetup status said on the lab node, both paths up; then one and both failed
    ('0 83886080 multipath 2 0 0 0 2 1 A 0 1 2 8:112 A 0 0 1 E 0 1 2 8:208 A 0 0 1', '2 2'),
    ('0 83886080 multipath 2 0 0 0 2 1 E 0 1 2 8:112 F 1 0 1 A 0 1 2 8:208 A 0 0 1', '1 2'),
    ('0 83886080 multipath 2 1 0 0 2 1 E 0 1 2 8:112 F 1 0 1 E 0 1 2 8:208 F 1 0 1', '0 2'),
    ('', '0 0'),
])
def test_the_paths_line_counts_the_active_and_all_paths_of_the_dm_status(status, said):
    if shutil.which('bash') is None:
        pytest.skip('no bash')
    line = next(ln for ln in cetrafs.STATUS_SCRIPT.splitlines() if ln.strip().startswith('_p paths "$d'))
    prog = f'_p() {{ echo "$1=$2"; }}\nd=dm-3\nst={shlex_quote(status)}\n{line.strip()}\n'
    r = subprocess.run(['bash', '-c', prog], capture_output=True, text=True, timeout=30)
    assert r.stdout.strip() == f'paths=dm-3 {said}', (r.stdout, r.stderr)
    assert facts(answer(paths=[f'dm-3 {said}']))['mounts'][0]['paths'] == (
        {'active': int(said.split()[0]), 'total': int(said.split()[1])} if said != '0 0' else {'active': 0, 'total': 0})


def shlex_quote(s):
    import shlex
    return shlex.quote(s)


@pytest.mark.parametrize('rc,out,said', [
    (0, '0 83886080 multipath 2 0 0 0 2 1 A 0 1 2 8:112 A 0 0 1 E 0 1 2 8:208 F 1 0 1', 'paths=dm-3 1 2'),
    (1, '', ''),             # the read failed: no line, which is no map without paths
    (0, '', ''),             # it said nothing
    (0, '0 83886080 multipath 0 0 0 0 0', 'paths=dm-3 0 0'),   # a map the kernel gives with no path
])
def test_a_dm_status_that_failed_or_said_nothing_gives_no_paths_line(tmp_path, rc, out, said):
    if shutil.which('bash') is None:
        pytest.skip('no bash')
    lines = cetrafs.STATUS_SCRIPT.splitlines()
    a = next(i for i, ln in enumerate(lines) if ln.strip().startswith('if st=$(timeout 5 dmsetup status'))
    b = next(i for i in range(a, len(lines)) if lines[i].strip() == 'fi')
    stub = tmp_path / 'dmsetup'
    stub.write_text(f'#!/bin/bash\nprintf %s {shlex_quote(out)}\nexit {rc}\n')
    stub.chmod(0o755)
    prog = '_p() { echo "$1=$2"; }\nd=dm-3\n' + '\n'.join(lines[a:b + 1]) + '\n'
    r = subprocess.run(['bash', '-c', prog], capture_output=True, text=True, timeout=30,
                       env=dict(os.environ, PATH=f'{tmp_path}:{os.environ.get("PATH", "/usr/bin:/bin")}'))
    assert r.stdout.strip() == said, (r.stdout, r.stderr)


def test_a_map_the_kernel_gives_with_no_path_at_all_is_down():
    res = ev(both(paths=['dm-3 0 0']))
    assert res['state'] == 'critical' and items(res, 'cetrafs_paths_down')
    assert not items(res, 'cetrafs_paths_degraded')
