"""Each part of the OCFS2 probe answer has a parse function of its own, and each turns what a
node printed into fixed keys - or into 'unknown' when a line is not what the script prints.
A line that cannot be read is never skipped: the one line skipped could be the failed
region, the missing path or the read-only mount.

The fixtures keep the formats of real Proxmox VE nodes (ocfs2-tools 1.8.8, multipath-tools
0.11, open-iscsi 2.1, util-linux 2.41) with made-up names, addresses and identifiers.

MK Nov 2026
"""
import pytest

from pegaprox.core import ocfs2_probe as P
from _ocfs2_node import (CLUSTER, DATA, DATA_UUID, FREE, HB, REGIONS, THICK, bodies, dashed, dm_of,
                         mounted_ocfs2_text)


def sec(lines, rc=0, state=None):
    return {'state': state or ('ok' if rc == 0 else 'absent' if rc == 69 else 'failed'), 'rc': rc,
            'lines': list(lines)}


def body(name, i=1, **kw):
    return bodies(i, **kw)[name]


# --- host, packages, modules -----------------------------------------------------------------

def test_host():
    r = P.parse_host(sec(body('host')))
    assert r == {'state': 'ok', 'error': None, 'hostname': 'node1', 'kernel': '7.0.14-26-pve'}


@pytest.mark.parametrize('lines', [
    ['hostname node1?reboot', 'kernel 7.0.14-26-pve'],       # the script made '?' of ';'
    ['hostname ', 'kernel 7.0.14-26-pve'],
    ['kernel 7.0.14-26-pve'],
    ['hostname node1', 'kernel 7.0.14-26-pve', 'hostname node2'],
    [],
])
def test_host_that_cannot_be_read_is_unknown(lines):
    r = P.parse_host(sec(lines))
    assert r['state'] == 'unknown' and r['hostname'] is None


def test_packages_installed_held_broken_and_unknown_to_dpkg():
    lines = body('packages', pkgs={'ocfs2-tools': 'hold ok installed', 'sg3-utils': 'deinstall ok config-files',
                                   'open-iscsi': None, 'multipath-tools': 'install reinstreq half-installed'})
    pk = P.parse_packages(sec(lines))['packages']
    assert pk['ocfs2-tools'] == {'installed': True, 'held': True, 'broken': False, 'version': '1.8.8-3',
                                 'status': 'hold ok installed'}
    assert pk['sg3-utils']['installed'] is False and pk['sg3-utils']['broken'] is False
    assert pk['open-iscsi']['installed'] is False and pk['open-iscsi']['version'] is None
    assert pk['multipath-tools']['broken'] is True and pk['multipath-tools']['installed'] is False
    assert pk['pve-manager']['version'] == '9.2.25'


@pytest.mark.parametrize('mutate', [
    lambda ls: ls[:-1],                                       # a package without its line
    lambda ls: ls + ['pkg evil-package v=1 s=install ok installed'],
    lambda ls: ls + ['garbage'],
    lambda ls: [ls[0].replace('v=9.2.25', 'v=9.2.25$(id)')] + ls[1:],
])
def test_packages_that_cannot_be_read_are_unknown(mutate):
    assert P.parse_packages(sec(mutate(body('packages'))))['state'] == 'unknown'


def test_packages_without_dpkg_are_absent():
    r = P.parse_packages(sec([], rc=69))
    assert r['state'] == 'absent' and r['packages'] == {}


def test_modules_take_the_newest_release_by_number():
    r = P.parse_modules(sec(body('modules')))
    assert r['running'] == '7.0.14-26-pve' and r['running_ok'] is True
    # 7.0.14 is newer than 7.0.6, though it sorts before it as text
    assert r['newest'] == '7.0.14-26-pve' and r['newest_ok'] is True


def test_a_newest_kernel_without_ocfs2_and_a_running_one_without_modules():
    r = P.parse_modules(sec(['running 7.0.14-26-pve', 'kmod 7.0.14-26-pve 1 1', 'kmod 7.1.0-1-pve 1 0']))
    assert r['newest'] == '7.1.0-1-pve' and r['newest_ok'] is False and r['running_ok'] is True
    r = P.parse_modules(sec(['running 7.0.99-1-pve', 'kmod 7.0.14-26-pve 1 1']))
    assert r['running_ok'] is False
    r = P.parse_modules(sec(['running 7.0.14-26-pve', 'kmod 7.0.14-26-pve 1 1', 'more']))
    assert r['newest'] is None and r['newest_ok'] is None


def test_modules_with_an_odd_line_are_unknown():
    assert P.parse_modules(sec(['running 7.0.14-26-pve', 'kmod 7.0.14-26-pve 1 yes']))['state'] == 'unknown'
    assert P.parse_modules(sec(['kmod 7.0.14-26-pve 1 1']))['state'] == 'unknown'


# --- o2cb ---------------------------------------------------------------------------------

def test_cluster_conf_with_its_stanzas_and_hash():
    r = P.parse_cluster_conf(sec(body('cluster_conf')))
    assert r['present'] is True and len(r['sha256']) == 64
    assert r['parsed']['clusters'] == [{'name': CLUSTER, 'heartbeat_mode': 'global', 'node_count': '3'}]
    assert [h['region'] for h in r['parsed']['heartbeats']] == REGIONS
    assert [(n['name'], n['number'], n['ip_address']) for n in r['parsed']['nodes']] == [
        ('node1', '1', '192.0.2.11'), ('node2', '2', '192.0.2.12'), ('node3', '3', '192.0.2.13')]


def test_cluster_conf_absent_and_unreadable():
    r = P.parse_cluster_conf(sec(['absent']))
    assert r['state'] == 'ok' and r['present'] is False
    # a file that is no cluster.conf is there, but not something to read values from
    r = P.parse_cluster_conf(sec(body('cluster_conf') + ['~~end pp-ocfs2-probe', 'rm -rf /']))
    assert r['state'] == 'ok' and r['parsed'] is None and r['parse_error']
    assert P.parse_cluster_conf(sec(['present nothex'] + body('cluster_conf')[1:]))['state'] == 'unknown'
    assert P.parse_cluster_conf(sec([]))['state'] == 'unknown'


@pytest.mark.parametrize('key,nth,value', [
    ('name', 0, '<b>x</b> $(reboot)'),            # the cluster's name
    ('name', 0, 'pp' + 'a' * 15),                 # o2cb takes 16 characters
    ('heartbeat_mode', 0, 'global; id'),
    ('region', 2, '../../dm-3'),
    ('cluster', 4, 'ppq7w2e9r4t1 x'),            # the cluster of a node stanza
    ('number', 1, 'one'),
    ('name', 2, 'node2\rnode9'),                 # a node's name
    ('name', 3, 'node3 `id`'),
])
def test_cluster_conf_with_a_name_o2cb_would_not_take_gives_no_values(key, nth, value):
    lines = body('cluster_conf')
    at = [k for k, ln in enumerate(lines) if ln.startswith(f'\t{key} = ')][nth]
    lines[at] = f'\t{key} = {value}'
    r = P.parse_cluster_conf(sec(lines))
    assert r['state'] == 'ok' and r['present'] is True and r['parsed'] is None
    assert 'o2cb' in r['parse_error'] and len(r['sha256']) == 64


def test_o2cb_defaults_with_all_seven_keys():
    r = P.parse_o2cb_conf(sec(body('o2cb_conf')))
    assert r['present'] is True and r['sysconfig'] is False
    assert sorted(r['values']) == sorted(P.O2CB_KEYS)
    assert r['values']['O2CB_HEARTBEAT_THRESHOLD'] == '61' and r['values']['O2CB_BOOTCLUSTER'] == CLUSTER
    r = P.parse_o2cb_conf(sec(['default 1', 'kv O2CB_ENABLED="false"', 'sysconfig 1']))
    assert r['values'] == {'O2CB_ENABLED': 'false'} and r['sysconfig'] is True
    assert P.parse_o2cb_conf(sec(['default 1', 'kv O2CB_ENABLED=true']))['state'] == 'unknown'


def test_configfs_clusters_nodes_and_regions():
    r = P.parse_configfs(sec(body('configfs')))
    assert r['available'] is True
    c = r['clusters'][CLUSTER]
    assert c['hb_mode'] == 'global' and c['dead_threshold'] == 61 and c['fence_method'] == 'reset'
    assert c['idle_timeout_ms'] == 60000 and c['keepalive_delay_ms'] == 2000
    assert c['nodes']['node1'] == {'num': 1, 'ip': '192.0.2.11', 'port': 7777, 'local': True}
    assert c['nodes']['node2']['local'] is False
    assert sorted(c['regions']) == REGIONS
    assert c['regions'][REGIONS[0]] == {'dev': dm_of(1, HB[0]), 'blocks': 255, 'pid': 4221,
                                        'start_block': 2184, 'block_bytes': 512}


def test_configfs_without_the_node_manager_and_a_region_not_started():
    r = P.parse_configfs(sec(['configfs 0']))
    assert r['state'] == 'ok' and r['available'] is False and r['clusters'] == {}
    r = P.parse_configfs(sec(['configfs 1', f'cluster {CLUSTER}', f'region {CLUSTER} {REGIONS[0]} - - - - -']))
    assert r['clusters'][CLUSTER]['regions'][REGIONS[0]]['dev'] is None


@pytest.mark.parametrize('line', [
    f'node {CLUSTER} node9 1 192.0.2.300 7777 0',             # no IPv4 address
    f'node {CLUSTER} node9 255 192.0.2.19 7777 0',            # past o2cb's 254
    f'node {CLUSTER} node?x 9 192.0.2.19 7777 0',
    'cluster pp?$(reboot)',
    f'region {CLUSTER} NOT-A-UUID dm-1 255 1 2184 512',
    f'attr {CLUSTER} hb_dead_threshold sixty',
    'node othercluster node1 1 192.0.2.11 7777 1',            # a node of a cluster never listed
    f'mystery {CLUSTER} 1 2',                                 # a kind the script never prints
    f'attr {CLUSTER} hb_mode',                                # a line short of its value
])
def test_configfs_with_a_line_that_is_not_the_scripts_is_unknown(line):
    r = P.parse_configfs(sec(body('configfs') + [line]))
    assert r['state'] == 'unknown' and r['clusters'] == {}


def test_o2hb_regions_and_nodes():
    r = P.parse_o2hb(sec(body('o2hb')))
    assert r['live_regions'] == [0, 1, 2] and r['quorum_regions'] == [0, 1, 2]
    assert r['failed_regions'] == [] and r['livenodes'] == [1, 2, 3]
    assert r['regions'][REGIONS[1]] == {'num': 1, 'elapsed_ms': 1004, 'pinned': 0, 'livenodes': [1, 2, 3]}
    r = P.parse_o2hb(sec(body('o2hb', failed='2', quorum='0 1')))
    assert r['failed_regions'] == [2] and r['quorum_regions'] == [0, 1]


def test_o2hb_a_file_that_could_not_be_read_is_none_not_empty():
    lines = [ln if not ln.startswith('failed_regions') else 'failed_regions ?' for ln in body('o2hb')]
    r = P.parse_o2hb(sec(lines))
    assert r['state'] == 'ok' and r['failed_regions'] is None
    # with o2hb there, every one of the four files has to answer
    lines = [ln for ln in body('o2hb') if not ln.startswith('livenodes')]
    assert P.parse_o2hb(sec(lines))['state'] == 'unknown'
    r = P.parse_o2hb(sec(['debugfs 0', 'o2hb 0']))
    assert r['state'] == 'ok' and r['available'] is False and r['failed_regions'] is None


def test_o2hb_tells_the_o2net_peers_a_node_is_connected_to():
    assert P.parse_o2hb(sec(body('o2hb')))['connected'] == [2, 3]
    assert P.parse_o2hb(sec(body('o2hb', i=2)))['connected'] == [1, 3]
    assert P.parse_o2hb(sec(body('o2hb', connected='3')))['connected'] == [3]
    assert P.parse_o2hb(sec(body('o2hb', connected='')))['connected'] == []
    # not readable, or a kernel without the file: unknown, not "connected to nobody"
    assert P.parse_o2hb(sec(body('o2hb', connected='?')))['connected'] is None
    r = P.parse_o2hb(sec([ln for ln in body('o2hb') if not ln.startswith('connected')]))
    assert r['state'] == 'ok' and r['connected'] is None
    assert P.parse_o2hb(sec(body('o2hb') + ['connected = 2']))['state'] == 'unknown'
    assert P.parse_o2hb(sec(body('o2hb', connected='2 300')))['state'] == 'unknown'


def test_o2hb_with_a_number_out_of_range_is_unknown():
    assert P.parse_o2hb(sec(body('o2hb', failed='99')))['state'] == 'unknown'
    assert P.parse_o2hb(sec(body('o2hb', livenodes='1 two')))['state'] == 'unknown'


# --- units, mounts, fs_state ------------------------------------------------------------------

def test_units_instances_dropins_sysctl_and_fstrim():
    r = P.parse_units(sec(body('units')))
    assert r['units']['ocfs2.service'] == {'enabled': 'masked', 'active': 'inactive'}
    assert r['units']['fstrim.timer']['enabled'] == 'enabled'
    assert r['instances']['ocfsdata']['active'] == 'active' and r['instances_known'] is True
    assert r['dropins'] == {'o2cb': True, 'ocfs2': True}
    assert r['sysctl'] == {'panic_on_oops': 1, 'panic': 30}
    assert r['fstrim_last'].startswith('Sat 2026-11-28')


def test_units_that_systemctl_did_not_list():
    lines = [ln.replace('inst_rc 0', 'inst_rc 1') for ln in body('units')]
    assert P.parse_units(sec(lines))['instances_known'] is False
    lines = [ln.replace('unit fstrim.timer enabled active', 'unit fstrim.timer - inactive') for ln in body('units')]
    assert P.parse_units(sec(lines))['units']['fstrim.timer']['enabled'] is None


@pytest.mark.parametrize('mutate', [
    lambda ls: [ln for ln in ls if not ln.startswith('unit o2cb')],
    lambda ls: [ln for ln in ls if ln != 'inst_rc 0'],
    lambda ls: ls + ['inst pegaprox-ocfs2@../../etc.service loaded active exited enabled'],
    lambda ls: ls + ['unit sshd.service enabled active'],
])
def test_units_with_a_missing_or_strange_line_are_unknown(mutate):
    assert P.parse_units(sec(mutate(body('units'))))['state'] == 'unknown'


def test_mounts_with_options_and_df_numbers():
    r = P.parse_mounts(sec(body('mounts')))
    m = r['mounts'][0]
    assert m['target'] == '/mnt/pve/ocfsdata' and m['source'] == f'/dev/mapper/{DATA}'
    assert m['maj_min'] == f"252:{dm_of(1, DATA).split('-')[1]}" and m['check'] == 'ok'
    assert m['options']['localalloc_mb'] == 4096 and m['options']['read_only'] is False
    assert m['options']['errors'] == 'remount-ro' and m['options']['heartbeat'] == 'global'
    assert (m['size_bytes'], m['used_bytes'], m['avail_bytes']) == (107374182400, 14600372224, 92773810176)


def test_a_mount_that_hangs_reads_hanging_not_mounted():
    r = P.parse_mounts(sec(body('mounts', check='hanging')))
    assert r['state'] == 'ok' and r['mounts'][0]['check'] == 'hanging' and r['mounts'][0]['size_bytes'] is None


def test_a_read_only_mount():
    r = P.parse_mounts(sec(body('mounts', mount_opts='ro,noatime,heartbeat=global,errors=remount-ro')))
    assert r['mounts'][0]['options']['read_only'] is True and r['mounts'][0]['options']['localalloc_mb'] is None


def test_a_hostile_mountpoint_is_read_back_but_never_checked():
    raw = r'/mnt/a\x20b$(reboot)\x0a~~end\x20pp-ocfs2-probe;\x60id\x60'
    r = P.parse_mounts(sec([f'mount {raw} /dev/sdz 8:250 rw,heartbeat=global', 'check skipped', 'mounts 1']))
    m = r['mounts'][0]
    assert m['target'] == '/mnt/a b$(reboot)\n~~end pp-ocfs2-probe;`id`' and m['check'] == 'skipped'
    assert m['target_raw'] == raw


@pytest.mark.parametrize('lines', [
    ['mount /mnt/pve/x /dev/sdz 8:250 rw', 'check rc 0', 'mounts 1'],          # rc 0 without stat and df
    ['mount /mnt/pve/x /dev/sdz 8:250 rw', 'check | directory', 'check rc 1', 'mounts 1'],
    ['mount /mnt/pve/x /dev/sdz 8:250 rw', 'check | file', 'check | 1 2 3', 'check rc 0', 'mounts 1'],
])
def test_a_check_that_did_not_say_directory_and_numbers_failed(lines):
    assert P.parse_mounts(sec(lines))['mounts'][0]['check'] == 'failed'


@pytest.mark.parametrize('lines', [
    ['mount /mnt/pve/x /dev/sdz 8:250 rw', 'mounts 1'],                           # no check at all
    ['mount /mnt/pve/x /dev/sdz 8:250 rw', 'check skipped', 'mounts 2'],
    ['mount /mnt/pve/x /dev/sdz 8:250 rw', 'check skipped'],                     # the count is missing
    ['check | directory', 'mounts 0'],
    ['mount relative /dev/sdz 8:250 rw', 'check skipped', 'mounts 1'],
    ['mount /mnt/pve/x /dev/sdz 8:250 rw', 'check skipped', 'check skipped', 'mounts 1'],
])
def test_a_mount_list_that_did_not_come_whole_is_unknown(lines):
    r = P.parse_mounts(sec(lines))
    assert r['state'] == 'unknown' and r['mounts'] == []


def test_no_ocfs2_mount_is_an_empty_list_only_with_its_count():
    assert P.parse_mounts(sec(['mounts 0'])) == {'state': 'ok', 'error': None, 'mounts': [], 'more': False}
    assert P.parse_mounts(sec([]))['state'] == 'unknown'


def test_fs_state_local_alloc_and_recovery():
    r = P.parse_fs_state(sec(body('fs_state', la_moves=6)))
    v = r['volumes'][DATA_UUID]
    assert v['device'] == f"252:{dm_of(1, DATA).split('-')[1]}" and v['label'] == 'ocfsdata'
    assert v['cluster_size'] == 1048576 and v['block_size'] == 4096
    assert v['la_size_bits'] == 4096 and v['la_default_bits'] == 4096 and v['la_state'] == 1
    assert v['la_win_moves'] == 6 and v['local_allocs'] == 21548 and v['recovery_nodes'] == []
    r = P.parse_fs_state(sec(body('fs_state', recovery='1 3')))
    assert r['volumes'][DATA_UUID]['recovery_nodes'] == [1, 3]
    r = P.parse_fs_state(sec(['debugfs 0', 'ocfs2 0']))
    assert r['state'] == 'ok' and r['available'] is False and r['volumes'] == {}
    assert P.parse_fs_state(sec(['debugfs 1', 'ocfs2 1', 'fs not-a-uuid']))['state'] == 'unknown'
    assert P.parse_fs_state(sec(['debugfs 1', 'ocfs2 1', '= Device => Id: 252,10']))['state'] == 'unknown'


def test_fs_state_features_tell_refcount_and_unwritten():
    v = P.parse_fs_state(sec(body('fs_state')))['volumes'][DATA_UUID]
    assert v['features'] == {'compat': 0x3, 'incompat': 0xF750, 'ro_compat': 0x1, 'refcount': True, 'unwritten': True}
    v = P.parse_fs_state(sec(body('fs_state', incompat='0xE750', rocompat='0x0')))['volumes'][DATA_UUID]
    assert v['features']['refcount'] is False and v['features']['unwritten'] is False
    # no hex number, no answer: unknown, never "the feature is off"
    for inc in ('F750', '0x', '0x1F7500000', '0xF75G'):
        f = P.parse_fs_state(sec(body('fs_state', incompat=inc)))['volumes'][DATA_UUID]['features']
        assert f['incompat'] is None and f['refcount'] is None and f['unwritten'] is True
    lines = [ln for ln in body('fs_state') if not ln.startswith('= Features')]
    assert P.parse_fs_state(sec(lines))['volumes'][DATA_UUID]['features'] is None


# --- iSCSI, FC, multipath ------------------------------------------------------------------

def test_iscsi_sessions_per_target_portal_and_iface():
    r = P.parse_iscsi(sec(body('iscsi')))
    assert [(s['target'].split(':')[1], s['portal'], s['sid']) for s in r['sessions']] == [
        ('san-ocfs2', '192.0.2.50:3260,1', 1), ('san-ocfs2', '192.0.2.51:3260,1', 3), ('san-lvm', '192.0.2.50:3260,1', 2)]
    assert {s['iface'] for s in r['sessions']} == {'default'}
    assert P.parse_iscsi(sec(['none']))['sessions'] == []
    assert P.parse_iscsi(sec(['Target: not-an-iqn (non-flash)']))['state'] == 'unknown'
    # a session whose SID never came
    assert P.parse_iscsi(sec(body('iscsi')[:7]))['state'] == 'unknown'


def test_iscsi_sysfs_sessions_devices_and_iface_records():
    r = P.parse_iscsi_sys(sec(body('iscsi_sys', ifaces=('pp0', 'pp1'))))
    assert r['sessions']['session1']['recovery_tmo'] == 5 and 'sdc' in r['sessions']['session1']['devices']
    assert r['sessions']['session2']['recovery_tmo'] == 120 and r['sessions']['session2']['devices'] == ['sdh']
    assert r['ifaces']['/var/lib/iscsi/ifaces'] == ['pp0', 'pp1'] and r['iface_dirs']['/etc/iscsi/ifaces'] is False
    lines = [ln for ln in body('iscsi_sys') if not ln.startswith('ifacedir /etc')]
    assert P.parse_iscsi_sys(sec(lines))['state'] == 'unknown'


def test_fc_remote_ports():
    r = P.parse_fc(sec(['fc 1', 'rport rport-0:0-1 Online 5 30 0x500a0981891b8dc5 0x500a0980891b8dc5',
                        'dev rport-0:0-1 sdb', 'rport rport-0:0-2 Not?Present off 2147483647 - -']))
    assert r['rports']['rport-0:0-1'] == {'port_state': 'Online', 'fast_io_fail_tmo': 5, 'dev_loss_tmo': 30,
                                          'port_name': '0x500a0981891b8dc5', 'node_name': '0x500a0980891b8dc5',
                                          'devices': ['sdb']}
    assert r['rports']['rport-0:0-2']['fast_io_fail_tmo'] is None and r['rports']['rport-0:0-2']['port_state'] == 'Not Present'
    assert r['rports']['rport-0:0-2']['node_name'] is None
    assert P.parse_fc(sec(['fc 0']))['rports'] == {}
    assert P.parse_fc(sec(['fc 1', 'rport rport-x Online 5 30 - -']))['state'] == 'unknown'
    # the names of the line before them: a line without them is no line of this probe
    assert P.parse_fc(sec(['fc 1', 'rport rport-0:0-1 Online 5 30']))['state'] == 'unknown'


@pytest.mark.parametrize('name', ['0x500A0981891B8DC5', '500a0981891b8dc5', '0x500a0981891b8dc', '0x500a0981891b8dc5;',
                                  'naa.500a0981891b8dc5'])
def test_an_fc_name_that_is_not_one_is_left_out(name):
    r = P.parse_fc(sec(['fc 1', f'rport rport-0:0-1 Online 5 30 {name} {name}']))
    assert r['state'] == 'ok' and r['rports']['rport-0:0-1']['port_name'] is None
    assert r['rports']['rport-0:0-1']['node_name'] is None


def test_multipath_through_the_same_reading_as_the_status():
    r = P.parse_multipath(sec(body('multipath')))
    assert r['running'] is True and r['managed_by_pve'] is False
    devs = {d['wwid']: d for d in r['devices']}
    assert devs[DATA]['active_paths'] == 2 and devs[DATA]['total_paths'] == 2
    assert devs[DATA]['size_bytes'] == 100 * 1024 ** 3 and devs[HB[0]]['dm_device'] == dm_of(1, HB[0])


@pytest.mark.parametrize('mutate', [
    lambda ls: [ln for ln in ls if ln != '#end'],
    lambda ls: [ln.replace('uid=0', 'uid=1000') for ln in ls],
    lambda ls: [ln for ln in ls if not ln.startswith('pvecfg')],
    lambda ls: [ln.replace('#paths_rc=0', '#paths_rc=1') for ln in ls],
    lambda ls: ls[:ls.index('#maps') + 1] + ['broken map line'] + ls[ls.index('#maps') + 1:],
])
def test_multipath_that_cannot_be_read_is_unknown_with_no_devices(mutate):
    r = P.parse_multipath(sec(mutate(body('multipath'))))
    assert r['state'] == 'unknown' and r['devices'] == []


def test_mp_extra_queueing_and_configuration():
    r = P.parse_mp_extra(sec(body('mp_extra')))
    assert r['queueing'][DATA] == {'kind': 'retry', 'checks': 6}
    assert r['config']['defaults']['polling_interval'] == '5' and r['config']['defaults']['find_multipaths'] == 'strict'
    for q, want in (('on', ('queue', None)), ('off', ('fail', 0)), ('-', ('undef', 0)), ('12 sec', ('counting', None))):
        got = P.parse_mp_extra(sec(body('mp_extra', queueing=q)))['queueing'][DATA]
        assert (got['kind'], got['checks']) == want
    assert P.parse_mp_extra(sec(['running 0']))['running'] is False
    lines = [ln.replace('q_rc 0', 'q_rc 1') for ln in body('mp_extra')]
    assert P.parse_mp_extra(sec(lines))['state'] == 'unknown'
    assert P.parse_mp_extra(sec(body('mp_extra', queueing='soon')))['state'] == 'unknown'


def test_blockdev_maps_paths_and_identity():
    r = P.parse_blockdev(sec(body('blockdev')))
    m = r['maps'][DATA]
    assert m['dm'] == dm_of(1, DATA) and m['size_bytes'] == 100 * 1024 ** 3 and m['discard_max_bytes'] == 268435456
    assert [(s['name'], s['state'], s['provisioning_mode']) for s in m['slaves']] == [('sdc', 'running', 'unmap'),
                                                                                    ('sdm', 'running', 'unmap')]
    assert m['slaves'][0]['vendor'] == 'EXAMPLE' and m['slaves'][0]['model'] == 'iSCSI Disk'
    assert m['slaves'][0]['serial'] == '0000000000d0001' and m['holders'] == []
    assert f"252:{dm_of(1, DATA).split('-')[1]}" in r['mounted'] and r['swaps'] == ['/dev/dm-1']


def test_blockdev_alua_state_of_each_path():
    r = P.parse_blockdev(sec(body('blockdev', alua={'sdm': ('alua', 'active/non-optimized', '1'),
                                                     'sdd': ('-', '-', '-')})))
    sl = {s['name']: s for m in r['maps'].values() for s in m['slaves']}
    assert (sl['sdc']['dev_t'], sl['sdc']['dh_state'], sl['sdc']['access_state'], sl['sdc']['preferred']) == \
        ('8:32', 'alua', 'active/optimized', 0)
    assert sl['sdm']['access_state'] == 'active/non-optimized' and sl['sdm']['preferred'] == 1
    assert (sl['sdd']['dh_state'], sl['sdd']['access_state'], sl['sdd']['preferred']) == (None, None, None)


@pytest.mark.parametrize('line', [
    'alua {dm} sdc 8:32 alua active/optimized',                 # a field missing
    'alua {dm} sdc 8:32 alua active/optimized 0 extra',
    'alua {dm} sdz 8:250 alua active/optimized 0',              # no such path of the map
    'alua {dm} sdc 8:32 alua Active/Optimized 0',
    'alua {dm} sdc eight alua active/optimized 0',
    'alua {dm} sdc 8:32 alua active/optimized 2',
])
def test_an_alua_line_that_is_not_the_scripts_makes_blockdev_unknown(line):
    r = P.parse_blockdev(sec(body('blockdev')[:-1] + [line.format(dm=dm_of(1, DATA)), 'done']))
    assert r['state'] == 'unknown' and r['maps'] == {}


@pytest.mark.parametrize('mutate', [
    lambda ls: [ln for ln in ls if ln != 'done'],
    lambda ls: ls[:1] + ['slave dm-999 sdz running unmap'] + ls[1:],
    lambda ls: ls[:1] + [f'map {dm_of(1, DATA)} {DATA} 252:7 lots 0'] + ls[1:],
    lambda ls: ls + ['after the end'],
])
def test_blockdev_that_did_not_come_whole_is_unknown(mutate):
    r = P.parse_blockdev(sec(mutate(body('blockdev'))))
    assert r['state'] == 'unknown' and r['maps'] == {}


# --- kernel messages, firewall, net, pegaprox files -------------------------------------------

def test_kernel_messages_counted_by_kind():
    extra = ['2026-11-28T22:10:01,000000+01:00 (kvm,4711,0):ocfs2_dio_end_io:2419 ERROR: Direct IO failed, bytes = -5',
             '2026-11-28T22:10:02,000000+01:00 I/O error, dev dm-10, sector 2048 op 0x1:(WRITE) flags 0x800',
             '2026-11-28T22:10:03,000000+01:00 OCFS2: ERROR (device dm-10): ocfs2_validate_inode_block: bad inode',
             '2026-11-28T22:10:04,000000+01:00 dm-10: attempt to access beyond end of device']
    r = P.parse_kmsg(sec(body('kmsg', kmsg_extra=extra)))
    c = r['counts']
    assert c['direct_io_failed'] == 1 and c['dm_io_error'] == 1 and c['ocfs2_error'] == 1 and c['beyond_end'] == 1
    assert c['o2hb'] == 2 and 'Direct IO failed' in r['last']['direct_io_failed']
    # what the io_uring probe of a datastore job leaves is no guest disk failing
    probe = '2026-11-28T22:11:00,000000+01:00 (qemu-io,596806,0):ocfs2_dio_end_io:2419 ERROR: Direct IO failed, bytes = -5'
    r = P.parse_kmsg(sec(body('kmsg', kmsg_extra=extra + [probe, probe])))
    assert r['counts']['direct_io_failed'] == 1 and r['counts']['probe_direct_io'] == 2
    assert '(kvm,4711,0)' in r['last']['direct_io_failed']
    assert P.parse_kmsg(sec(body('kmsg', kmsg_extra=[probe])))['counts']['direct_io_failed'] == 0
    # without its own last line the log was not read to its end
    assert P.parse_kmsg(sec(body('kmsg')[:-1]))['state'] == 'unknown'
    assert P.parse_kmsg(sec(body('kmsg')[:-1] + ['~~klog 1']))['state'] == 'unknown'
    assert P.parse_kmsg(sec(['~~klog 0']))['counts']['direct_io_failed'] == 0


def test_kernel_lines_of_heartbeat_o2net_and_the_array_have_kinds_of_their_own():
    extra = [
        '2026-11-30T23:44:02,118020+01:00 (o2hb-A0000000,2213,0):o2hb_bio_end_io:276 ERROR: IO Error 10',
        '2026-11-30T23:44:02,118100+01:00 (o2hb-A0000000,2213,0):o2hb_do_disk_heartbeat:1186 ERROR: status = -5',
        '2026-11-30T23:44:04,000000+01:00 o2hb_bio_end_io: ERROR: IO Error 10',
        '2026-11-30T21:10:00,000000+01:00 (o2hb-A0000000,2213,1):o2hb_check_own_slot:590 ERROR: Another node is '
        'heartbeating on device (dm-7): expected(1:0x5f3a, 0x2c1b), ondisk(2:0x5f3b, 0x2c1b)',
        '2026-11-30T21:10:02,000000+01:00 (o2hb-A0000000,2213,1):o2hb_check_own_slot:590 ERROR: Heartbeat sequence '
        'mismatch on device (dm-7): expected(1:0x5f3a, 0x2c1b), ondisk(1:0x5f3a, 0x2c1c)',
        '2026-11-30T21:11:00,000000+01:00 o2hb: node 2 hb write hung for 60s on region A0000000000000000000000000000002 '
        '(dm-9).',
        '2026-11-30T21:11:30,000000+01:00 o2hb: all nodes hb write hung, maybe region A0000000000000000000000000000002 '
        '(dm-9) is down.',
        '2026-11-30T21:12:00,000000+01:00 (kworker/1:1,88,1):o2hb_write_timeout:270 ERROR: Heartbeat write timeout to '
        'device dm-9 after 120000 milliseconds',
        '2026-11-28T21:41:30,000000+01:00 o2net: Connection to node node2 (num 2) at 192.0.2.12:7777 has been idle '
        'for 60.736 secs.',
        '2026-11-28T21:42:30,000000+01:00 o2net: No connection established with node 2 after 60.0 seconds, check '
        'network and cluster configuration.',
        '2026-11-30T21:20:00,000000+01:00 sd 7:0:0:1: Warning! Received an indication that the LUN reached a thin '
        'provisioning soft threshold.',
        '2026-11-30T21:30:00,000000+01:00 sd 7:0:0:1: [sdc] tag#12 ASC=0x27 ASCQ=0x7',
        '2026-11-30T21:40:00,000000+01:00 sd 7:0:0:1: [sdm] tag#3 Add. Sense: Logical unit not supported',
    ]
    c = P.parse_kmsg(sec(body('kmsg', kmsg_extra=extra)))['counts']
    assert (c['hb_io_error'], c['hb_other_node'], c['hb_write_hung'], c['hb_all_hung'], c['hb_write_timeout']) == \
        (3, 2, 1, 1, 1)
    assert (c['o2net_idle'], c['o2net_no_conn'], c['thin_soft_threshold'], c['thin_space_exhausted'],
            c['lun_lost_permanently']) == (1, 1, 1, 1, 1)
    # what the kinds above took is not counted again as plain o2hb or o2net
    assert c['o2hb'] == 2 and c['o2net'] == 1 and c['ocfs2_error'] == 0
    assert P.kmsg_device(extra[-1]) == 'sdm' and P.kmsg_device(extra[3]) == 'dm-7'
    assert P.kmsg_device('critical space allocation error, dev dm-12, sector 8') == 'dm-12'
    assert P.kmsg_device('o2net: Connection to node node2') is None and P.kmsg_device(None) is None


def test_a_heartbeat_line_of_its_own_node_is_no_collision():
    ok = '2026-11-30T21:10:00,000000+01:00 o2hb: Heartbeat started on region A0000000000000000000000000000001 (dm-7)'
    c = P.parse_kmsg(sec(body('kmsg', kmsg_extra=[ok])))['counts']
    assert c['hb_other_node'] == 0 and c['hb_io_error'] == 0 and c['o2hb'] == 3


def test_firewall_status_among_plugin_noise():
    r = P.parse_fw_status(sec(['Plugin "PVE::Storage::Custom::X" is implementing an older storage API',
                               'Status: enabled/running']))
    assert r['enabled'] is True and r['running'] is True
    assert P.parse_fw_status(sec(['Status: stopped']))['running'] is False
    assert P.parse_fw_status(sec(['nothing useful']))['state'] == 'unknown'


def test_cluster_firewall_ipsets_and_rules():
    lines = ['present', '[OPTIONS]', 'enable: 1', '', f'[IPSET pegaprox-ocfs2-{CLUSTER}] # o2net',
             '192.0.2.11', '192.0.2.12 # node2', '', '[RULES]',
             f'IN ACCEPT -source +pegaprox-ocfs2-{CLUSTER} -p tcp -dport 7777 -log nolog',
             '|IN ACCEPT -source +other -p tcp -dport 22', 'GROUP management']
    r = P.parse_cluster_fw(sec(lines))
    fw = r['parsed']
    assert r['present'] is True and fw['options'] == {'enable': '1'}
    assert fw['ipsets'][f'pegaprox-ocfs2-{CLUSTER}'] == ['192.0.2.11', '192.0.2.12']
    assert fw['rules'][0]['enabled'] is True and fw['rules'][0]['dport'] == '7777'
    assert fw['rules'][1]['enabled'] is False
    assert P.parse_cluster_fw(sec(['absent']))['present'] is False
    assert P.parse_cluster_fw(sec(['unreadable']))['state'] == 'unknown'
    assert P.parse_cluster_fw(sec([]))['state'] == 'unknown'


def test_net_addresses_and_what_carries_them():
    r = P.parse_net(sec(body('net')))
    assert r['addrs']['192.0.2.11'] == 'vmbr0' and r['ifaces']['bond0'] == {'kind': 'bond', 'lower': ['eno1', 'eno2']}
    assert r['listen_7777'] == 1
    assert P.parse_net(sec([ln for ln in body('net') if ln != 'addr_rc 0']))['state'] == 'unknown'
    assert P.parse_net(sec(body('net') + ['addr eth0 999.1.1.1/24']))['state'] == 'unknown'


def test_pegaprox_files_on_the_node():
    r = P.parse_pp_conf(sec(body('pp_conf')))
    assert r['files']['domain.conf']['CLUSTER'] == CLUSTER and r['files']['ocfsdata.conf']['WWID'] == DATA
    assert P.parse_pp_conf(sec(['dir 0']))['files'] == {}
    assert r['results'] == {} and P.parse_pp_conf(sec(['dir 0']))['results'] == {}


def test_a_long_region_list_is_read_whole_and_a_longer_value_is_unknown():
    uuids = ','.join(f'{k:032X}' for k in range(32))
    wwids = ','.join(f'36001405{k:025x}' for k in range(32))
    hashes = ','.join(['a' * 64, 'b' * 64])
    r = P.parse_pp_conf(sec(body('pp_conf', conf_extra={'domain.conf': {
        'REGION_UUIDS': uuids, 'HB_WWIDS': wwids, 'CONF_SHA256': hashes, 'TARGETS': 'x' * P.PP_VALUE_MAX}})))
    d = r['files']['domain.conf']
    assert d['REGION_UUIDS'] == uuids and d['HB_WWIDS'] == wwids and d['CONF_SHA256'] == hashes
    assert len(d['TARGETS']) == P.PP_VALUE_MAX
    # one character more is not a value PegaProx wrote: unknown, never the first 4096 of it
    r = P.parse_pp_conf(sec(body('pp_conf', conf_extra={'domain.conf': {'HB_WWIDS': wwids + ',' + 'y' * 4000}})))
    assert r['state'] == 'ok' and r['files']['domain.conf']['HB_WWIDS'] is None


def test_node_files_the_probe_had_to_cut_make_the_part_unknown():
    assert P.parse_pp_conf(sec(body('pp_conf') + ['cut']))['state'] == 'unknown'
    assert P.parse_pp_conf(sec(['dir 1', 'kv CLUSTER=x']))['state'] == 'unknown'
    assert P.parse_pp_conf(sec(['dir 1', 'file a.conf', 'kv CLUSTER=x', 'stray']))['state'] == 'unknown'


# --- what only the full probe reads ------------------------------------------------------------

def test_signatures_per_map():
    r = P.parse_signatures(sec(body('signatures')))
    data = r['maps'][dm_of(1, DATA)]
    assert data['wipefs'] == {'state': 'ok', 'rows': [{'device': dm_of(1, DATA), 'offset': '0x2000', 'type': 'ocfs2'}]}
    assert data['blkid']['values']['TYPE'] == 'ocfs2' and data['blkid']['values']['UUID'] == dashed(DATA_UUID)
    thick = r['maps'][dm_of(1, THICK)]
    assert thick['wipefs']['rows'][0]['type'] == 'LVM2_member'
    free = r['maps'][dm_of(1, FREE)]
    assert free == {'wipefs': {'state': 'ok', 'rows': []}, 'blkid': {'state': 'ok', 'values': {}}}


def test_a_signature_read_that_hangs_or_breaks_off():
    def hang(dm):
        return ['wipefs hanging', 'blkid | ', 'blkid rc 2']
    r = P.parse_signatures(sec(body('signatures', free_sig=hang)))
    assert r['maps'][dm_of(1, FREE)]['wipefs']['state'] == 'hanging'

    def broke(dm):
        return ['wipefs | ', 'wipefs rc 0', 'blkid noend']
    r = P.parse_signatures(sec(body('signatures', free_sig=broke)))
    assert r['maps'][dm_of(1, FREE)]['blkid']['state'] == 'failed'
    r = P.parse_signatures(sec(['late dm-12', 'done']))
    assert r['late'] == ['dm-12'] and r['maps'] == {}
    assert P.parse_signatures(sec(body('signatures')[:-1]))['state'] == 'unknown'

    def garbage(dm):
        return ['wipefs | dm-12 notanoffset ocfs2', 'wipefs rc 0', 'blkid rc 2']
    assert P.parse_signatures(sec(body('signatures', free_sig=garbage)))['state'] == 'unknown'


def test_pvs_and_a_pvs_that_hangs():
    r = P.parse_pvs(sec(body('pvs')))
    assert {(p['dev'], p['vg']) for p in r['pvs']} == {(dm_of(1, THICK), 'thickvg'), ('sda3', 'pve'), ('sdh', 'sharedvg')}
    assert P.parse_pvs(sec(['pvs hanging']))['state'] == 'unknown'
    assert P.parse_pvs(sec(['pvs | pv sda3 pve', 'pvs rc 5']))['state'] == 'unknown'
    assert P.parse_pvs(sec(['pvs | something else', 'pvs rc 0']))['state'] == 'unknown'


@pytest.mark.parametrize('raw,want', [
    ('ocfsdata', 'ocfsdata'), (' san one ', 'san one'), ('', None), ('<b>\x07', None), ('a\tb', None),
    ('x' * 64, 'x' * 64), ('x' * 65, None), ('caf\u00e9', None),
])
def test_a_filesystem_label_is_kept_only_as_printable_text(raw, want):
    assert P.label(raw) == want
    lines = body('fs_state')
    i = next(k for k, ln in enumerate(lines) if ln.startswith('= Device'))
    lines[i] = lines[i].split('Label: ')[0] + 'Label: ' + raw
    assert P.parse_fs_state(sec(lines))['volumes'][DATA_UUID]['label'] == want


def test_mounted_ocfs2_rows_by_header_columns():
    r = P.parse_ocfs2_devs(sec(body('ocfs2_devs')))
    rows = r['rows']
    assert {(x['device'], x['uuid']) for x in rows if x['label'] == 'ocfsdata'} == {
        ('/dev/sdc', DATA_UUID), ('/dev/sdm', DATA_UUID), (f'/dev/mapper/{DATA}', DATA_UUID)}
    assert all(x['global'] and x['cluster'] == CLUSTER and x['stack'] == 'o2cb' for x in rows)


def test_mounted_ocfs2_a_volume_without_global_heartbeat_has_an_empty_flag():
    head = mounted_ocfs2_text(1)[0]
    s, c, f, u, lab = (head.find(h) for h in ('Stack', 'Cluster', 'F ', 'UUID', 'Label'))
    dev = '/dev/mapper/sharedvg-vm--900--ocfs'
    line = f"{dev:<{s}}{'o2cb':<{c - s}}{'localcl':<{f - c}}{'':<{u - f}}{'C0000000000000000000000000000007':<{lab - u}}local label"
    rows = P.parse_mounted_ocfs2_lines([head, line])
    assert rows[0]['global'] is False and rows[0]['cluster'] == 'localcl' and rows[0]['label'] == 'local label'
    with pytest.raises(P._Odd):
        P.parse_mounted_ocfs2_lines([head, '/dev/sdx  o2cb  x  G  nothex  lab'])
    assert P.parse_ocfs2_devs(sec(['scan hanging']))['state'] == 'unknown'


def test_region_labels_are_read_from_each_device_and_strictly():
    r = P.parse_hb_labels(sec(body('hb_labels')))
    assert r['state'] == 'ok' and r['regions'][REGIONS[2]] == {'dev': dm_of(1, HB[2]), 'label': f'{CLUSTER}-hb3',
                                                               'read': True}
    head = body('hb_labels')[:4]
    # not read: skipped, a scan that hung or failed, or a row of another volume on the device
    other = head[:1] + [ln.replace(REGIONS[0], 'C0000000000000000000000000000009') for ln in head[1:]]
    for lines in ([f'skip {REGIONS[0]}'], [head[0], 'scan hanging'], [head[0], 'scan rc 1'], other):
        got = P.parse_hb_labels(sec(lines))
        assert got['state'] == 'ok' and got['regions'][REGIONS[0]]['read'] is False, lines
    for bad in (head + head, [f'region {REGIONS[0]} sdc'], [f'region nothex {dm_of(1, HB[0])}'], ['scan rc 0'],
                [f'skip {REGIONS[0]} x']):
        assert P.parse_hb_labels(sec(bad))['state'] == 'unknown', bad
    assert P.parse_hb_labels(sec([])) == dict(P.parse_hb_labels(sec([])), state='ok', regions={})


def test_unknown_sections_do_not_share_their_empty_lists():
    a, b = P.parse_pvs(None), P.parse_pvs(None)
    a['pvs'].append({'dev': 'sdx', 'vg': 'x'})
    assert b['pvs'] == [] and P.parse_pvs(None)['pvs'] == []
    c = P.parse_units(sec(['garbage']))
    c['units']['x'] = 1
    assert P.parse_units(sec(['garbage']))['units'] == {}


def test_multipathd_answering_ok_for_no_maps_is_an_empty_queueing_list():
    r = P.parse_mp_extra(sec(['running 1', 'q ok', 'q_rc 0', 'cfg defaults polling_interval 5', 'cfg_rc 0']))
    assert r['state'] == 'ok' and r['queueing'] == {}
