"""The cetrafs status (core/cetrafs.py): what the read-only node script prints, how strictly it
is read, and the items that come of it.

A key the script did not print is unknown, never fine: a missing module line must not read as
"the module is there", and a cut answer must not read as a node with fewer mounts than it has.
The kernel range is 7.0 to 7.3, as DKMS builds it; what a node boots next comes from the OCFS2
probe's own reader.

MK Dec 2026
"""
import shutil
import subprocess

import pytest

from pegaprox.core import cetrafs, ocfs2_probe

KERNEL = '7.0.14-26-pve'


def answer(drop=(), extra=(), **over):
    """A status answer as the script prints it for a node with everything in place."""
    single = {
        'pve': '9', 'kernel': KERNEL, 'pkg.cetrafs-dkms': '0.11.1', 'pkg.cetrafs-tools': '0.11.1',
        'pkg.pve-storage-cetrafs': '0.4.2', 'pkg.pve-storage-cetrafs-ui': '-', 'source': 'pegaprox',
        'keyring': 'yes', 'plugin': 'yes', 'dkms_rc': '0', 'module': 'yes', 'module_version': '0.11.1',
        'param.stale_secs': '120', 'param.hb_interval_secs': '15', 'mounts_rc': '0', 'cfg_rc': '0', 'boot_rc': '0',
    }
    multi = {
        'dkms': [f'cetrafs/0.11.1, {KERNEL}, x86_64: installed'],
        'mount': ['dm-3 /mnt/pve/san1'],
        'info_rc': ['dm-3 0'],
        'info': ['dm-3 fenced no', 'dm-3 stopped no', 'dm-3 corruptions 0'],
        'cfg': ['san1'],
        'boot': [f'running {KERNEL}', 'nextpin -', f'pin {KERNEL}', 'grubdefault 0', 'grubenv - -',
                 f'kernel {KERNEL} 1 -', 'done'],
    }
    for k, v in over.items():
        k = k.replace('__', '.').replace('_dash_', '-')
        (multi if isinstance(v, list) else single)[k] = v
    lines = [cetrafs.HEADER]
    lines += [f'{k}={v}' for k, v in single.items() if k not in drop]
    for k, vals in multi.items():
        if k not in drop:
            lines += [f'{k}={v}' for v in vals]
    lines += list(extra)
    lines.append(cetrafs.SENTINEL)
    return '\n'.join(lines) + '\n'


def facts(out=None, node='n1'):
    return cetrafs.node_facts(node, answer() if out is None else out)


STORAGE = {'storage': 'san1', 'type': 'cetrafs', 'cetrafs-device': '/dev/mapper/san1', 'path': '/mnt/pve/san1'}


def codes(res):
    return sorted((i['code'], i['node']) for i in res['items'])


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
    assert f['packages']['pve-storage-cetrafs-ui'] == {'installed': False, 'version': None}
    assert f['plugin'] is True and f['keyring'] is True and f['apt_source'] == 'pegaprox'
    assert f['module'] == {'loaded': True, 'version': '0.11.1'}
    assert f['params'] == {'stale_secs': 120, 'hb_interval_secs': 15}
    assert f['dkms']['running'] is True
    assert f['next_kernel'] == KERNEL and f['next_kernel_source'] == 'pin'
    assert f['mounts'] == [{'device': 'dm-3', 'target': '/mnt/pve/san1', 'fenced': False, 'stopped': 'no',
                            'corruptions': 0}]
    assert f['storage_cfg'] == ['san1']


def test_an_answer_without_its_end_line_is_no_answer():
    cut = answer().replace(cetrafs.SENTINEL + '\n', '')
    f = facts(cut)
    assert f == {'node': 'n1', 'readable': False, 'error': 'the answer did not come to its end'}


def test_an_answer_without_its_header_is_no_answer():
    assert facts(answer().replace(cetrafs.HEADER, 'hello'))['readable'] is False
    assert facts('')['readable'] is False
    assert cetrafs.node_facts('n1', None)['readable'] is False


def test_a_banner_before_the_header_is_not_part_of_the_answer():
    f = facts('module=no\nplugin=no\n' + answer())
    assert f['readable'] and f['plugin'] is True and f['module']['loaded'] is True


def test_garbage_and_unknown_keys_are_left_out():
    f = facts(answer(extra=['garbage', '=yes', 'no key here', 'evil=rm -rf /', 'Plugin=no', 'module yes',
                            '\x1b[31mplugin=no']))
    assert f['readable'] and f['plugin'] is True and f['module']['loaded'] is True


def test_a_key_said_twice_is_unknown():
    f = facts(answer(extra=['plugin=no', 'kernel=6.8.12-4-pve']))
    assert f['plugin'] is None
    assert f['kernel'] is None and f['kernel_supported'] is None


@pytest.mark.parametrize('key,field', [
    ('plugin', lambda f: f['plugin']),
    ('module', lambda f: f['module']['loaded']),
    ('kernel', lambda f: f['kernel_supported']),
    ('keyring', lambda f: f['keyring']),
    ('source', lambda f: f['apt_source']),
    ('pve', lambda f: f['pve_major']),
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


def test_the_storage_cfg_ids_are_kept_only_when_they_are_ids():
    f = facts(answer(cfg=['san1', 'bad id', '../x', 'san2']))
    assert f['storage_cfg'] == ['san1', 'san2']
    assert facts(answer(cfg_rc='absent', cfg=[]))['storage_cfg'] == []
    assert facts(answer(cfg_rc='124'))['storage_cfg'] is None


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
    got = cetrafs.parse_info(['dm-3 fenced no', 'dm-3 fenced yes'])
    assert got['dm-3']['fenced'] is None
    # and stays so, a third line does not bring one of the two back
    got = cetrafs.parse_info(['dm-3 fenced no', 'dm-3 fenced yes', 'dm-3 fenced no'])
    assert got['dm-3']['fenced'] is None


def test_a_bind_mount_of_a_stopped_volume_still_reads_as_stopped():
    # findmnt lists a bind of /mnt/pve/<id> (an LXC mount point) as a row of its own with the
    # same MAJ:MIN, so an older node answer names the device twice with the same values
    got = cetrafs.parse_info(['dm-6 fenced yes', 'dm-6 stopped lease', 'dm-6 corruptions 0',
                              'dm-6 fenced yes', 'dm-6 stopped lease', 'dm-6 corruptions 0'])
    assert got['dm-6'] == {'fenced': True, 'stopped': 'lease', 'corruptions': 0}
    rows = [('dm-6', '/mnt/pve/san1'), ('dm-6', '/var/lib/lxc/101/rootfs/data')]
    f = facts(answer(mount=[f'{d} {t}' for d, t in rows], info_rc=['dm-6 0'],
                     info=['dm-6 fenced yes', 'dm-6 stopped lease', 'dm-6 corruptions 0']))
    assert [(m['target'], m['fenced'], m['stopped']) for m in f['mounts']] == [
        ('/mnt/pve/san1', True, 'lease'), ('/var/lib/lxc/101/rootfs/data', True, 'lease')]


def test_the_status_script_reads_the_info_of_a_device_once():
    s = cetrafs.STATUS_SCRIPT
    loop = s[s.index('findmnt -rn -t cetrafs'):s.index('storage.cfg itself')]
    assert 'seen' in loop and loop.index('_p mount') < loop.index('seen') < loop.index('/proc/fs/cetrafs/')


def test_dkms_that_did_not_answer_leaves_the_module_unknown():
    f = facts(answer(dkms_rc='124', module='no'))
    assert f['dkms']['readable'] is False and f['dkms']['running'] is None


def test_without_dkms_there_is_no_module_for_any_kernel():
    f = facts(answer(dkms_rc='absent', dkms=[], module='no'))
    assert f['dkms']['tool'] is False and f['dkms']['running'] is False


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


# --- the items --------------------------------------------------------------------------------

NODES = {'n1': True, 'n2': True}


def test_a_cluster_without_cetrafs_has_no_items_and_says_unused():
    bare = answer(**{'pkg__cetrafs_dash_dkms': '-', 'pkg__cetrafs_dash_tools': '-',
                     'pkg__pve_dash_storage_dash_cetrafs': '-'}, plugin='no', module='no', dkms_rc='absent',
                  dkms=[], mounts_rc='1', mount=[], info=[], info_rc=[], cfg=[])
    res = cetrafs.evaluate(NODES, {'n1': facts(bare), 'n2': facts(bare, 'n2')}, [])
    assert res['state'] == 'unused' and res['items'] == [] and res['unknown'] == []


def test_a_healthy_storage_says_ok_with_the_experimental_note_alone():
    res = cetrafs.evaluate(NODES, {'n1': facts(), 'n2': facts(node='n2')}, [STORAGE])
    assert res['state'] == 'ok'
    assert codes(res) == [('cetrafs_experimental', None)]


def test_a_node_nobody_could_read_makes_the_state_unknown_never_ok():
    res = cetrafs.evaluate(NODES, {'n1': facts(), 'n2': cetrafs.unreadable('n2', 'no login')}, [STORAGE])
    assert res['state'] == 'unknown'
    assert {'node': 'n2', 'what': 'node', 'why': 'no login'} in res['unknown']
    # and a node with no answer at all
    res = cetrafs.evaluate(NODES, {'n1': facts()}, [STORAGE])
    assert res['state'] == 'unknown'


def test_a_kernel_outside_the_range_on_a_node_of_the_storage_is_critical():
    res = cetrafs.evaluate(NODES, {'n1': facts(answer(kernel='6.8.12-4-pve', dkms=[])), 'n2': facts(node='n2')},
                           [STORAGE])
    assert ('cetrafs_kernel_unsupported', 'n1') in codes(res)
    it = next(i for i in res['items'] if i['code'] == 'cetrafs_kernel_unsupported')
    assert it['severity'] == 'critical' and it['args']['kernel'] == '6.8.12-4-pve' and it['args']['storages'] == ['san1']
    assert res['state'] == 'critical'


def test_a_node_outside_the_nodes_of_the_storage_is_not_held_to_it():
    st = dict(STORAGE, nodes='n2')
    res = cetrafs.evaluate(NODES, {'n1': facts(answer(kernel='6.8.12-4-pve', module='no', dkms=[])),
                                   'n2': facts(node='n2')}, [st])
    assert ('cetrafs_kernel_unsupported', 'n1') not in codes(res)
    assert ('cetrafs_module_missing', 'n1') not in codes(res)


def test_a_disabled_storage_holds_no_node():
    st = dict(STORAGE, disable=1)
    res = cetrafs.evaluate(NODES, {'n1': facts(answer(kernel='6.8.12-4-pve')), 'n2': facts(node='n2')}, [st])
    assert 'cetrafs_kernel_unsupported' not in [c for c, _ in codes(res)]


def test_no_module_loaded_and_none_built_for_the_running_kernel_is_critical():
    out = answer(module='no', dkms=['cetrafs/0.11.1, 7.0.6-2-pve, x86_64: installed'])
    res = cetrafs.evaluate(NODES, {'n1': facts(out), 'n2': facts(node='n2')}, [STORAGE])
    assert ('cetrafs_module_missing', 'n1') in codes(res)


def test_a_loaded_module_is_there_even_without_a_dkms_line():
    res = cetrafs.evaluate(NODES, {'n1': facts(answer(dkms=[])), 'n2': facts(node='n2')}, [STORAGE])
    assert 'cetrafs_module_missing' not in [c for c, _ in codes(res)]


def test_a_module_nobody_could_tell_about_is_unknown_not_missing():
    out = answer(drop=('module',), dkms_rc='124')
    res = cetrafs.evaluate(NODES, {'n1': facts(out), 'n2': facts(node='n2')}, [STORAGE])
    assert 'cetrafs_module_missing' not in [c for c, _ in codes(res)]
    assert any(u['node'] == 'n1' and u['what'] == 'module' for u in res['unknown'])
    assert res['state'] == 'unknown'


def test_a_next_kernel_outside_the_range_is_a_warning():
    boot = [f'running {KERNEL}', 'nextpin -', 'pin -', 'grubdefault 0', 'grubenv - -',
            f'kernel {KERNEL} 1 -', 'kernel 7.4.1-1-pve 1 ?', 'done']
    res = cetrafs.evaluate(NODES, {'n1': facts(answer(boot=boot)), 'n2': facts(node='n2')}, [STORAGE])
    it = next(i for i in res['items'] if i['code'] == 'cetrafs_next_kernel_unsupported')
    assert it['severity'] == 'warning' and it['args']['reason'] == 'outside_range' and it['node'] == 'n1'
    assert res['state'] == 'warning'


def test_a_next_kernel_dkms_did_not_build_for_is_a_warning_too():
    boot = [f'running {KERNEL}', 'nextpin -', 'pin -', 'grubdefault 0', 'grubenv - -',
            f'kernel {KERNEL} 1 -', 'kernel 7.1.2-1-pve 1 ?', 'done']
    res = cetrafs.evaluate(NODES, {'n1': facts(answer(boot=boot)), 'n2': facts(node='n2')}, [STORAGE])
    it = next(i for i in res['items'] if i['code'] == 'cetrafs_next_kernel_unsupported')
    assert it['args'] == {'kernel': '7.1.2-1-pve', 'reason': 'not_built', 'storages': ['san1']}


def test_a_node_without_the_plugin_is_a_warning_once_cetrafs_is_in_use():
    res = cetrafs.evaluate(NODES, {'n1': facts(), 'n2': facts(answer(plugin='no'), 'n2')}, [STORAGE])
    it = next(i for i in res['items'] if i['code'] == 'cetrafs_plugin_missing')
    assert it['node'] == 'n2' and it['severity'] == 'warning'


def test_a_node_no_cetrafs_storage_is_for_needs_no_plugin():
    # the storage names n1 only: Proxmox VE on n2 skipping its section is what that asks for
    only_n1 = dict(STORAGE, nodes='n1')
    res = cetrafs.evaluate(NODES, {'n1': facts(), 'n2': facts(answer(plugin='no'), 'n2')}, [only_n1])
    assert not [i for i in res['items'] if i['code'] == 'cetrafs_plugin_missing']
    # the same node is named again once the storage is for every node
    res = cetrafs.evaluate(NODES, {'n1': facts(), 'n2': facts(answer(plugin='no'), 'n2')}, [STORAGE])
    assert [i['node'] for i in res['items'] if i['code'] == 'cetrafs_plugin_missing'] == ['n2']


def test_a_fenced_mount_is_critical_with_its_reason_and_storage():
    out = answer(info=['dm-3 fenced yes', 'dm-3 stopped lease', 'dm-3 corruptions 0'])
    res = cetrafs.evaluate(NODES, {'n1': facts(out), 'n2': facts(node='n2')}, [STORAGE])
    it = next(i for i in res['items'] if i['code'] == 'cetrafs_mount_stopped')
    assert it['severity'] == 'critical' and it['storage'] == 'san1' and it['args']['reason'] == 'lease'


def test_a_stop_reason_nobody_knows_is_said_as_unknown():
    out = answer(info=['dm-3 fenced yes', 'dm-3 stopped whatever', 'dm-3 corruptions 0'])
    res = cetrafs.evaluate(NODES, {'n1': facts(out), 'n2': facts(node='n2')}, [STORAGE])
    assert next(i for i in res['items'] if i['code'] == 'cetrafs_mount_stopped')['args']['reason'] == 'unknown'


def test_corruptions_above_zero_are_critical():
    out = answer(info=['dm-3 fenced no', 'dm-3 stopped no', 'dm-3 corruptions 3'])
    res = cetrafs.evaluate(NODES, {'n1': facts(out), 'n2': facts(node='n2')}, [STORAGE])
    it = next(i for i in res['items'] if i['code'] == 'cetrafs_corruptions')
    assert it['args']['count'] == 3 and it['storage'] == 'san1' and res['state'] == 'critical'


def test_a_storage_only_storage_cfg_names_counts_on_every_node():
    """The API node has no plugin, so PVE leaves the section out of its list; the nodes'
    storage.cfg still names it, and its nodes are held to it."""
    res = cetrafs.evaluate(NODES, {'n1': facts(answer(kernel='6.8.12-4-pve')), 'n2': facts(node='n2')}, [])
    assert [s['storage'] for s in res['storages']] == ['san1'] and res['storages'][0]['source'] == 'storage.cfg'
    assert ('cetrafs_kernel_unsupported', 'n1') in codes(res)


def test_a_storage_list_that_could_not_be_read_is_unknown():
    res = cetrafs.evaluate(NODES, {'n1': facts(), 'n2': facts(node='n2')}, None)
    assert any(u['what'] == 'storages' for u in res['unknown'])
    assert res['state'] == 'unknown'


def test_the_experimental_note_comes_once():
    res = cetrafs.evaluate(NODES, {'n1': facts(), 'n2': facts(node='n2')}, [STORAGE, dict(STORAGE, storage='san2')])
    assert [i['code'] for i in res['items']].count('cetrafs_experimental') == 1


def test_every_code_has_its_severity_and_a_public_text():
    assert set(cetrafs.ITEMS) == set(cetrafs.PUBLIC_TEXT)
    assert set(cetrafs.ITEMS.values()) <= {'info', 'warning', 'critical'}


def test_the_public_view_names_no_kernel_device_path_or_error():
    out = answer(kernel='6.8.12-4-pve', info=['dm-3 fenced yes', 'dm-3 stopped lease', 'dm-3 corruptions 1'])
    fs = {'n1': facts(out), 'n2': cetrafs.unreadable('n2', 'login refused by 10.0.0.2')}
    res = cetrafs.evaluate(NODES, fs, [STORAGE])
    pub = cetrafs.public_view(dict(res, nodes=fs))
    text = repr(pub)
    for secret in ('6.8.12', 'dm-3', '/mnt/pve', '/dev/mapper', '0.11.1', '10.0.0.2', 'login refused'):
        assert secret not in text, secret
    assert pub['details'] is False
    assert {i['code'] for i in pub['items']} >= {'cetrafs_kernel_unsupported', 'cetrafs_mount_stopped',
                                                 'cetrafs_corruptions'}
    assert pub['nodes']['n2'] == {'readable': False}


# --- the script itself ------------------------------------------------------------------------

def test_the_status_script_never_reads_the_device():
    s = cetrafs.STATUS_SCRIPT
    for word in ('dd ', 'blkid', 'wipefs', 'hexdump', 'od ', 'cat /dev', '< /dev/', 'modprobe', 'caw-probe'):
        assert word not in s, word
    assert '/proc/fs/cetrafs/$d/info' in s


@pytest.mark.skipif(shutil.which('bash') is None, reason='no bash')
def test_the_status_script_runs_here_and_its_answer_reads_whole():
    """Read-only: what this host says is read as an answer, whatever it has installed."""
    r = subprocess.run(['bash', '-c', cetrafs.STATUS_SCRIPT], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-400:]
    f = cetrafs.node_facts('here', r.stdout)
    assert f['readable'], f
    assert f['kernel'] is not None
