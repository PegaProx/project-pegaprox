"""The OCFS2 steps other than mkfs (pegaprox/core/ocfs2_steps.py) on a made-up node, through a
real bash:

  units       checks every action before the first runs, refuses a plain stop of o2cb and
              any unit outside its list, verifies the state after each action and stops at
              the first failure; stop and disable of a unit systemd has no file of pass;
              o2cb-stop is refused while OCFS2 is mounted and lifts the stop refusal
              only through a runtime drop-in, whatever the stop did; sysctl keeps the panic
              settings the node had, sysctl-restore sets them back
  mount       starts the datastore's unit and checks the mount; a busy mount is not
              unmounted, the processes using it are named and nothing is killed
  probe       an O_DIRECT write and read on the mount; an io_uring EIO is reported and does
              not fail the step
  verify      the hashes of both o2cb files and the canonical configfs text, the same
              PegaProx computes for the domain
  region      adds the regions cluster.conf lacks, refuses a LUN of another cluster or a local one
  superblock  what is on a LUN, and that a LUN that is not there says so
  apt         install simulates again and refuses removals and upgrades of other packages;
              hold and unhold are checked against apt-mark showhold

MK Nov 2026
"""
import os
import re

import pytest

from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import CLUSTER, DATA, FREE, HB, REGIONS
from _ocfs2_scripts import DOMAIN_ROW, STOREID, ScriptNode

MP = f'/mnt/pve/{STOREID}'


@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


# --- units ------------------------------------------------------------------------------

def test_unit_actions_run_in_order_and_are_checked_afterwards(node):
    node.set_unit('pegaprox-ocfs2-retry.timer', 'disabled', 'inactive')
    node.set_unit('ocfs2.service', 'enabled', 'inactive')
    node.f('etc/sysctl.d/90-pegaprox-ocfs2.conf', 'kernel.panic_on_oops = 1\n')
    res = _run(node, T.units(['daemon-reload', ('enable-now', 'pegaprox-ocfs2-retry.timer'),
                              ('mask', 'ocfs2.service'), 'sysctl']))
    assert res['ok'], res
    assert [(a['result'], a['detail']) for a in res['actions']] == [
        ('done', 'reloaded'), ('done', 'enabled active'), ('done', 'masked'), ('done', 'applied')]
    assert node.called('systemctl')[:2] == ['daemon-reload', 'enable --now -- pegaprox-ocfs2-retry.timer']
    assert node.called('sysctl') == ['-q -p /etc/sysctl.d/90-pegaprox-ocfs2.conf']
    # without its file the sysctl action has nothing to apply
    os.unlink(node.path('etc/sysctl.d/90-pegaprox-ocfs2.conf'))
    assert 'is not there' in _run(node, T.units(['sysctl']))['error']


def test_the_retry_run_is_queued_and_not_waited_for(node):
    node.set_unit('pegaprox-ocfs2-retry.service', 'static', 'inactive')
    res = _run(node, T.units([('trigger', 'pegaprox-ocfs2-retry.service')]))
    assert res['ok'], res
    assert [(a['result'], a['detail']) for a in res['actions']] == [('done', 'queued')]
    assert node.called('systemctl') == ['start --no-block -- pegaprox-ocfs2-retry.service']


def test_the_panic_settings_the_node_had_come_back_when_ocfs2_goes(node):
    node.f('etc/sysctl.d/90-pegaprox-ocfs2.conf', 'kernel.panic_on_oops = 1\nkernel.panic = 30\n')
    node.f('proc/sys/kernel/panic_on_oops', '0\n')
    node.f('proc/sys/kernel/panic', '0\n')
    kept = 'var/lib/pegaprox-ocfs2/ocfs2-sysctl-before'
    assert _run(node, T.units(['sysctl']))['ok']
    assert node.read(kept) == 'panic_on_oops=0\npanic=0\n'
    # what sysctl -p set; a second apply keeps the first values, the node's own
    node.f('proc/sys/kernel/panic_on_oops', '1\n')
    node.f('proc/sys/kernel/panic', '30\n')
    assert _run(node, T.units(['sysctl']))['ok'] and node.read(kept) == 'panic_on_oops=0\npanic=0\n'
    res = _run(node, T.units(['sysctl-restore']))
    assert res['ok'] and res['actions'][0]['detail'] == 'panic_on_oops 0, panic 0', res
    assert (node.read('proc/sys/kernel/panic_on_oops'), node.read('proc/sys/kernel/panic')) == ('0\n', '0\n')
    assert not os.path.exists(node.path(kept))
    # nothing kept, nothing to set back
    res = _run(node, T.units(['sysctl-restore']))
    assert res['ok'] and res['actions'][0]['detail'] == 'nothing kept'


@pytest.mark.parametrize('text', ['panic_on_oops=0\npanic=0\npanic=1\n', 'panic_on_oops=$(reboot)\npanic=0\n',
                                  'panic_on_oops=0\n', 'panic_on_oops=0\nkernel.panic=0\n'])
def test_kept_panic_settings_that_are_not_as_written_change_nothing(node, text):
    node.f('var/lib/pegaprox-ocfs2/ocfs2-sysctl-before', text)
    node.f('proc/sys/kernel/panic_on_oops', '1\n')
    res = _run(node, T.units(['sysctl-restore']))
    assert not res['ok'] and 'not as this step writes it' in res['error'], res
    assert node.read('proc/sys/kernel/panic_on_oops') == '1\n'
    assert node.read('var/lib/pegaprox-ocfs2/ocfs2-sysctl-before') == text


def test_the_first_failing_action_stops_the_rest(node):
    node.flag('fail-pegaprox-ocfs2-san.service')
    res = _run(node, T.units([('start', 'pegaprox-ocfs2-san.service'), ('start', 'o2cb.service')]))
    assert not res['ok'] and res['status'] == 'failed'
    assert [(a['action'], a['result']) for a in res['actions']] == [
        ('start:pegaprox-ocfs2-san.service', 'fail'), ('start:o2cb.service', 'skipped')]
    assert 'start o2cb.service' not in ' '.join(node.called('systemctl'))


def test_stop_and_disable_pass_where_the_unit_file_is_gone_and_nothing_else_does(node):
    # a node an earlier teardown cleaned: the timer and the gate have no unit file left
    for u in ('pegaprox-ocfs2-retry.timer', 'pegaprox-ocfs2-gate.service'):
        node.set_unit(u, 'disabled', 'inactive')
        node.flag(f'gone-{u}')
    res = _run(node, T.units([('stop', 'pegaprox-ocfs2-retry.timer'), ('disable', 'pegaprox-ocfs2-retry.timer'),
                              ('disable', 'pegaprox-ocfs2-gate.service')]))
    assert res['ok'], res
    assert [(a['result'], a['detail']) for a in res['actions']] == [('done', 'no unit file')] * 3
    # a start of it still fails
    res = _run(node, T.units([('start', 'pegaprox-ocfs2-retry.timer')]))
    assert not res['ok'] and 'ended with exit 5' in res['error'], res
    # and a stop that fails stays a failure where the unit has its file, or still runs without it;
    # o2cb is down here, or the SAN unit would not be stopped at all
    node.set_unit('o2cb.service', 'enabled', 'inactive')
    node.set_unit('pegaprox-ocfs2-san.service', 'enabled', 'inactive')
    node.set_unit('pegaprox-ocfs2-retry.timer', 'disabled', 'active')
    for u in ('pegaprox-ocfs2-san.service', 'pegaprox-ocfs2-retry.timer'):
        node.flag(f'fail-{u}')
        res = _run(node, T.units([('stop', u)]))
        assert not res['ok'] and 'ended with exit 1' in res['error'], (u, res)


def test_a_unit_that_is_not_what_the_action_should_make_it_fails(node):
    # systemctl says nothing, the unit stays masked: enable did not happen
    node.rec('systemctl', '''\
        case $1 in is-enabled) echo masked ;; is-active) echo inactive ;; esac
    ''')
    res = _run(node, T.units([('enable', 'pegaprox-ocfs2-gate.service')]))
    assert not res['ok'] and 'masked after systemctl enable' in res['error']


@pytest.mark.parametrize('actions', [
    'stop:o2cb.service', 'restart:o2cb.service', 'start:ssh.service', 'mask:o2cb.service', 'start:ocfs2.service',
    'enable:pegaprox-ocfs2@domain.service', 'start:pegaprox-ocfs2@x;reboot.service', 'reboot',
    'daemon-reload,stop:o2cb.service', 'trigger:o2cb.service', 'trigger:pegaprox-ocfs2-san.service',
])
def test_an_action_outside_the_list_refuses_all_of_them(node, actions):
    with pytest.raises(T.StepError):
        T.units(actions.split(','))
    call = T.Call('units', f'pegaprox-ocfs2-step units 1\nACTIONS={actions}\nend\n', 60, T.OUT_MAX,
                  {'actions': actions.split(',')})
    res = _run(node, call)
    assert res['status'] == 'refused' and node.called('systemctl') == []


def test_o2cb_stops_only_with_nothing_mounted_and_its_drop_in_stays(node):
    dropin = node.path('etc/systemd/system/o2cb.service.d/50-pegaprox.conf')
    stoppable = node.path('run/systemd/system/o2cb.service.d/90-pegaprox-stop.conf')
    node.f('proc/self/mounts', f'/dev/mapper/x {MP} ocfs2 rw 0 0\n')
    res = _run(node, T.units(['o2cb-stop']))
    assert not res['ok'] and 'mounted at' in res['error'] and os.path.exists(dropin)
    assert node.called('systemctl') == [] and not os.path.exists(stoppable)
    node.f('proc/self/mounts', 'ocfs2_dlmfs /dlm ocfs2_dlmfs rw 0 0\n')
    # o2cb that does not stop: the runtime drop-in goes all the same
    node.flag('fail-o2cb.service')
    res = _run(node, T.units(['o2cb-stop']))
    assert not res['ok'] and 'its stop is refused again' in res['error'] and os.path.exists(dropin)
    assert not os.path.exists(stoppable)
    node.flag('fail-o2cb.service', False)
    res = _run(node, T.units(['o2cb-stop']))
    assert res['ok'] and res['actions'][0]['detail'] == 'stopped', res
    assert os.path.exists(dropin) and not os.path.exists(stoppable)
    assert node.called('systemctl')[-4:] == ['daemon-reload', 'stop -- o2cb.service', 'is-active -- o2cb.service',
                                             'daemon-reload']
    res = _run(node, T.units(['o2cb-dropin-restore']))
    assert res['ok'] and res['actions'][0]['detail'] == 'in place' and os.path.exists(dropin)


def test_o2cb_start_stops_an_o2cb_taken_offline_by_hand_first(node):
    # o2cb.init offline by hand leaves o2cb.service active with no cluster in configfs: a
    # start alone does nothing for it
    import shutil
    node.f('proc/self/mounts', 'ocfs2_dlmfs /dlm ocfs2_dlmfs rw 0 0\n')
    shutil.rmtree(node.path(f'sys/kernel/config/cluster/{CLUSTER}'), ignore_errors=True)
    res = _run(node, T.units([('start', 'o2cb.service')]))
    assert res['ok'] and not os.path.isdir(node.path(f'sys/kernel/config/cluster/{CLUSTER}')), res
    res = _run(node, T.units(['o2cb-start']))
    assert res['ok'] and res['actions'][0]['detail'] == 'stopped (active with no cluster online), then started', res
    assert os.path.isdir(node.path(f'sys/kernel/config/cluster/{CLUSTER}'))
    calls = node.called('systemctl')
    assert calls.index('stop -- o2cb.service') < len(calls) - 1 - calls[::-1].index('start -- o2cb.service')
    # with its cluster online it is only started, which changes nothing
    node.calls_before = len(node.called('systemctl'))
    res = _run(node, T.units(['o2cb-start']))
    assert res['ok'] and res['actions'][0]['detail'] == 'started', res
    assert 'stop -- o2cb.service' not in node.called('systemctl')[node.calls_before:]
    # never while OCFS2 is mounted
    shutil.rmtree(node.path(f'sys/kernel/config/cluster/{CLUSTER}'))
    node.f('proc/self/mounts', f'/dev/mapper/x {MP} ocfs2 rw 0 0\n')
    res = _run(node, T.units(['o2cb-start']))
    assert not res['ok'] and 'mounted at' in res['error'], res


# --- mount ------------------------------------------------------------------------------

def test_mount_starts_the_unit_and_checks_the_mount(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    node.set_unit(f'pegaprox-ocfs2@{STOREID}.service', 'enabled', 'inactive')
    res = _run(node, T.mount(STOREID))
    assert res['ok'] and res['mounted'] is True and not res['already']
    assert f'start -- pegaprox-ocfs2@{STOREID}.service' in node.called('systemctl')
    res = _run(node, T.mount(STOREID))
    assert res['ok'] and res['already']


def test_a_unit_that_starts_without_mounting_is_a_failure(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    node.flag(f'fail-pegaprox-ocfs2@{STOREID}.service')
    node.rec('journalctl', 'echo "pegaprox-ocfs2@ocfsdata: o2cb runs ppq7w2e9r4t1 with another configuration"\n')
    res = _run(node, T.mount(STOREID))
    assert not res['ok'] and 'did not mount' in res['error'] and 'another configuration' in res['log'][0]


def test_a_busy_datastore_is_not_unmounted_and_nothing_is_killed(node):
    node.flag('busy')
    res = _run(node, T.unmount(STOREID))
    assert not res['ok'] and res['busy'] and res['mounted'] is True
    assert res['users'] == [{'pid': 4711, 'user': 'root', 'access': '..c..', 'command': 'qemu-system-x86'}]
    assert 'qemu-system-x86 (4711, root)' in res['error']
    assert node.called('umount') == [] and not [c for c in node.called('systemctl') if c.startswith('stop')]
    node.flag('busy', False)
    res = _run(node, T.unmount(STOREID))
    assert res['ok'] and res['mounted'] is False
    assert f'stop -- pegaprox-ocfs2@{STOREID}.service' in node.called('systemctl')


def test_a_mount_without_its_unit_gets_a_plain_umount(node):
    # the unit stops, the mount stays (mounted by hand): umount without -l or -f, once
    node.rec('systemctl', '')
    res = _run(node, T.unmount(STOREID))
    assert res['ok'] and node.called('umount') == [f'-- {MP}']


# --- probe ------------------------------------------------------------------------------

def test_the_probe_writes_with_o_direct_and_reports_io_uring_without_failing(node):
    node.rec('qemu-io', 'echo "write failed: Input/output error"\nexit 0\n')
    res = _run(node, T.probe(STOREID))
    assert res['ok'] and res['odirect'] == 'ok' and res['io_uring'] == 'eio'
    assert re.fullmatch(rf'create -q -f qcow2 {re.escape(node.root + MP)}/\.pegaprox-uring-node1\.\w{{6}} 256M',
                        node.called('qemu-img')[0])
    assert 'file.aio=io_uring,cache.direct=on' in node.called('qemu-io')[0]
    assert os.listdir(node.path(MP)) == []
    node.rec('qemu-io', 'echo "wrote 1048576/1048576 bytes at offset 0"\n')
    assert _run(node, T.probe(STOREID))['io_uring'] == 'ok'
    assert _run(node, T.probe(STOREID, io_uring=False))['io_uring'] == 'skipped'


def test_a_probe_that_cannot_write_or_finds_no_mount_fails(node):
    os.rmdir(node.path(MP))
    res = _run(node, T.probe(STOREID, io_uring=False))
    assert not res['ok'] and res['odirect'] == 'failed' and res['status'] == 'failed'
    node.set_mounts([('/etc/pve', 'fuse')])
    res = _run(node, T.probe(STOREID))
    assert not res['ok'] and 'no OCFS2 mount' in res['error']


# --- verify, region, superblock ---------------------------------------------------------

def test_verify_hashes_what_pegaprox_computes_for_the_domain(node):
    res = _run(node, T.verify(CLUSTER))
    assert res['ok'], res
    files = F.domain_files(DOMAIN_ROW)
    assert res['cluster_conf'] == F.sha256(files[F.CLUSTER_CONF])
    assert res['o2cb_defaults'] == F.sha256(node.read('etc/default/o2cb'))
    assert res['configfs'] == F.sha256(F.configfs_text(CLUSTER, 61, DOMAIN_ROW['nodes'], REGIONS))
    assert res['online'] and res['o2cb'] == 'active'
    assert res['heartbeat'] == {'livenodes': [1, 2, 3], 'live_regions': [0, 1, 2], 'quorum_regions': [0, 1, 2],
                                'failed_regions': []}
    assert res['hbregions'] == {r: [1, 2, 3] for r in REGIONS}
    res = _run(node, T.verify('ppzzzzzzzzzz'))
    assert res['ok'] and res['online'] is False and res['configfs'] is None


def test_region_adds_what_cluster_conf_lacks_and_refuses_a_foreign_lun(node):
    conf = node.read('etc/ocfs2/cluster.conf')
    node.f('etc/ocfs2/cluster.conf', conf.replace(f'heartbeat:\n\tcluster = {CLUSTER}\n\tregion = {REGIONS[2]}\n\n', ''))
    node.rec('o2cb', f'''\
        case $1 in add-heartbeat) printf 'heartbeat:\\n\\tcluster = {CLUSTER}\\n\\tregion = {REGIONS[2]}\\n\\n' >> "{node.root}/etc/ocfs2/cluster.conf" ;; esac
    ''')
    res = _run(node, T.region_add(CLUSTER, HB, online=False, mode_global=True))
    assert res['ok'], res
    assert [(r['wwid'], r['added']) for r in res['regions']] == [(HB[0], False), (HB[1], False), (HB[2], True)]
    assert node.called('o2cb') == [f'add-heartbeat {CLUSTER} /dev/disk/by-id/dm-uuid-mpath-{HB[2]}',
                                   f'heartbeat-mode {CLUSTER} global']
    assert res['conf_sha256'] == F.sha256(node.read('etc/ocfs2/cluster.conf'))
    # a filesystem of this cluster formatted for a local heartbeat carries no global region
    node.set_sb(DATA, 'o2cb', CLUSTER, '', 'D0000000000000000000000000000001', STOREID)
    assert _run(node, T.region_add(CLUSTER, [DATA], online=False))['status'] == 'refused'
    node.set_sb(FREE, 'o2cb', 'ppzzzzzzzzzz', 'G', 'C' * 32, 'x-hb1')
    res = _run(node, T.region_add(CLUSTER, [FREE], online=False))
    assert res['status'] == 'refused' and 'no global heartbeat region' in res['error']


def test_superblock_says_what_is_on_a_lun_and_when_it_is_not_there(node):
    node.rec('debugfs.ocfs2', '''\
        case "$*" in
          *stats*) printf '\\tBlock Size Bits: 12   Cluster Size Bits: 20\\n\\tMax Node Slots: 8\\n' ;;
          *global_bitmap*) printf '\\tBitmap Total: 102400   Used: 2817   Free: 99583\\n' ;;
        esac
    ''')
    res = _run(node, T.superblock(DATA))
    assert res['ok'], res
    assert res['fs'] == {'stack': 'o2cb', 'cluster': CLUSTER, 'global': True, 'uuid': 'D0000000000000000000000000000001',
                         'label': STOREID}
    assert res['mounted_on'] == ['node1', 'node2', 'node3'] and res['slots'] == 8
    assert res['block_size'] == 4096 and res['cluster_size'] == 1048576 and res['fs_size_bytes'] == 102400 * 1048576
    assert _run(node, T.superblock(FREE))['fs'] is None
    os.unlink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{FREE}'))
    res = _run(node, T.superblock(FREE))
    assert res['ok'] and res['present'] is False
    node.rec('debugfs.ocfs2', 'exit 1\n')
    res = _run(node, T.superblock(DATA))
    assert res['ok'] and res['slots'] is None and res['fs_size_bytes'] is None


# --- apt --------------------------------------------------------------------------------

def test_install_refuses_when_apt_would_remove_or_upgrade_another_package(node):
    node.rec('apt-get', '''\
        case "$*" in *-s*)
          echo "Inst libfoo1 [1.0-1] (1.0-2 Debian:13.2/stable [amd64])"
          echo "Inst ocfs2-tools (1.8.8-3 Debian:13.2/stable [amd64])"
          echo "Remv oldthing [2.0]" ;;
        esac
    ''')
    res = _run(node, T.apt('install', ['ocfs2-tools']))
    assert res['status'] == 'refused' and 'remove or upgrade other packages' in res['error']
    assert res['remove'] == [{'package': 'oldthing', 'version': '2.0'}]
    assert [c for c in node.called('apt-get') if '-s' not in c] == []


def test_install_installs_after_a_clean_simulation_and_checks_the_result(node):
    node.rec('apt-get', '''\
        case "$*" in *-s*) echo "Inst ocfs2-tools (1.8.8-3 Debian:13.2/stable [amd64])" ;; esac
    ''')
    res = _run(node, T.apt('install', ['ocfs2-tools']))
    assert res['ok'], res
    assert res['install'] == [{'package': 'ocfs2-tools', 'version': '1.8.8-3'}]
    assert res['installed'] == [{'package': 'ocfs2-tools', 'version': '1.0-1'}]
    real = [c for c in node.called('apt-get') if c.startswith('install -y')]
    assert real == ['install -y --no-install-recommends --no-remove -o Dpkg::Options::=--force-confdef '
                    '-o Dpkg::Options::=--force-confold -- ocfs2-tools']
    assert node.stdin_of('apt-get')[-1] == '/dev/null'


def test_hold_and_unhold_are_checked_against_showhold(node):
    node.rec('apt-mark', '''\
        case $1 in showhold) echo ocfs2-tools ;; esac
    ''')
    res = _run(node, T.apt('hold', ['ocfs2-tools', 'libc6']))
    assert not res['ok'] and 'libc6 is not held' in res['error']
    res = _run(node, T.apt('hold', ['ocfs2-tools']))
    assert res['ok'] and res['held'] == ['ocfs2-tools']
    res = _run(node, T.apt('unhold', ['ocfs2-tools']))
    assert not res['ok'] and 'still held' in res['error']


def test_depends_lists_the_runtime_dependencies(node):
    node.rec('apt-cache', '''\
        echo "ocfs2-tools"
        echo "  Depends: libc6"
        echo " |Depends: debconf"
        echo "  Depends: <debconf-2.0>"
        echo "    cdebconf"
        echo "  PreDepends: libglib2.0-0t64"
    ''')
    node.rec('dpkg-query', '''\
        case "$*" in *libglib*) exit 1 ;; *) printf "install ok installed 1.0" ;; esac
    ''')
    res = _run(node, T.apt('depends', ['ocfs2-tools']))
    assert res['ok'] and res['depends'] == [
        {'package': 'ocfs2-tools', 'name': 'libc6', 'state': 'installed'},
        {'package': 'ocfs2-tools', 'name': 'debconf', 'state': 'installed'},
        {'package': 'ocfs2-tools', 'name': 'debconf-2.0', 'state': 'virtual'},
        {'package': 'ocfs2-tools', 'name': 'libglib2.0-0t64', 'state': 'absent'}]
