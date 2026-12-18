"""pegaprox-ocfs2-gate and pegaprox-ocfs2-retry (packaging/ocfs2/ocfs2-gate, ocfs2-retry) on a
made-up node, through a real bash:

  * a datastore that is not mounted puts the node into HA maintenance and leaves the marker
    /var/lib/pegaprox-ocfs2/ocfs2-ha-maint, once the request went through and not before; a marker
    that cannot be written asks for nothing, one that cannot be put in place takes the
    request back, and a marker whose maintenance the manager does not show asks again
  * once every datastore is mounted and the O_DIRECT probe passes, the maintenance with the
    marker is lifted; without the marker nothing is lifted, and a maintenance someone else
    set is never touched, not even marked; an OCFS2 at the mountpoint that is not on the
    datastore's LUN is no mounted datastore
  * a probe that fails keeps the maintenance; no quorum, /etc/pve not mounted or the
    domain's switch off set nothing
  * the probes of all datastores run side by side within one wait; a maintenance request
    without an answer in time is ended and keeps its marker, and the marker of a lifted
    maintenance goes only once a run finds it lifted, each run asking again until then
  * the probe writes into a regular file of its own or makes one, never through a link
    someone put on the volume in its place
  * a datastore whose unit is disabled (being removed) is not missing
  * the retry starts o2cb and the datastore units that are enabled and not mounted, the
    datastores in one call, then the gate; nothing disabled, and a disable that came before
    a stop or an unmount is seen; after half an hour it runs every 10 minutes

MK Nov 2026
"""
import os
import subprocess
import time

import pytest

from _ocfs2_node import DATA, stub
from _ocfs2_scripts import PKG, STOREID, ScriptNode, store_conf_v2

MP = f'/mnt/pve/{STOREID}'
MARK = 'var/lib/pegaprox-ocfs2/ocfs2-ha-maint'


@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def _status(node):
    return node.read('etc/pve/ha/manager_status')


def _gate(node):
    return node.run_file('ocfs2-gate', wait=2)


def _mounted(node):
    return (MP, 'ocfs2', node.devnum(DATA))


def test_a_missing_datastore_sets_maintenance_with_the_marker(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    out = _gate(node)
    assert out.returncode == 1 and f'not mounted: {STOREID}' in out.stdout
    assert node.called('ha-manager') == ['crm-command node-maintenance enable node1']
    assert os.path.exists(node.path(MARK)) and '"node1":"maintenance"' in _status(node)
    # a second run sees its own marker and asks nothing again
    out = _gate(node)
    assert out.returncode == 1 and 'stays' in out.stdout and len(node.called('ha-manager')) == 1


def test_all_mounted_and_the_probe_passing_lifts_only_its_own_maintenance(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    _gate(node)
    node.set_mounts([('/etc/pve', 'fuse'), _mounted(node)])
    out = _gate(node)
    assert out.returncode == 0 and 'HA maintenance lifted' in out.stdout
    assert node.called('ha-manager')[-1] == 'crm-command node-maintenance disable node1'
    assert not os.path.exists(node.path(MARK)) and '"node1":"online"' in _status(node)
    # the probe's file stays for the next run to overwrite
    assert os.path.getsize(node.path(f'{MP}/.pegaprox-probe-node1')) == 4096
    # without the marker: all is well, and nothing is lifted
    node.f('etc/pve/ha/manager_status', _status(node).replace('"node1":"online"', '"node1":"maintenance"'))
    out = _gate(node)
    assert out.returncode == 0 and len(node.called('ha-manager')) == 2 and '"node1":"maintenance"' in _status(node)


def test_an_ocfs2_at_the_mountpoint_that_is_not_on_its_lun_is_no_mounted_datastore(node):
    node.set_mounts([('/etc/pve', 'fuse'), (MP, 'ocfs2', '252:99')])
    out = _gate(node)
    assert out.returncode == 1 and 'is not on the map of' in out.stdout and f'not mounted: {STOREID}' in out.stdout
    assert node.called('ha-manager') == ['crm-command node-maintenance enable node1']
    # nor is the maintenance lifted while it is there
    out = _gate(node)
    assert out.returncode == 1 and len(node.called('ha-manager')) == 1 and os.path.exists(node.path(MARK))
    node.set_mounts([('/etc/pve', 'fuse'), _mounted(node)])
    out = _gate(node)
    assert out.returncode == 0 and 'HA maintenance lifted' in out.stdout


def test_a_maintenance_someone_else_set_is_neither_marked_nor_lifted(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    node.f('etc/pve/ha/manager_status', _status(node).replace('"node1":"online"', '"node1":"maintenance"'))
    out = _gate(node)
    assert out.returncode == 1 and 'leaves it to whoever set it' in out.stdout
    assert node.called('ha-manager') == [] and not os.path.exists(node.path(MARK))


def test_the_probe_overwrites_its_one_file_in_place_and_makes_no_other(node):
    # a new file and a delete in the root directory of every datastore each run were metadata
    # changes; one that a path loss cut off aborted the node's journal there, and the root
    # directory stayed locked for every node until that node was rebooted (1001 s in the lab)
    node.set_mounts([('/etc/pve', 'fuse'), _mounted(node)])
    assert _gate(node).returncode == 0
    f = node.path(f'{MP}/.pegaprox-probe-node1')
    first, ino = open(f).read(), os.stat(f).st_ino
    assert len(first) == 4096 and first.startswith('node1 ') and first.endswith(' ' * 64 + '\n')
    assert _gate(node).returncode == 0
    again = open(f).read()
    # the same inode, written over with what this run wrote
    assert os.stat(f).st_ino == ino and len(again) == 4096 and again != first
    assert [x for x in os.listdir(node.path(MP)) if x.startswith('.pegaprox-probe')] == ['.pegaprox-probe-node1']


@pytest.mark.parametrize('there', [True, False])
def test_the_probe_writes_through_no_link(node, there):
    # whoever writes the LUN outside the cluster can put a link where the probe's file is
    node.set_mounts([('/etc/pve', 'fuse'), _mounted(node)])
    os.makedirs(node.path(MP), exist_ok=True)
    target = node.path('etc/keep')
    if there:
        node.f('etc/keep', 'keep\n')
    os.symlink(target, node.path(f'{MP}/.pegaprox-probe-node1'))
    out = _gate(node)
    assert out.returncode == 1 and 'is no regular file' in out.stdout and 'O_DIRECT IO fails' in out.stdout
    assert (open(target).read() == 'keep\n') if there else not os.path.lexists(target)


def test_a_probe_that_fails_keeps_the_maintenance(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    _gate(node)
    node.set_mounts([('/etc/pve', 'fuse'), _mounted(node)])
    # the mount is there, but writes do not reach it
    os.rmdir(node.path(MP))
    out = _gate(node)
    assert out.returncode == 1 and 'O_DIRECT IO fails or hangs' in out.stdout and 'stays' in out.stdout
    assert os.path.exists(node.path(MARK)) and node.called('ha-manager')[-1].endswith('enable node1')


@pytest.mark.parametrize('setup, why', [
    (lambda n: n.flag('quorate', False), 'no quorum'),
    (lambda n: n.set_mounts([]), '/etc/pve is not mounted'),
    (lambda n: n.f('etc/pegaprox/ocfs2/domain.conf', n.read('etc/pegaprox/ocfs2/domain.conf').replace(
        'HA_MAINTENANCE=1', 'HA_MAINTENANCE=0')), 'off for this domain'),
    (lambda n: n.f('etc/pve/ha/resources.cfg', ''), 'no HA resources'),
])
def test_without_quorum_pmxcfs_ha_resources_or_the_switch_nothing_is_set(node, setup, why):
    node.set_mounts([('/etc/pve', 'fuse')])
    setup(node)
    out = _gate(node)
    assert out.returncode == 1 and why in out.stdout, out.stdout
    assert [c for c in node.called('ha-manager') if 'enable' in c] == [] and not os.path.exists(node.path(MARK))


def test_a_datastore_whose_unit_is_disabled_is_not_missing(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    node.set_unit(f'pegaprox-ocfs2@{STOREID}.service', 'disabled', 'inactive')
    out = _gate(node)
    assert out.returncode == 0 and 'all 0 datastores are mounted' in out.stdout
    assert node.called('ha-manager') == []


def test_without_a_domain_the_gate_and_the_retry_have_nothing_to_do(node):
    os.unlink(node.path('etc/pegaprox/ocfs2/domain.conf'))
    assert _gate(node).returncode == 0
    assert node.run_file('ocfs2-retry').returncode == 0 and node.called('systemctl') == []


def test_the_retry_starts_what_is_enabled_and_missing_then_the_gate(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    node.set_unit('o2cb.service', 'enabled', 'failed')
    out = node.run_file('ocfs2-retry')
    assert out.returncode == 0, out.stdout
    calls = node.called('systemctl')
    assert 'start pegaprox-ocfs2-san.service o2cb.service' in calls
    assert f'restart pegaprox-ocfs2@{STOREID}.service' in calls
    assert calls[-1] == 'restart pegaprox-ocfs2-gate.service'
    assert (MP, 'ocfs2') in node.mounts()


def test_the_retry_leaves_disabled_units_alone(node):
    # a datastore being removed: its unit is disabled before it is unmounted
    node.set_mounts([('/etc/pve', 'fuse')])
    node.set_unit(f'pegaprox-ocfs2@{STOREID}.service', 'disabled', 'inactive')
    out = node.run_file('ocfs2-retry')
    assert out.returncode == 0 and (MP, 'ocfs2') not in node.mounts()
    assert [c for c in node.called('systemctl') if c.startswith(('start', 'restart pegaprox-ocfs2@'))] == []
    # o2cb during a teardown
    node.set_unit('o2cb.service', 'disabled', 'inactive')
    out = node.run_file('ocfs2-retry')
    assert out.returncode == 1 and 'o2cb is not enabled' in out.stdout
    assert [c for c in node.called('systemctl') if c.startswith('start')] == []


def test_after_half_an_hour_the_retry_runs_every_ten_minutes(node):
    node.f('proc/uptime', '7200.00 100.00\n')
    assert node.run_file('ocfs2-retry').returncode == 0
    first = len(node.called('systemctl'))
    assert first > 0
    assert node.run_file('ocfs2-retry').returncode == 0
    assert len(node.called('systemctl')) == first
    stamp = node.path('run/pegaprox-ocfs2-retry.stamp')
    with open(stamp) as fh:
        last = int(fh.read())
    with open(stamp, 'w') as fh:
        fh.write(f'{last - 601}\n')
    node.run_file('ocfs2-retry')
    assert len(node.called('systemctl')) > first
    # in the first half hour every timer run counts
    node.f('proc/uptime', '600.00 100.00\n')
    n = len(node.called('systemctl'))
    node.run_file('ocfs2-retry')
    assert len(node.called('systemctl')) > n


def test_a_failed_maintenance_request_leaves_no_marker(node):
    # without the marker nothing here ever lifts a maintenance, so it comes only with one that went through
    node.set_mounts([('/etc/pve', 'fuse')])
    node.rec('ha-manager', 'exit 255\n')
    out = _gate(node)
    assert out.returncode == 1 and 'requesting HA maintenance for node1 failed (exit 255)' in out.stdout
    assert not os.path.exists(node.path(MARK))


def test_a_marker_whose_maintenance_the_manager_does_not_show_asks_again(node):
    # a request the manager never acted on: the marker alone keeps no guest off this node
    node.set_mounts([('/etc/pve', 'fuse')])
    node.f(MARK, '1700000000\n')
    out = _gate(node)
    assert out.returncode == 1 and 'asking again' in out.stdout, out.stdout
    assert node.called('ha-manager') == ['crm-command node-maintenance enable node1']
    assert os.path.exists(node.path(MARK)) and '"node1":"maintenance"' in _status(node)
    # shown now: it stays as it is, and nothing is asked
    out = _gate(node)
    assert out.returncode == 1 and 'stays' in out.stdout and len(node.called('ha-manager')) == 1


def test_a_marker_that_cannot_be_written_asks_for_no_maintenance(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    # a file where the marker's directory belongs
    node.f('var/lib/pegaprox-ocfs2', 'x\n')
    out = _gate(node)
    assert out.returncode == 1 and 'cannot be written, HA maintenance is not requested' in out.stdout, out.stdout
    assert node.called('ha-manager') == [] and '"node1":"online"' in _status(node)


def test_a_marker_that_cannot_be_put_in_place_takes_the_request_back(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    node.rec('mv', 'exit 1\n')
    out = _gate(node)
    assert out.returncode == 1 and 'could not be put in place; taking the request back ended with exit 0' in out.stdout, out.stdout
    assert node.called('ha-manager') == ['crm-command node-maintenance enable node1',
                                         'crm-command node-maintenance disable node1']
    assert '"node1":"online"' in _status(node) and not os.path.exists(node.path(MARK))
    assert os.listdir(node.path('var/lib/pegaprox-ocfs2')) == []


def test_the_retry_starts_every_missing_datastore_in_one_call(node):
    # side by side, as at boot: one whose map does not come holds back none after it
    node.set_mounts([('/etc/pve', 'fuse')])
    node.f('etc/pegaprox/ocfs2/ocfsdata2.conf', 'FORMAT=1\n')
    node.set_unit('pegaprox-ocfs2@ocfsdata2.service', 'enabled', 'active')
    out = node.run_file('ocfs2-retry')
    assert out.returncode == 0, out.stdout
    calls = node.called('systemctl')
    restarts = [c for c in calls if c.startswith('restart pegaprox-ocfs2@')]
    assert restarts == [f'restart pegaprox-ocfs2@{STOREID}.service pegaprox-ocfs2@ocfsdata2.service']
    assert calls[-1] == 'restart pegaprox-ocfs2-gate.service'
    assert f'mounted {STOREID}' in out.stdout and 'mounted ocfsdata2' in out.stdout
    # one that does not come up is named and fails the run, the gate still runs
    node.set_mounts([('/etc/pve', 'fuse')])
    node.flag('fail-pegaprox-ocfs2@ocfsdata2.service')
    out = node.run_file('ocfs2-retry')
    assert out.returncode == 1 and 'ocfsdata2 is still not mounted' in out.stdout and f'mounted {STOREID}' in out.stdout
    assert node.called('systemctl')[-1] == 'restart pegaprox-ocfs2-gate.service'


def test_the_retry_starts_no_o2cb_once_a_teardown_disabled_the_san_unit(node):
    # a teardown disables the SAN unit, then stops o2cb, then disables it: in between o2cb is
    # down and still enabled
    node.set_mounts([('/etc/pve', 'fuse')])
    node.set_unit('pegaprox-ocfs2-san.service', 'disabled', 'active')
    node.set_unit('o2cb.service', 'enabled', 'inactive')
    out = node.run_file('ocfs2-retry')
    assert out.returncode == 1 and 'the SAN unit is not enabled' in out.stdout, out.stdout
    assert [c for c in node.called('systemctl') if c.startswith(('start', 'restart pegaprox-ocfs2@'))] == []


def test_a_datastore_unmounted_after_its_unit_was_disabled_is_left_alone(node):
    # a removal disables the unit, then unmounts: by the time the retry sees the datastore
    # unmounted the unit is disabled, and the retry looks at the unit after the mount
    node.rec('findmnt', f'''\
        for a; do mp=$a; done
        if [ "$mp" = {MP} ]; then
          echo "disabled inactive" > "{node.state}/units/pegaprox-ocfs2@{STOREID}.service"
        fi
        exit 1
    ''')
    out = node.run_file('ocfs2-retry')
    assert out.returncode == 0, out.stdout
    assert [c for c in node.called('systemctl') if c.startswith('restart pegaprox-ocfs2@')] == []


# MK Dec 2026 - the manager as the stub has it, with a request that takes its time or one
# the manager loses
def _manager(node, enable_after=0, disable_applies=True):
    on = 's/"node1":"online"/"node1":"maintenance"/'
    off = 's/"node1":"maintenance"/"node1":"online"/'
    status = node.path('etc/pve/ha/manager_status')
    node.rec('ha-manager', f'''\
        case "$*" in
          *enable*) sleep {enable_after}; sed -i '{on}' "{status}" ;;
          *disable*) [ {int(disable_applies)} = 0 ] || sed -i '{off}' "{status}" ;;
        esac
    ''')


def test_a_request_without_an_answer_keeps_the_marker_and_is_taken_down(node):
    # an enable that comes through after the gate stopped waiting is one nothing would lift
    # without the marker; the command is ended with the wait, so it does not come later
    node.set_mounts([('/etc/pve', 'fuse')])
    _manager(node, enable_after=8)
    began = time.monotonic()
    out = _gate(node)
    assert out.returncode == 1 and 'got no answer within 5s' in out.stdout, out.stdout
    assert os.path.exists(node.path(MARK)) and time.monotonic() - began < 8
    time.sleep(5)
    assert '"node1":"online"' in _status(node)
    # the next run asks again, and once it is shown the maintenance stays
    _manager(node)
    out = _gate(node)
    assert out.returncode == 1 and 'asking again' in out.stdout and '"node1":"maintenance"' in _status(node)


def test_the_marker_goes_only_once_the_manager_shows_the_maintenance_lifted(node):
    # disable only queues a request: one the manager loses leaves the node in maintenance, and
    # without the marker no run would ask again
    node.set_mounts([('/etc/pve', 'fuse')])
    _gate(node)
    node.set_mounts([('/etc/pve', 'fuse'), _mounted(node)])
    _manager(node, disable_applies=False)
    out = _gate(node)
    assert out.returncode == 0 and 'lifting the HA maintenance of node1 is requested' in out.stdout, out.stdout
    assert os.path.exists(node.path(MARK)) and '"node1":"maintenance"' in _status(node)
    # the next run asks again, and drops the marker once the maintenance is gone
    _manager(node)
    out = _gate(node)
    assert out.returncode == 0 and 'HA maintenance lifted' in out.stdout
    assert node.called('ha-manager')[-2:] == ['crm-command node-maintenance disable node1'] * 2
    assert not os.path.exists(node.path(MARK)) and '"node1":"online"' in _status(node)


def test_datastores_whose_probes_hang_are_probed_side_by_side(node):
    # one after the other, 20 s each, 16 of them took longer than the unit may run before the
    # gate got to its decision
    ids = [STOREID, 'ocfsdb', 'ocfsdc']
    for sid in ids[1:]:
        node.f(f'etc/pegaprox/ocfs2/{sid}.conf', store_conf_v2(sid, offline=None, oid=None, since=None, mode=None,
                                                               node=None, remount=None, reenable=None))
        node.set_unit(f'pegaprox-ocfs2@{sid}.service', 'enabled', 'active')
    node.set_mounts([('/etc/pve', 'fuse')] + [(f'/mnt/pve/{sid}', 'ocfs2', node.devnum(DATA)) for sid in ids])
    os.rename(os.path.join(node.bin, 'dd'), os.path.join(node.bin, 'dd.probe'))
    stub(node.bin, 'dd', f'''\
        case "$*" in *of=*/mnt/pve/*) sleep 25; exit 1 ;; esac
        exec "{node.bin}/dd.probe" "$@"
    ''')
    # the time to the gate's own exit: a dd that hangs outlives it, as it does on a node
    log = os.path.join(node.base, 'gate.out')
    with open(log, 'w') as fh:
        began = time.monotonic()
        p = subprocess.Popen([os.path.join(node.real, 'bash'), os.path.join(PKG, 'ocfs2-gate')], stdout=fh,
                             stderr=subprocess.DEVNULL, env=node.env(PEGAPROX_OCFS2_WAIT='2'))
        rc = p.wait(timeout=120)
        took = time.monotonic() - began
    with open(log) as fh:
        said = fh.read()
    assert rc == 1 and 'O_DIRECT IO fails or hangs on' in said, said
    assert all(f'/mnt/pve/{sid}' in said for sid in ids)
    assert took < 15, took
