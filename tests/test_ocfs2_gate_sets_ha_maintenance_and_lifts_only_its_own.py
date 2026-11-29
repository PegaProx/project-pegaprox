"""pegaprox-ocfs2-gate and pegaprox-ocfs2-retry (packaging/ocfs2/ocfs2-gate, ocfs2-retry) on a
made-up node, through a real bash:

  * a datastore that is not mounted puts the node into HA maintenance and leaves the marker
    /var/lib/pegaprox/ocfs2-ha-maint, once the request went through and not before
  * once every datastore is mounted and the O_DIRECT probe passes, the maintenance with the
    marker is lifted; without the marker nothing is lifted, and a maintenance someone else
    set is never touched, not even marked
  * a probe that fails keeps the maintenance; no quorum, /etc/pve not mounted or the
    domain's switch off set nothing
  * a datastore whose unit is disabled (being removed) is not missing
  * the retry starts o2cb and the datastore units that are enabled and not mounted, then
    the gate; nothing disabled; after half an hour it runs every 10 minutes

MK Nov 2026
"""
import os

import pytest

from _ocfs2_scripts import STOREID, ScriptNode

MP = f'/mnt/pve/{STOREID}'
MARK = 'var/lib/pegaprox/ocfs2-ha-maint'


@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def _status(node):
    return node.read('etc/pve/ha/manager_status')


def _gate(node):
    return node.run_file('ocfs2-gate', wait=2)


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
    node.set_mounts([('/etc/pve', 'fuse'), (MP, 'ocfs2')])
    out = _gate(node)
    assert out.returncode == 0 and 'HA maintenance lifted' in out.stdout
    assert node.called('ha-manager')[-1] == 'crm-command node-maintenance disable node1'
    assert not os.path.exists(node.path(MARK)) and '"node1":"online"' in _status(node)
    assert not os.path.exists(node.path(f'{MP}/.pegaprox-probe-node1'))
    # without the marker: all is well, and nothing is lifted
    node.f('etc/pve/ha/manager_status', _status(node).replace('"node1":"online"', '"node1":"maintenance"'))
    out = _gate(node)
    assert out.returncode == 0 and len(node.called('ha-manager')) == 2 and '"node1":"maintenance"' in _status(node)


def test_a_maintenance_someone_else_set_is_neither_marked_nor_lifted(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    node.f('etc/pve/ha/manager_status', _status(node).replace('"node1":"online"', '"node1":"maintenance"'))
    out = _gate(node)
    assert out.returncode == 1 and 'leaves it to whoever set it' in out.stdout
    assert node.called('ha-manager') == [] and not os.path.exists(node.path(MARK))


def test_a_probe_that_fails_keeps_the_maintenance(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    _gate(node)
    node.set_mounts([('/etc/pve', 'fuse'), (MP, 'ocfs2')])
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
