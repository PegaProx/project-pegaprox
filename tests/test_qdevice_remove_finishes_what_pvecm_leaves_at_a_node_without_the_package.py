"""Remove QDevice on a cluster where one node has no corosync-qdevice package.

A node that joined the cluster after the QDevice was set up often lacks the package.
`pvecm qdevice remove` first writes corosync.conf without the device and wipes
/etc/corosync/qdevice on every node, then stops and disables corosync-qdevice node by node
over SSH, and only then runs corosync-cfgtool -R. On the node without the package the
systemctl call fails and pvecm dies there: the device is out of the config, the daemons of
the nodes after it still run, corosync was not reloaded.

PegaProx asks pvecm once more after a failure. "No QDevice configured" then means the first
half went through, and PegaProx does the rest itself: stop, disable and wipe on every node
(errors of a missing unit ignored), corosync-cfgtool -R on one node, then the attachment and
the firewall rules go as after any removal. A node that does not take the cleanup, or a
reload that fails, is a warning in the job log that says what to run by hand; the removal
stands, since the device is out of corosync.conf.

A failure before corosync.conf (a node offline, the lock taken) still fails the job and
keeps the attachment, and a removal that went through asks pvecm only once.
MK Nov 2026
"""
import pytest

from pegaprox.core import qnetd

from test_qnetd_core import FakeCluster, FakeHelper, FakeShell, _run, world  # noqa: F401

STOP_FAILED = ("command '/usr/bin/ssh -e none -o BatchMode=yes -T root@10.0.0.9 -- systemctl stop "
               "corosync-qdevice' failed: exit code 5")


@pytest.fixture(autouse=True)
def _clean():
    qnetd.reset_for_tests()
    yield
    qnetd.reset_for_tests()


def _pvecm(world, *answers):
    """pvecm qdevice remove answers these in turn (the last one again after that);
    everything else as the fake cluster has it. Every script that reaches a node is kept
    in world.ran: a second login to a node replaces its shell in world.cluster.shells."""
    plain = world.cluster.answer
    left = list(answers)
    world.ran = []

    def answer(node, script, data):
        world.ran.append((node, script))
        if script == qnetd.REMOVE_SCRIPT and left:
            return left.pop(0) if len(left) > 1 else left[0]
        return plain(node, script, data)
    world.cluster.answer = answer


def _calls(world, script):
    return sorted(n for n, s in world.ran if s == script)


def _steps(view, step):
    return [(s['state'], s['message']) for s in view['steps'] if s['step'] == step]


def _attached(world):
    world.db.save_qnetd_attachment('c1', 'aaaaaaaaaaaa', 'pve', 'admin')


def test_a_pvecm_that_died_after_corosync_conf_is_finished_on_every_node(world):
    _attached(world)
    _pvecm(world, (255, '', STOP_FAILED), (255, '', 'No QDevice configured!'))
    view = _run(qnetd.Job('remove', 'aaaaaaaaaaaa', ['c1'], 'admin', ''), qnetd.run_remove)
    assert view['state'] == 'done' and view['clusters']['c1']['state'] == 'done'
    nodes = sorted(world.cluster.nodes)
    first = nodes[0]
    assert _calls(world, qnetd.REMOVE_SCRIPT) == [first, first]
    assert _calls(world, qnetd.CLEANUP_SCRIPT) == nodes
    assert _calls(world, qnetd.RELOAD_SCRIPT) == [first]
    assert world.db.list_qnetd_attachments(cluster_id='c1') == []
    said = _steps(view, 'remove')
    assert said[1][0] == 'warning' and 'corosync.conf' in said[1][1] and 'exit code 5' in said[1][1]
    assert said[2] == ('ok', 'QDevice state removed from every node, daemon stopped')
    assert said[-1] == ('ok', 'QDevice removed')
    assert _steps(view, 'corosync_reload') == [('ok', f'corosync-cfgtool -R on {first}')]


def test_the_cleanup_tolerates_the_missing_unit(world):
    """The cleanup is the one the setup's rollback uses: systemctl errors are swallowed, so the
    node without the package takes it too."""
    assert qnetd.CLEANUP_SCRIPT.startswith('systemctl stop corosync-qdevice >/dev/null 2>&1; ')
    assert 'systemctl disable corosync-qdevice >/dev/null 2>&1; ' in qnetd.CLEANUP_SCRIPT
    assert 'rm -rf -- /etc/corosync/qdevice' in qnetd.CLEANUP_SCRIPT
    assert '&&' not in qnetd.CLEANUP_SCRIPT


@pytest.mark.parametrize('unit,rc,said', [
    ('missing', 0, ''),                                       # a node without the package is clean
    ('stopped', 0, ''),
    ('stop-refused', 3, 'corosync-qdevice still runs'),
    ('disable-refused', 4, 'corosync-qdevice is still enabled'),
])
def test_the_cleanup_says_a_daemon_it_could_not_stop_or_disable(tmp_path, unit, rc, said):
    """MK Dec 2026 - the script answered with the rm's status only: a stop or a disable that
    failed read as a node cleaned. Run in bash against a stand-in systemctl."""
    import os
    import stat as st
    import subprocess
    fake = tmp_path / 'bin' / 'systemctl'
    fake.parent.mkdir()
    fake.write_text('#!/bin/sh\n'
                    'case "$UNIT:$1" in\n'
                    '  missing:*) exit 5 ;;\n'
                    '  stop-refused:stop) exit 1 ;;\n'
                    '  stop-refused:is-active) exit 0 ;;\n'
                    '  disable-refused:disable) exit 1 ;;\n'
                    '  disable-refused:is-enabled) exit 0 ;;\n'
                    '  *:is-active|*:is-enabled) exit 3 ;;\n'
                    'esac\nexit 0\n')
    fake.chmod(fake.stat().st_mode | st.S_IEXEC)
    state = tmp_path / 'qdevice'
    (state / 'net').mkdir(parents=True)
    script = qnetd.CLEANUP_SCRIPT.replace('/etc/corosync/qdevice', str(state))
    env = dict(os.environ, PATH=f"{fake.parent}:{os.environ.get('PATH', '')}", UNIT=unit)
    got = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True, timeout=30)
    assert got.returncode == rc, (got.returncode, got.stderr)
    assert said in got.stderr and not state.exists()


def test_a_cluster_whose_corosync_conf_has_no_qdevice_any_more_is_cleaned_on_its_nodes(world):
    """An earlier removal died after corosync.conf: pvecm answers "No QDevice configured" at
    once, and the attachment still stands. The daemons of the nodes may still run; they get
    the same rest as after a pvecm that stopped halfway. A member that is offline is named in
    the warning, as it gets nothing now."""
    _attached(world)
    _pvecm(world, (255, '', 'No QDevice configured!'))
    plain = world.cluster.entries
    world.cluster.entries = lambda: plain() + [{'type': 'node', 'name': 'pve9', 'online': 0, 'ip': '10.0.0.9'}]
    view = _run(qnetd.Job('remove', 'aaaaaaaaaaaa', ['c1'], 'admin', ''), qnetd.run_remove)
    assert view['state'] == 'done' and world.db.list_qnetd_attachments(cluster_id='c1') == []
    nodes = sorted(world.cluster.nodes)
    assert _calls(world, qnetd.CLEANUP_SCRIPT) == nodes
    assert _calls(world, qnetd.RELOAD_SCRIPT) == [nodes[0]]
    (state, message), = [s for s in _steps(view, 'remove') if 'by hand' in s[1]]
    assert state == 'warning' and 'pve9: offline' in message


def test_a_node_that_does_not_take_the_cleanup_is_a_warning_with_what_to_run(world):
    _attached(world)
    _pvecm(world, (255, '', STOP_FAILED), (255, '', 'No QDevice configured!'))
    stuck = sorted(world.cluster.nodes)[-1]
    plain = world.cluster.answer

    def answer(node, script, data):
        if script == qnetd.CLEANUP_SCRIPT and node == stuck:
            return 1, '', 'rm: cannot remove /etc/corosync/qdevice: Read-only file system'
        return plain(node, script, data)
    world.cluster.answer = answer
    view = _run(qnetd.Job('remove', 'aaaaaaaaaaaa', ['c1'], 'admin', ''), qnetd.run_remove)
    assert view['state'] == 'done' and world.db.list_qnetd_attachments(cluster_id='c1') == []
    (state, message), = [s for s in _steps(view, 'remove') if 'by hand' in s[1]]
    assert state == 'warning' and stuck in message and 'Read-only file system' in message
    assert 'systemctl stop corosync-qdevice' in message and 'by hand' in message
    # the reload runs on a node that did take it
    assert _calls(world, qnetd.RELOAD_SCRIPT) == [sorted(world.cluster.nodes)[0]]


def test_a_failed_reload_is_a_warning_and_the_removal_stands(world):
    _attached(world)
    _pvecm(world, (255, '', STOP_FAILED), (255, '', 'No QDevice configured!'))
    world.cluster.fail['reload'] = 1
    view = _run(qnetd.Job('remove', 'aaaaaaaaaaaa', ['c1'], 'admin', ''), qnetd.run_remove)
    assert view['state'] == 'done' and world.db.list_qnetd_attachments(cluster_id='c1') == []
    (state, message), = _steps(view, 'corosync_reload')
    assert state == 'warning' and 'reload broke' in message and 'by hand on one node' in message


def test_a_failure_before_corosync_conf_still_fails_and_keeps_the_attachment(world):
    _attached(world)
    offline = 'All nodes must be online! Node lost-node is offline, aborting.'
    _pvecm(world, (255, '', offline))
    view = _run(qnetd.Job('remove', 'aaaaaaaaaaaa', ['c1'], 'admin', ''), qnetd.run_remove)
    assert view['state'] == 'failed' and view['clusters']['c1']['error'] == offline
    assert world.db.list_qnetd_attachments(cluster_id='c1')
    # asked twice, nothing done on the nodes
    assert len(_calls(world, qnetd.REMOVE_SCRIPT)) == 2
    assert _calls(world, qnetd.CLEANUP_SCRIPT) == [] and _calls(world, qnetd.RELOAD_SCRIPT) == []


def test_a_removal_that_went_through_asks_pvecm_once(world):
    _attached(world)
    _pvecm(world)
    view = _run(qnetd.Job('remove', 'aaaaaaaaaaaa', ['c1'], 'admin', ''), qnetd.run_remove)
    assert view['state'] == 'done'
    assert len(_calls(world, qnetd.REMOVE_SCRIPT)) == 1 and _calls(world, qnetd.CLEANUP_SCRIPT) == []
    first = sorted(world.cluster.nodes)[0]
    assert [m for _st, m in _steps(view, 'remove')] == [f'pvecm qdevice remove on {first}', 'QDevice removed']
    assert not _steps(view, 'corosync_reload')


def test_a_second_try_that_removes_the_device_counts_as_the_removal(world):
    """A first try that broke off before corosync.conf (the cluster lock held by someone
    else) and a second one that went all the way: the QDevice is gone, so the job is done
    and the attachment goes, with no cleanup of PegaProx's own on top."""
    _attached(world)
    _pvecm(world, (255, '', "got lock request timeout"), (0, 'Removed QDevice.', ''))
    view = _run(qnetd.Job('remove', 'aaaaaaaaaaaa', ['c1'], 'admin', ''), qnetd.run_remove)
    assert view['state'] == 'done' and view['clusters']['c1']['state'] == 'done'
    assert world.db.list_qnetd_attachments(cluster_id='c1') == []
    assert len(_calls(world, qnetd.REMOVE_SCRIPT)) == 2 and _calls(world, qnetd.CLEANUP_SCRIPT) == []
    assert _steps(view, 'remove')[-1] == ('ok', 'QDevice removed')
