"""What stands in <storage>/.pegaprox may have been put there by a node, and is neither
followed nor waited on.

The node agents write to the shared .pegaprox as root, so root on any node of the cluster
can plant a symlink, a fifo or a device in it, or make .pegaprox itself a link. The
heartbeat was written every five seconds with a plain open(..., 'w'): a symlink at
heartbeat_pegaprox_<id> made PegaProx overwrite a file of its own host (its start page, its
database), with node names from /nodes inside. The poison pill checks opened poison_<node>
as they found it, so a fifo stalled the server and a link to /dev/zero was read without
end; the other reads checked realpath and then opened, which leaves the entry to be
swapped in between and still blocks on a fifo.

Now a write goes into a fresh file moved into place, a read takes a regular file of that
directory only and no more than SHARE_READ_MAX of it, and a node name that is no plain
name never builds a path or reaches the heartbeat.

MK Jan 2027
"""
import json
import os
import subprocess
import sys
import textwrap
import threading
import types
from unittest.mock import MagicMock

import pytest

import pegaprox.core.manager as manager_mod
from pegaprox.core import ha
from pegaprox.core.manager import PegaProxManager

HTML_NODE = "<script>fetch('/api/users')</script>"


class _OneRound(threading.Event):
    """The writer's stop event, set at its first wait: one pass of the loop, failed or not."""
    def wait(self, timeout=None):
        self.set()
        return True


def _mgr(storage):
    m = PegaProxManager.__new__(PegaProxManager)
    m.id = 'c1'
    m.config = types.SimpleNamespace(name='lab', ha_enabled=True)
    m.ha_config = {'storage_heartbeat_path': str(storage), 'storage_heartbeat_enabled': True,
                   'dual_network_mode': True, 'poison_pill_enabled': True,
                   'storage_heartbeat_timeout': 30}
    m.ha_recovery_locks = {}
    m.ha_heartbeat_stop = _OneRound()
    m.ha_heartbeat_thread = None
    m.ha_node_status = {}
    m.current_host = '10.0.0.1'
    m.logger = MagicMock()
    return m


@pytest.fixture
def share(tmp_path, monkeypatch):
    monkeypatch.setattr(ha, 'instance_id', lambda: 'a' * 32)
    monkeypatch.setattr(ha, 'epoch', lambda: 1)
    root = tmp_path / 'shared'
    (root / '.pegaprox').mkdir(parents=True)
    return root


@pytest.fixture
def victim(tmp_path):
    """A file of the PegaProx host outside the share, as the start page is."""
    v = tmp_path / 'host' / 'index.html'
    v.parent.mkdir()
    v.write_text('<html>the start page</html>')
    return v


def _one_round(m):
    """One pass of the heartbeat writer: it stops at its first wait."""
    m._ha_storage_heartbeat_writer()


def test_a_symlink_at_the_heartbeat_is_replaced_not_followed(share, victim):
    beat = share / '.pegaprox' / 'heartbeat_pegaprox_c1'
    os.symlink(victim, beat)
    m = _mgr(share)
    m.ha_node_status = {'pve1': {'status': 'online'}}

    _one_round(m)

    assert victim.read_text() == '<html>the start page</html>'
    assert not beat.is_symlink() and beat.is_file()
    assert json.loads(beat.read_text())['nodes_status'] == {'pve1': 'online'}
    # no hidden temp file is left behind
    assert sorted(os.listdir(share / '.pegaprox')) == ['heartbeat_pegaprox_c1']


def test_a_node_name_with_markup_does_not_reach_the_heartbeat(share):
    m = _mgr(share)
    m.ha_node_status = {'pve1': {'status': 'online'}, HTML_NODE: {'status': 'online'},
                        'a/b': {'status': 'online'}}

    _one_round(m)

    data = json.loads((share / '.pegaprox' / 'heartbeat_pegaprox_c1').read_text())
    assert data['nodes_status'] == {'pve1': 'online'}


def test_a_symlink_at_a_poison_pill_is_replaced_not_followed(share, victim):
    pill = share / '.pegaprox' / 'poison_pve2'
    os.symlink(victim, pill)
    m = _mgr(share)

    assert m._ha_write_poison_pill('pve2', 'test') is True

    assert victim.read_text() == '<html>the start page</html>'
    assert not pill.is_symlink() and json.loads(pill.read_text())['target_node'] == 'pve2'


def test_a_pegaprox_directory_that_is_a_symlink_gets_no_heartbeat(share, tmp_path):
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.mkdir()
    os.rmdir(share / '.pegaprox')
    os.symlink(elsewhere, share / '.pegaprox')
    m = _mgr(share)

    _one_round(m)
    assert m._ha_write_poison_pill('pve2', 'test') is False
    with pytest.raises(FileNotFoundError):
        m._ha_recovery_lock_dir('pve2')

    assert os.listdir(elsewhere) == []


_CHECK = textwrap.dedent('''
    import sys, threading, types
    from unittest.mock import MagicMock
    from pegaprox.core.manager import PegaProxManager
    m = PegaProxManager.__new__(PegaProxManager)
    m.id = 'c1'
    m.ha_config = {'storage_heartbeat_path': sys.argv[1], 'storage_heartbeat_timeout': 30}
    m.ha_node_status = {'pve2': {}}
    m.current_host = '10.0.0.1'
    m.logger = MagicMock()
    import resource
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    m._ha_check_poison_pills()
    m._ha_check_node_agent_heartbeat('pve2')
    grown = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before
    print('returned, grown by', grown, 'KiB')
    assert grown < 64 * 1024, f'read {grown} KiB'
''')


def _bounded():
    # a read without end must not take the machine with it: the child dies first
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))


REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(manager_mod.__file__))))


def _check_in_a_child(share):
    """_ha_check_poison_pills and the agent heartbeat read, in a process of their own: a
    hang there is a hang of that process, not of the suite."""
    env = dict(os.environ, PEGAPROX_CONFIG_DIR=str(share.parent / 'config'),
               PEGAPROX_LOG_DIR=str(share.parent / 'logs'))
    try:
        done = subprocess.run([sys.executable, '-c', _CHECK, str(share)], capture_output=True,
                              text=True, timeout=30, cwd=REPO, env=env, preexec_fn=_bounded)
    except subprocess.TimeoutExpired:
        pytest.fail('the check did not come back from what the node put there')
    assert done.returncode == 0, done.stderr[-2000:]
    return done.stdout


def test_a_fifo_at_a_poison_pill_or_a_heartbeat_holds_nothing_up(share):
    os.mkfifo(share / '.pegaprox' / 'poison_pve2')
    os.mkfifo(share / '.pegaprox' / 'heartbeat_node_pve2')

    assert 'returned' in _check_in_a_child(share)


def test_a_link_to_an_endless_device_is_not_read(share):
    os.symlink('/dev/zero', share / '.pegaprox' / 'poison_pve2')
    os.symlink('/dev/zero', share / '.pegaprox' / 'heartbeat_node_pve2')

    assert 'returned' in _check_in_a_child(share)


def test_a_read_takes_no_more_than_its_bound(share):
    (share / '.pegaprox' / 'poison_pve2').write_bytes(b'x' * (manager_mod.SHARE_READ_MAX + 10))
    text = manager_mod.read_on_share(str(share / '.pegaprox'), 'poison_pve2')
    assert len(text) == manager_mod.SHARE_READ_MAX


@pytest.mark.parametrize('name', ['../x', 'a/b', '', '.', '..', 'x\0y'])
def test_a_name_of_more_than_one_component_is_refused(share, name):
    with pytest.raises(ValueError):
        manager_mod.write_on_share(str(share / '.pegaprox'), name, 'x')
    with pytest.raises(ValueError):
        manager_mod.read_on_share(str(share / '.pegaprox'), name)


def test_a_node_name_that_is_no_name_opens_no_poison_pill(share):
    # a name the cluster reports that walks out of .pegaprox, to a file laid out as a pill
    (share / '.pegaprox' / 'poison_x').mkdir()
    from datetime import datetime
    (share / 'planted').write_text(json.dumps({'timestamp': datetime.now().isoformat(),
                                               'reason': 'planted', 'issued_by': 'nobody'}))
    m = _mgr(share)
    m.ha_node_status = {'x/../../planted': {}, HTML_NODE: {}}

    m._ha_check_poison_pills()

    assert not m.logger.critical.called, m.logger.critical.call_args_list


def test_a_poison_pill_and_an_ack_are_read_as_before(share):
    m = _mgr(share)
    assert m._ha_write_poison_pill('pve2', 'test') is True
    m.ha_node_status = {'pve2': {}}
    m._ha_check_poison_pills()
    assert any('POISON PILL DETECTED' in c[0][0] for c in m.logger.critical.call_args_list)

    (share / '.pegaprox' / 'poison_ack_pve2').write_text(json.dumps({'vms_stopped': True}))
    assert m._ha_wait_for_poison_ack('pve2', timeout=5) is True
    assert os.listdir(share / '.pegaprox') == []


def test_the_agent_heartbeat_is_read_as_before(share):
    (share / '.pegaprox' / 'heartbeat_node_pve2').write_text(json.dumps({'vms': '100,101', 'cts': '200'}))
    m = _mgr(share)
    got = m._ha_check_node_agent_heartbeat('pve2')
    assert got['alive'] is True and got['running_vms'] == ['100', '101'] and got['running_cts'] == ['200']
