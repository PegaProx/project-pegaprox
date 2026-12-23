"""The node scripts while the node left its OCFS2 domain for maintenance in PegaProx, through a
real bash. The leave writes /run/pegaprox/ocfs2-maint and unmounts the datastores; o2cb
keeps running. Until the rejoin takes the marker away:

  * the retry starts nothing at all and ends 0, so its timer does not mount again within
    minutes
  * the gate makes no HA call: PegaProx holds the node's maintenance itself
  * a datastore unit refuses to mount, naming the way back; one mounted already is still
    looked at as before
  * a marker that is only a link counts as well; without any marker all of it runs as before
  * the marker sits in /run, so a reboot clears it, and every shipped file carries bundle 2
    or later, 2 being the first that knows it

MK Dec 2026
"""
import os

import pytest

from _ocfs2_node import DATA
from _ocfs2_scripts import PKG, STOREID, ScriptNode
from pegaprox.core import ocfs2_files as F

MP = f'/mnt/pve/{STOREID}'
MAINT = 'run/pegaprox/ocfs2-maint'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.set_mounts([('/etc/pve', 'fuse')])
    n.set_unit('o2cb.service', 'enabled', 'active')
    return n


def _leave(node, link=False):
    if link:
        os.makedirs(os.path.dirname(node.path(MAINT)), exist_ok=True)
        os.symlink('/nowhere', node.path(MAINT))
    else:
        node.f(MAINT, '1764547200\n')


@pytest.mark.parametrize('link', [False, True])
def test_the_retry_starts_nothing_while_the_node_is_out(node, link):
    _leave(node, link)
    node.set_unit('o2cb.service', 'enabled', 'failed')
    out = node.run_file('ocfs2-retry')
    assert out.returncode == 0 and 'left its OCFS2 domain for maintenance' in out.stdout, out.stdout
    assert node.called('systemctl') == [] and (MP, 'ocfs2') not in node.mounts()
    # not even its stamp: nothing was looked at
    assert not os.path.exists(node.path('run/pegaprox-ocfs2-retry.stamp'))


def test_the_gate_leaves_ha_as_it_is_while_the_node_is_out(node):
    _leave(node)
    out = node.run_file('ocfs2-gate', wait=2)
    assert out.returncode == 0 and 'the gate leaves HA as it is' in out.stdout, out.stdout
    assert node.called('ha-manager') == [] and node.called('pvecm') == []
    assert not os.path.exists(node.path('var/lib/pegaprox-ocfs2/ocfs2-ha-maint'))


def test_a_datastore_unit_does_not_mount_while_the_node_is_out(node):
    _leave(node)
    out = node.run_file('ocfs2-mount', 'start', STOREID, wait=2)
    assert out.returncode == 1, out.stdout
    assert 'left its OCFS2 domain for maintenance in PegaProx; leaving maintenance in PegaProx mounts it again' \
        in out.stdout
    assert node.called('mount') == [] and (MP, 'ocfs2') not in node.mounts()
    # one still mounted (a leave that was busy) goes through the checks as ever and stays
    node.set_mounts([('/etc/pve', 'fuse'), (MP, 'ocfs2', node.devnum(DATA))])
    out = node.run_file('ocfs2-mount', 'start', STOREID, wait=2)
    assert out.returncode == 0 and 'mounted already' in out.stdout, out.stdout


def test_without_the_marker_everything_runs_as_before(node):
    node.set_unit('o2cb.service', 'enabled', 'failed')
    out = node.run_file('ocfs2-retry')
    assert out.returncode == 0, out.stdout
    assert 'start pegaprox-ocfs2-san.service o2cb.service' in node.called('systemctl')
    assert (MP, 'ocfs2') in node.mounts()
    node.set_mounts([('/etc/pve', 'fuse')])
    out = node.run_file('ocfs2-gate', wait=2)
    assert out.returncode == 1 and node.called('ha-manager') == ['crm-command node-maintenance enable node1']


def test_the_marker_is_runtime_state_and_every_file_carries_bundle_2_or_later():
    for name in ('ocfs2-retry', 'ocfs2-gate', 'ocfs2-mount'):
        with open(os.path.join(PKG, name)) as fh:
            assert 'MAINT=$ROOT/run/pegaprox/ocfs2-maint' in fh.read(), name
    v = F.bundle()['version']
    assert v >= 2
    for src, _p, _m in F.BUNDLE_FILES:
        with open(os.path.join(PKG, src)) as fh:
            head = fh.read().split('\n')[:3]
        assert any(ln in (f'# PegaProx OCFS2 node bundle {v}', f'// PegaProx OCFS2 node bundle {v}') for ln in head), src
    with open(os.path.join(PKG, F.INSTALLER)) as fh:
        assert 'node bundle' not in '\n'.join(fh.read().split('\n')[:3])
