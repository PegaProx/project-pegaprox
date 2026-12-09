"""The node installer (packaging/ocfs2/ocfs2-install) and /etc/ocfs2/cluster.conf of a cluster
that runs on the node, through a real bash:

  * a file that adds or drops a region of the running cluster is refused, the whole manifest
    with it: the region set of a running cluster changes through o2cb add-heartbeat and
    remove-heartbeat, one region at a time and checked
  * the same regions in another order pass, and so does another node set (adding a node to
    the domain rewrites cluster.conf on the members while o2cb runs)
  * with the cluster not running, or registered without any region up, any region set
    passes: nothing heartbeats or mounts from it, and an offline rewrite is how a node that
    was away during a change gets the new set
  * check mode only compares and refuses nothing

MK Dec 2026
"""
import os
import shutil
import subprocess

import pytest

from _ocfs2_node import CLUSTER, NODES, REGIONS, NodeRoot
from _ocfs2_scripts import PKG, link_tools
from pegaprox.core import ocfs2_files as F

INSTALLER = os.path.join(PKG, 'ocfs2-install')
NODE_ROWS = [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in NODES.items()]
CFG = f'sys/kernel/config/cluster/{CLUSTER}'


@pytest.fixture
def node(tmp_path):
    n = NodeRoot(os.path.realpath(tmp_path))
    link_tools(n.real)
    # the files of a test root belong to the test
    os.unlink(os.path.join(n.bin, 'id'))
    return n


def _install(node, text, check=False):
    manifest, keys = F.manifest({F.CLUSTER_CONF: text}, check=check)
    env = {'PATH': f'{node.bin}:{node.real}', 'HOME': node.base, 'LANG': 'C', 'PEGAPROX_OCFS2_ROOT': node.root,
           'PEGAPROX_OCFS2_PATH': f'{node.bin}:{node.real}'}
    out = subprocess.run([os.path.join(node.real, 'bash'), INSTALLER], input=manifest, capture_output=True,
                         text=True, env=env, timeout=60)
    return out, F.parse_install(out.returncode, out.stdout, out.stderr, keys)


def _on_node(node):
    with open(os.path.join(node.root, 'etc/ocfs2/cluster.conf')) as fh:
        return fh.read()


@pytest.mark.parametrize('regions', [REGIONS + ['B' * 32], REGIONS[:2], [REGIONS[0], REGIONS[1], 'B' * 32], []])
def test_a_file_that_changes_the_running_region_set_is_refused(node, regions):
    before = _on_node(node)
    out, res = _install(node, F.cluster_conf(CLUSTER, NODE_ROWS, regions))
    assert out.returncode == 3 and res['status'] == 'refused', out.stdout
    assert 'would change the regions of the cluster that runs here; that goes through o2cb only' in res['error']
    assert _on_node(node) == before


def test_the_same_regions_in_another_order_or_with_other_nodes_pass(node):
    text = F.cluster_conf(CLUSTER, NODE_ROWS, [REGIONS[2], REGIONS[0], REGIONS[1]])
    out, res = _install(node, text)
    assert res['ok'], out.stdout
    assert _on_node(node) == text
    # a fourth node joins: the members get the new node set while o2cb runs
    rows = NODE_ROWS + [{'node': 'node4', 'number': 4, 'ip': '192.0.2.14'}]
    text = F.cluster_conf(CLUSTER, rows, REGIONS)
    out, res = _install(node, text)
    assert res['ok'], out.stdout
    assert _on_node(node) == text


def test_any_region_set_passes_while_the_cluster_does_not_run(node):
    shutil.rmtree(os.path.join(node.root, CFG))
    text = F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS + ['B' * 32])
    out, res = _install(node, text)
    assert res['ok'], out.stdout
    assert _on_node(node) == text


def test_a_cluster_registered_without_a_region_up_is_not_running_one(node):
    # o2cb.init online found a region device missing and stopped the heartbeat again
    for r in REGIONS:
        shutil.rmtree(os.path.join(node.root, CFG, 'heartbeat', r))
    text = F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS[1:] + ['B' * 32])
    out, res = _install(node, text)
    assert res['ok'], out.stdout
    assert _on_node(node) == text


def test_another_clusters_running_regions_are_not_this_files(node):
    # the configfs of a cluster of another name says nothing about this one
    os.rename(os.path.join(node.root, CFG), os.path.join(node.root, 'sys/kernel/config/cluster/ppother000000'))
    out, res = _install(node, F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS[:1]))
    assert res['ok'], out.stdout


def test_check_mode_compares_and_refuses_nothing(node):
    out, res = _install(node, F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS + ['B' * 32]), check=True)
    assert res['ok'] and [e['result'] for e in res['entries']] == ['differs'], out.stdout
