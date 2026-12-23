"""pegaprox-ocfs2@<storeid> (packaging/ocfs2/ocfs2-mount) while the regions or the nodes of the
domain change, through a real bash:

  * domain.conf in format 2 holds up to two hashes of cluster.conf and of the running cluster:
    the configuration before the change and the one after it. A node on either one mounts,
    one on neither does not
  * a datastore whose LUN is a heartbeat region mounts only where o2cb heartbeats on the very
    map the datastore is mounted from: o2cb found the region by its UUID, and a copy of the
    LUN would put the heartbeat and the mount on two devices of one filesystem
  * format 1 keeps one hash each and no region UUIDs

MK Dec 2026
"""
import os

import pytest

from _ocfs2_node import CLUSTER, DATA, DATA_UUID, HB, NODES, REGIONS, THICK, dm_of
from _ocfs2_scripts import STOREID, ScriptNode, domain_conf_v2
from pegaprox.core import ocfs2_files as F

MP = f'/mnt/pve/{STOREID}'
NODE_ROWS = [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in NODES.items()]
OLD = REGIONS
NEW = REGIONS + [DATA_UUID]


def _hashes(regions):
    return (F.sha256(F.cluster_conf(CLUSTER, NODE_ROWS, regions)),
            F.sha256(F.configfs_text(CLUSTER, 61, NODE_ROWS, regions)))


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.set_mounts([('/etc/pve', 'fuse')])
    return n


def _runs(node, regions):
    """the node runs `regions`: its cluster.conf and its configfs say so"""
    node.f('etc/ocfs2/cluster.conf', F.cluster_conf(CLUSTER, NODE_ROWS, regions))
    if DATA_UUID in regions:
        for k, v in (('dev', dm_of(1, DATA)), ('pid', '4300'), ('blocks', '255')):
            node.f(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/{DATA_UUID}/{k}', v + '\n')


def _conf(node, conf, cfs, wwids=None, uuids=None):
    node.f('etc/pegaprox/ocfs2/domain.conf', domain_conf_v2(wwids or HB + [DATA], uuids or NEW, conf, cfs))


def _start(node):
    return node.run_file('ocfs2-mount', 'start', STOREID, wait=2)


@pytest.mark.parametrize('runs', [OLD, NEW])
def test_a_node_on_either_side_of_the_change_mounts(node, runs):
    # the datastore's LUN becomes the fourth region: during the change domain.conf holds both
    _runs(node, runs)
    (oc, ocfs), (nc, ncfs) = _hashes(OLD), _hashes(NEW)
    _conf(node, [oc, nc], [ocfs, ncfs])
    out = _start(node)
    assert out.returncode == 0, out.stdout
    assert (MP, 'ocfs2') in node.mounts()


def test_the_order_of_the_two_hashes_does_not_matter(node):
    _runs(node, NEW)
    (oc, ocfs), (nc, ncfs) = _hashes(OLD), _hashes(NEW)
    _conf(node, [nc, oc], [ncfs, ocfs])
    assert _start(node).returncode == 0


@pytest.mark.parametrize('which, why', [
    ('conf', 'is not the one PegaProx wrote'),
    ('cfs', 'another configuration than PegaProx set up'),
])
def test_a_node_on_neither_side_does_not_mount(node, which, why):
    _runs(node, NEW)
    (oc, ocfs), (nc, ncfs) = _hashes(OLD), _hashes(NEW)
    other = _hashes(REGIONS[:2])
    if which == 'conf':
        _conf(node, [oc, other[0]], [ocfs, ncfs])
    else:
        _conf(node, [oc, nc], [ocfs, other[1]])
    out = _start(node)
    assert out.returncode == 1 and why in out.stdout, out.stdout
    assert node.called('mount') == []


def test_a_region_datastore_mounts_only_where_its_region_runs_on_its_map(node):
    _runs(node, NEW)
    nc, ncfs = _hashes(NEW)
    _conf(node, nc, ncfs)
    assert _start(node).returncode == 0
    node.set_mounts([('/etc/pve', 'fuse')])
    # o2cb picked up a copy of the LUN on another map for the region
    node.f(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/{DATA_UUID}/dev', dm_of(1, THICK) + '\n')
    out = _start(node)
    assert out.returncode == 1, out.stdout
    assert (f'region {DATA_UUID} runs on {dm_of(1, THICK)} here, another device than {dm_of(1, DATA)}, '
            f'the map of {DATA}') in out.stdout
    assert node.called('mount') == [MP]
    # a region whose heartbeat has no device at all is no better
    node.f(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/{DATA_UUID}/dev', '\n')
    out = _start(node)
    assert out.returncode == 1 and f'region {DATA_UUID} runs on no device here' in out.stdout


def test_one_mounted_already_has_its_region_on_its_map_as_well(node):
    _runs(node, NEW)
    nc, ncfs = _hashes(NEW)
    _conf(node, nc, ncfs)
    node.set_mounts([('/etc/pve', 'fuse'), (MP, 'ocfs2', node.devnum(DATA))])
    node.f(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/{DATA_UUID}/dev', dm_of(1, THICK) + '\n')
    out = _start(node)
    assert out.returncode == 1 and 'another device than' in out.stdout and (MP, 'ocfs2') in node.mounts()


def test_a_datastore_that_is_no_region_has_no_region_to_match(node):
    # format 2, but the datastore's UUID is none of the regions
    oc, ocfs = _hashes(OLD)
    _conf(node, oc, ocfs, wwids=HB, uuids=OLD)
    out = _start(node)
    assert out.returncode == 0, out.stdout


@pytest.mark.parametrize('text, why', [
    # format 1 with what only format 2 has
    (lambda c, cfs: '\n'.join([F.HEADER, 'FORMAT=1', f'CLUSTER={CLUSTER}', f'HB_WWIDS={",".join(HB)}', 'TARGETS=',
                               'HA_MAINTENANCE=1', f'CONF_SHA256={c},{c}', f'CONFIGFS_SHA256={cfs}', 'HELD=']) + '\n',
     'is in format 1 and has keys of format 2'),
    (lambda c, cfs: '\n'.join([F.HEADER, 'FORMAT=1', f'CLUSTER={CLUSTER}', f'HB_WWIDS={",".join(HB)}',
                               f'REGION_UUIDS={",".join(REGIONS)}', 'TARGETS=', 'HA_MAINTENANCE=1',
                               f'CONF_SHA256={c}', f'CONFIGFS_SHA256={cfs}', 'HELD=']) + '\n',
     'is in format 1 and has keys of format 2'),
    # three hashes are no change PegaProx makes
    (lambda c, cfs: domain_conf_v2(HB, REGIONS, [c, c, c], cfs), 'value for CONF_SHA256 that is not one'),
    (lambda c, cfs: domain_conf_v2(HB, REGIONS[:2], c, cfs), 'names 3 region LUNs and 2 region UUIDs'),
])
def test_a_domain_conf_of_neither_format_is_refused(node, text, why):
    oc, ocfs = _hashes(OLD)
    node.f('etc/pegaprox/ocfs2/domain.conf', text(oc, ocfs))
    out = _start(node)
    assert out.returncode == 1 and why in out.stdout, out.stdout
    assert node.called('mount') == []
