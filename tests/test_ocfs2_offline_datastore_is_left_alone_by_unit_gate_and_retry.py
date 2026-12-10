"""A datastore PegaProx took offline (OFFLINE=fsck or slots in <storeid>.conf, format 2) and the
node scripts, through a real bash:

  * its mount unit refuses with exit 3 and the reason; one still mounted stays mounted
  * the gate does not count it as missing, whether its unit is disabled (as PegaProx leaves
    it) or someone enabled it again: its guests were stopped before, HA maintenance for it
    would only keep the node from running the others. Its lines name it as held, so "all
    mounted" never reads as if it were one of them
  * the retry starts no disabled unit, this one included
  * the hold comes only with format 2 and only with its reason, id and start; anything less
    is a .conf the scripts cannot read, never a datastore to mount

MK Dec 2026
"""
import os

import pytest

from _ocfs2_node import DATA
from _ocfs2_scripts import STOREID, ScriptNode, store_conf_v2

MP = f'/mnt/pve/{STOREID}'
CONF = f'etc/pegaprox/ocfs2/{STOREID}.conf'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.set_mounts([('/etc/pve', 'fuse')])
    n.f(CONF, store_conf_v2())
    n.set_unit(f'pegaprox-ocfs2@{STOREID}.service', 'disabled', 'inactive')
    return n


@pytest.mark.parametrize('why', ['fsck', 'slots'])
def test_the_unit_of_an_offline_datastore_refuses_with_exit_3(node, why):
    node.f(CONF, store_conf_v2(offline=why))
    out = node.run_file('ocfs2-mount', 'start', STOREID, wait=2)
    assert out.returncode == 3, out.stdout
    assert f'{STOREID} is offline for {why} since 2025-12-01' in out.stdout and 'PegaProx brings it back' in out.stdout
    assert node.called('mount') == [] and (MP, 'ocfs2') not in node.mounts()


def test_one_still_mounted_stays_mounted(node):
    node.set_mounts([('/etc/pve', 'fuse'), (MP, 'ocfs2', node.devnum(DATA))])
    out = node.run_file('ocfs2-mount', 'start', STOREID, wait=2)
    assert out.returncode == 3 and 'but mounted on this node' in out.stdout
    assert node.called('umount') == [] and (MP, 'ocfs2') in node.mounts()


@pytest.mark.parametrize('unit', [('disabled', 'inactive'), ('enabled', 'failed')])
def test_the_gate_does_not_count_it_as_missing(node, unit):
    node.set_unit(f'pegaprox-ocfs2@{STOREID}.service', *unit)
    out = node.run_file('ocfs2-gate', wait=2)
    assert out.returncode == 0, out.stdout
    assert node.called('ha-manager') == []
    assert not os.path.exists(node.path('var/lib/pegaprox-ocfs2/ocfs2-ha-maint'))
    if unit[0] == 'enabled':
        assert f'{STOREID} is offline for fsck on purpose, not missing' in out.stdout
    assert f'all 0 datastores are mounted; held offline on purpose and not counted: {STOREID} (fsck)' in out.stdout


def test_the_gate_lifts_its_own_maintenance_with_an_offline_datastore_left_out(node):
    # a second datastore is mounted and the gate had set the maintenance before the check
    node.f('etc/pegaprox/ocfs2/other.conf', store_conf_v2('other', offline=None, oid=None, since=None, mode=None,
                                                          node=None, remount=None, reenable=None).replace(
        'FORMAT=2', 'FORMAT=1'))
    os.makedirs(node.path('mnt/pve/other'))
    node.set_unit('pegaprox-ocfs2@other.service', 'enabled', 'active')
    node.set_mounts([('/etc/pve', 'fuse'), ('/mnt/pve/other', 'ocfs2', node.devnum(DATA))])
    node.f('var/lib/pegaprox-ocfs2/ocfs2-ha-maint', '1764547200\n')
    node.f('etc/pve/ha/manager_status', '{"node_status":{"node1":"maintenance"}}\n')
    out = node.run_file('ocfs2-gate', wait=2)
    assert out.returncode == 0 and 'HA maintenance lifted' in out.stdout, out.stdout
    assert (f'all 1 datastores are mounted, HA maintenance lifted; held offline on purpose and not counted: '
            f'{STOREID} (fsck)') in out.stdout


def test_the_gate_names_the_held_one_next_to_one_that_is_missing(node):
    node.f('etc/pegaprox/ocfs2/other.conf', store_conf_v2('other', offline=None, oid=None, since=None, mode=None,
                                                          node=None, remount=None, reenable=None).replace(
        'FORMAT=2', 'FORMAT=1'))
    node.set_unit('pegaprox-ocfs2@other.service', 'enabled', 'failed')
    node.f(CONF, store_conf_v2(offline='slots'))
    out = node.run_file('ocfs2-gate', wait=2)
    assert f'not mounted: other; held offline on purpose and not counted: {STOREID} (slots)' in out.stdout, out.stdout


def test_the_retry_does_not_start_it(node):
    out = node.run_file('ocfs2-retry')
    assert out.returncode == 0, out.stdout
    assert [c for c in node.called('systemctl') if c.startswith(('start pegaprox-ocfs2@', 'restart pegaprox-ocfs2@'))] \
        == []
    assert (MP, 'ocfs2') not in node.mounts()


@pytest.mark.parametrize('text, why', [
    # the hold in a file of format 1: no older script would read it, no newer one takes it
    (store_conf_v2().replace('FORMAT=2', 'FORMAT=1'), 'is in format 1 and has'),
    (store_conf_v2(oid=None), 'without its reason, id or start'),
    (store_conf_v2(since=None), 'without its reason, id or start'),
    (store_conf_v2(offline=None), 'without its reason, id or start'),
    (store_conf_v2(offline='resize'), 'value for OFFLINE that is not one'),
    (store_conf_v2(oid='0123456789ABCDEF'), 'value for OFFLINE_ID that is not one'),
    (store_conf_v2(reenable='ocfsdata,a b'), 'value for REENABLE that is not one'),
])
def test_a_hold_short_of_its_parts_is_no_datastore_description(node, text, why):
    node.f(CONF, text)
    out = node.run_file('ocfs2-mount', 'start', STOREID, wait=2)
    assert out.returncode == 1 and why in out.stdout, out.stdout
    assert node.called('mount') == []
    # the gate cannot tell what it is: for it the datastore is missing
    node.set_unit(f'pegaprox-ocfs2@{STOREID}.service', 'enabled', 'failed')
    out = node.run_file('ocfs2-gate', wait=2)
    assert out.returncode == 1 and f'not mounted: {STOREID}' in out.stdout and why in out.stdout


def test_a_datastore_of_format_2_without_a_hold_mounts(node):
    node.f(CONF, store_conf_v2(offline=None, oid=None, since=None, mode=None, node=None, remount=None,
                               reenable=None))
    node.set_unit(f'pegaprox-ocfs2@{STOREID}.service', 'enabled', 'inactive')
    out = node.run_file('ocfs2-mount', 'start', STOREID, wait=2)
    assert out.returncode == 0 and (MP, 'ocfs2') in node.mounts(), out.stdout
