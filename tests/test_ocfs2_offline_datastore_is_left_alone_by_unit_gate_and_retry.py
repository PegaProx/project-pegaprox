"""A datastore PegaProx took offline (OFFLINE=fsck or slots in <storeid>.conf, format 2) and the
node scripts, through a real bash:

  * its mount unit refuses with exit 3 and the reason; one still mounted stays mounted; a
    start reads the hold again right before its mount and after it, and takes back a mount
    the hold came in under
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
import subprocess
import time

import pytest

from _ocfs2_node import DATA
from _ocfs2_scripts import PKG, STOREID, ScriptNode, store_conf_v2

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


def _plain(node):
    node.f(CONF, store_conf_v2(offline=None, oid=None, since=None, mode=None, node=None, remount=None, reenable=None))


def test_a_hold_written_while_the_start_waits_for_the_map_keeps_it_unmounted(node):
    # MK Dec 2026 - the offline job writes the hold, disables the unit and takes "not mounted"
    # for done; a start that waited for the map meanwhile mounted all the same
    _plain(node)
    link = node.path(f'dev/disk/by-id/dm-uuid-mpath-{DATA}')
    target = os.readlink(link)
    os.unlink(link)
    p = subprocess.Popen([os.path.join(node.real, 'bash'), os.path.join(PKG, 'ocfs2-mount'), 'start', STOREID],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         env=node.env(PEGAPROX_OCFS2_WAIT='10'))
    time.sleep(1.5)
    node.f(CONF, store_conf_v2())
    os.symlink(target, link)
    out, _err = p.communicate(timeout=60)
    assert p.returncode == 3 and 'taken offline for fsck meanwhile' in out, out
    assert node.called('mount') == [] and (MP, 'ocfs2') not in node.mounts()


def test_a_mount_the_hold_came_in_under_is_taken_back(node):
    _plain(node)
    held = os.path.join(node.base, 'held.conf')
    with open(held, 'w') as fh:
        fh.write(store_conf_v2())
    node.rec('mount', f'''\
        cp "{held}" "{node.path(CONF)}"
        for a; do mp=$a; done
        echo "$mp ocfs2 $("{node.base}/devnum" "$mp")" >> "{node.state}/mounts"
    ''')
    out = node.run_file('ocfs2-mount', 'start', STOREID, wait=2)
    assert out.returncode == 3 and 'unmounting it again' in out.stdout, out.stdout
    assert node.called('umount') == [f'-- {MP}'] and (MP, 'ocfs2') not in node.mounts()
    # without a hold it mounts as before
    _plain(node)
    node.rec('mount', f'''\
        for a; do mp=$a; done
        echo "$mp ocfs2 $("{node.base}/devnum" "$mp")" >> "{node.state}/mounts"
    ''')
    out = node.run_file('ocfs2-mount', 'start', STOREID, wait=2)
    assert out.returncode == 0 and f'mounted {MP}' in out.stdout and (MP, 'ocfs2') in node.mounts()
