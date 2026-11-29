"""pegaprox-ocfs2@<storeid> (packaging/ocfs2/ocfs2-mount) on a made-up node, through a real bash:

  * it mounts the datastore through its fstab entry once everything checks out
  * an OCFS2 mounted at the mountpoint already is taken for the datastore only after the same
    checks and only on the datastore's own map; anything else fails and stays mounted
  * it refuses, with the reason and without mounting: a filesystem of another UUID, another
    cluster name, a device smaller than the filesystem, a cluster.conf or a running cluster
    (configfs) other than PegaProx set up, o2cb offline, no fstab entry or one for another
    device, a .conf of another datastore
  * the stop unmounts without -l or -f; a busy mount stays mounted, the processes using it
    are listed and nothing is killed
  * an id that is no datastore's is refused before anything is read

MK Nov 2026
"""
import os
import re

import pytest

from _ocfs2_node import CLUSTER, DATA, dm_of
from _ocfs2_scripts import PKG, STOREID, ScriptNode

MP = f'/mnt/pve/{STOREID}'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.set_mounts([('/etc/pve', 'fuse')])
    return n


def _start(node):
    return node.run_file('ocfs2-mount', 'start', STOREID, wait=2)


def test_it_mounts_the_datastore_once_everything_checks_out(node):
    out = _start(node)
    assert out.returncode == 0, out.stdout
    assert node.called('mount') == [MP] and (MP, 'ocfs2') in node.mounts()
    assert os.path.isdir(node.path(MP))
    # what is at the mountpoint was asked, before and after the mount
    assert node.called('findmnt').count(f'-rn -o FSTYPE --mountpoint {MP}') == 2
    # mounted already: nothing to do, and nothing done
    out = _start(node)
    assert out.returncode == 0 and 'mounted already' in out.stdout and node.called('mount') == [MP]


@pytest.mark.parametrize('setup, why', [
    (lambda n: n.set_mounts([('/etc/pve', 'fuse'), (MP, 'ocfs2', '252:99')]),
     'holds an OCFS2 filesystem that is not on'),
    (lambda n: (n.set_mounts([('/etc/pve', 'fuse'), (MP, 'ocfs2', n.devnum(DATA))]),
                n.set_sb(DATA, 'o2cb', CLUSTER, 'G', 'E' * 32, STOREID)), 'carries the filesystem EEEE'),
    (lambda n: (n.set_mounts([('/etc/pve', 'fuse'), (MP, 'ocfs2', n.devnum(DATA))]),
                os.unlink(n.path(f'etc/pegaprox/ocfs2/{STOREID}.conf'))), 'is missing'),
    (lambda n: (n.set_mounts([('/etc/pve', 'fuse'), (MP, 'ocfs2', n.devnum(DATA))]),
                os.unlink(n.path(f'dev/disk/by-id/dm-uuid-mpath-{DATA}'))), 'the multipath map of'),
])
def test_one_mounted_already_has_to_be_the_datastore_as_well(node, setup, why):
    setup(node)
    out = _start(node)
    assert out.returncode == 1 and why in out.stdout, out.stdout
    assert 'mounted already' not in out.stdout
    # someone else's mount is reported, never taken down
    assert node.called('mount') == [] and node.called('umount') == [] and (MP, 'ocfs2') in node.mounts()


def test_a_mount_that_lands_on_another_device_is_no_success(node):
    node.rec('mount', f'for a; do mp=$a; done\necho "$mp ocfs2 252:99" >> "{node.state}/mounts"\n')
    out = _start(node)
    assert out.returncode == 1 and 'is mounted, but not from' in out.stdout, out.stdout


def _edit(node, rel, old, new):
    p = node.path(rel)
    with open(p) as fh:
        text = fh.read()
    assert old in text
    with open(p, 'w') as fh:
        fh.write(text.replace(old, new))


@pytest.mark.parametrize('setup, why', [
    (lambda n: n.set_sb(DATA, 'o2cb', CLUSTER, 'G', 'E' * 32, STOREID), 'carries the filesystem EEEE'),
    (lambda n: n.set_sb(DATA, 'o2cb', 'ppzzzzzzzzzz', 'G', 'D0000000000000000000000000000001', STOREID),
     'belongs to cluster ppzzzzzzzzzz'),
    (lambda n: n.set_sb(DATA, 'o2cb', CLUSTER, '', 'D0000000000000000000000000000001', STOREID),
     'no OCFS2 with global heartbeat'),
    (lambda n: n.set_sb(DATA), 'no OCFS2 with global heartbeat'),
    (lambda n: n.f(f'sys/block/{dm_of(1, DATA)}/size', f'{100 * 1024 ** 3 // 512 - 8}\n'),
     'the filesystem needs 107374182400'),
    (lambda n: _edit(n, 'etc/ocfs2/cluster.conf', 'number = 3', 'number = 4'), 'not the one PegaProx wrote'),
    (lambda n: n.f(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/dead_threshold', '31\n'),
     'another configuration than PegaProx set up'),
    (lambda n: n.f(f'sys/kernel/config/cluster/{CLUSTER}/node/node4/num', '4\n'),
     'cannot be read'),
    (lambda n: os.rename(n.path(f'sys/kernel/config/cluster/{CLUSTER}'), n.path('sys/kernel/config/cluster/gone')),
     f'o2cb cluster {CLUSTER} is not online'),
    (lambda n: _edit(n, 'etc/fstab', f'/dev/disk/by-id/dm-uuid-mpath-{DATA} {MP}', f'/dev/sdc {MP}'),
     'mounts something else'),
    (lambda n: _edit(n, 'etc/fstab', f' {MP} ', ' /mnt/pve/other '), 'no single entry'),
    (lambda n: _edit(n, f'etc/pegaprox/ocfs2/{STOREID}.conf', f'STOREID={STOREID}', 'STOREID=other'),
     'description of another datastore'),
    (lambda n: _edit(n, f'etc/pegaprox/ocfs2/{STOREID}.conf', f'MOUNTPOINT={MP}', 'MOUNTPOINT=/mnt/pve/other'),
     'mountpoint other than'),
    (lambda n: _edit(n, 'etc/pegaprox/ocfs2/domain.conf', f'CLUSTER={CLUSTER}', 'CLUSTER=ppzzzzzzzzzz'),
     'the domain of this node is ppzzzzzzzzzz'),
    (lambda n: _edit(n, f'etc/pegaprox/ocfs2/{STOREID}.conf', 'MIN_SIZE=', 'MIN_SIZE=0'), 'not one'),
])
def test_it_refuses_a_filesystem_it_does_not_expect(node, setup, why):
    setup(node)
    out = _start(node)
    assert out.returncode == 1 and why in out.stdout, out.stdout
    assert node.called('mount') == [] and (MP, 'ocfs2') not in node.mounts()


def test_a_map_that_does_not_show_up_fails_after_the_wait(node):
    os.unlink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{DATA}'))
    out = _start(node)
    assert out.returncode == 1 and 'did not show up within 2s' in out.stdout


def test_the_stop_unmounts_without_force_and_leaves_a_busy_mount_alone(node):
    node.set_mounts([(MP, 'ocfs2')])
    node.flag('busy')
    out = node.run_file('ocfs2-mount', 'stop', STOREID, wait=4)
    assert out.returncode == 1 and 'still busy, it stays mounted' in out.stdout
    assert 'qemu-system-x86' in out.stdout and (MP, 'ocfs2') in node.mounts()
    assert all(c == f'-- {MP}' for c in node.called('umount')) and node.called('fuser') == [f'-vm {MP}']
    node.flag('busy', False)
    out = node.run_file('ocfs2-mount', 'stop', STOREID)
    assert out.returncode == 0 and 'unmounted' in out.stdout and (MP, 'ocfs2') not in node.mounts()
    out = node.run_file('ocfs2-mount', 'stop', STOREID)
    assert out.returncode == 0


def test_no_shipped_script_unmounts_lazily_by_force_or_kills():
    for name in os.listdir(PKG):
        with open(os.path.join(PKG, name)) as fh:
            # the code, not the comments that say what it never does
            text = '\n'.join(ln for ln in fh.read().splitlines() if not ln.lstrip().startswith(('#', '//')))
        assert not re.search(r'umount\s[^\n]*-(l|f|[a-z]*[lf])\b', text), name
        assert not re.search(r'fuser\s[^\n]*-[a-z]*k', text), name
        assert not re.search(r'\bkill(all)?\b|\bpkill\b', text), name


@pytest.mark.parametrize('args', [('start', 'domain'), ('start', '../x'), ('start', 'x;reboot'), ('mount', STOREID),
                                  ('start',)])
def test_an_id_that_is_no_datastores_is_refused_before_anything_is_read(node, args):
    out = node.run_file('ocfs2-mount', *args)
    assert out.returncode == 2 and node.called('findmnt') == [] and node.called('mounted.ocfs2') == []


def test_a_mount_that_fails_is_reported_with_its_own_exit_code(node):
    # not as a hang: the exit code of a command run behind the deadline comes through
    node.rec('mount', 'echo "mount.ocfs2: Transport endpoint is not connected" >&2\nexit 32\n')
    out = _start(node)
    assert out.returncode == 1 and 'failed (exit 32): mount.ocfs2: Transport endpoint is not connected' in out.stdout
