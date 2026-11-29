"""The mount step (pegaprox/core/ocfs2_steps.py) on a made-up node, through a real bash: an
OCFS2 at the datastore's mountpoint is the datastore only when it sits on the map of the LUN
the datastore's conf names. Another one is neither "mounted already" nor unmounted: the step
fails with the reason and the filesystem stays as it is. A conf that names no single LUN
tells nothing, so the step fails as well.

MK Nov 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import DATA, FREE
from _ocfs2_scripts import STOREID, ScriptNode

MP = f'/mnt/pve/{STOREID}'
CONF = f'etc/pegaprox/ocfs2/{STOREID}.conf'


@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def _foreign(node):
    # an OCFS2 at the mountpoint with the device numbers of another LUN
    node.set_mounts([(MP, 'ocfs2', node.devnum(FREE)), ('/etc/pve', 'fuse')])


def _unit_calls(node):
    return [c for c in node.called('systemctl') if c.startswith(('start', 'stop'))]


def test_the_datastores_own_mount_is_there_already_and_unmounts(node):
    res = _run(node, T.mount(STOREID))
    assert res['ok'] and res['already'] and res['mounted'] is True, res
    assert _unit_calls(node) == []
    res = _run(node, T.unmount(STOREID))
    assert res['ok'] and res['mounted'] is False and not res['already'], res


def test_another_ocfs2_at_the_mountpoint_is_not_taken_as_mounted_already(node):
    _foreign(node)
    res = _run(node, T.mount(STOREID))
    assert not res['ok'] and not res['already'], res
    assert 'not on the LUN of ocfsdata' in res['error']
    # nothing started over it, nothing taken off
    assert _unit_calls(node) == [] and node.called('umount') == []
    assert (MP, 'ocfs2') in node.mounts()


def test_another_ocfs2_at_the_mountpoint_is_never_unmounted(node):
    _foreign(node)
    res = _run(node, T.unmount(STOREID))
    assert not res['ok'] and 'not on the LUN of ocfsdata' in res['error'], res
    assert _unit_calls(node) == [] and node.called('umount') == []
    assert (MP, 'ocfs2') in node.mounts()


@pytest.mark.parametrize('conf', [
    None,
    'FORMAT=1\nSTOREID=ocfsdata\n',
    f'WWID={DATA}\nWWID={DATA}\n',
    'WWID=../x\n',
], ids=['missing', 'no-wwid', 'twice', 'not-a-wwid'])
def test_a_conf_that_names_no_single_lun_tells_nothing(node, conf):
    if conf is None:
        os.unlink(node.path(CONF))
    else:
        node.f(CONF, conf)
    for call in (T.mount(STOREID), T.unmount(STOREID)):
        res = _run(node, call)
        assert not res['ok'] and 'names no single LUN' in res['error'], res
    assert _unit_calls(node) == [] and node.called('umount') == []
    assert (MP, 'ocfs2') in node.mounts()


def test_a_conf_that_is_a_link_tells_nothing(node):
    real = node.path('etc/pegaprox/ocfs2/elsewhere.conf')
    os.rename(node.path(CONF), real)
    os.symlink(real, node.path(CONF))
    res = _run(node, T.unmount(STOREID))
    assert not res['ok'] and 'names no single LUN' in res['error'], res
    assert node.called('umount') == []


def test_a_mount_the_unit_makes_from_another_lun_is_a_failure(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    # the unit mounts what the fstab entry names; the conf now names another LUN
    node.f(CONF, node.read(CONF).replace(f'WWID={DATA}', f'WWID={FREE}'))
    res = _run(node, T.mount(STOREID))
    assert not res['ok'] and 'not from the LUN of ocfsdata' in res['error'], res
    assert node.called('systemctl')[-1].startswith('start')
