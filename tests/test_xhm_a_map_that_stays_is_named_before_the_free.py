"""An RBD image a failed copy could not unmap is named with its device and the unmap step.

_free_partial undid the kernel map of the partial volume and dropped the answer: Ceph does
not remove a mapped image, and the failed task told the operator 'pvesm free' only. The map
that failed the block device check was unmapped the same way before the caller ever knew
the device. Both say the device, the unmap error and the order of the two steps now.

MK Dec 2026
"""
import gevent
import types

import pytest

import pegaprox.core.xhm as xhm
from test_xhm_partial_volume_named import _Node

VOL = 'ceph-vm:vm-900-disk-0'


def _task():
    return types.SimpleNamespace(id='x1', target_storage='ceph-vm', target_node='pve-a', lines=[],
                                 log=lambda m: None)


def test_a_partial_volume_whose_map_stays_says_unmap_then_free():
    node = _Node(answers=(('rbd unmap', 16, b'rbd: sysfs write failed: Device or resource busy'),))
    left = xhm._free_partial(node, VOL, '/dev/rbd3')
    assert left and left.mapped == '/dev/rbd3' and 'Device or resource busy' in left
    assert not [c for c in node.calls if c.startswith('pvesm free')], 'Ceph refuses a mapped image'
    said = xhm._left_behind(_task(), VOL, left)
    assert said.index("'rbd unmap /dev/rbd3'") < said.index(f"'pvesm free {VOL}'")
    # an unmap that went: the free as before
    node = _Node()
    assert xhm._free_partial(node, VOL, '/dev/rbd3') == ''
    assert [c.split()[0:2] for c in node.calls] == [['rbd', 'unmap'], ['pvesm', 'free']]


def test_a_map_without_a_block_device_names_the_device_when_it_cannot_be_unmapped(monkeypatch):
    node = _Node(answers=(('test -b', 1, b''), ('rbd unmap', 16, b'busy')))
    real = node.exec_command

    def exec_command(cmd, timeout=None, **kw):
        if cmd.startswith('rbd map') or cmd.startswith('rbd --'):
            node.calls.append(cmd)
            from test_xhm_partial_volume_named import _Stream
            return _Stream(), _Stream(b'/dev/rbd7\n'), _Stream()
        return real(cmd, timeout=timeout, **kw)
    node.exec_command = exec_command
    monkeypatch.setattr(xhm.time, 'sleep', lambda s: gevent.sleep(0))
    from pegaprox.core import v2p
    monkeypatch.setattr(v2p, '_rbd_map_args', lambda path, opts: ['map', 'pool/vm-900-disk-0'])
    monkeypatch.setattr(v2p, '_ceph_storage_opts', lambda *a: {})
    task = _task()
    with pytest.raises(RuntimeError) as err:
        xhm._rbd_block_device(node, None, task, VOL, '/dev/rbd-pve/fsid/pool/vm-900-disk-0')
    assert "/dev/rbd7 stays mapped (busy): run 'rbd unmap /dev/rbd7' before 'pvesm free" in str(err.value)
