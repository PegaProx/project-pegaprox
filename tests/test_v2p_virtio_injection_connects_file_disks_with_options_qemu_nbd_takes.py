"""The VirtIO injection of the ESXi migration opens a disk on a file storage (dir, NFS, CIFS,
CephFS, GlusterFS, btrfs) with qemu-nbd before it writes the drivers into it. The script passed
--read-only=off, and qemu-nbd takes --read-only without an argument: every connect failed
("option '--read-only' doesn't allow an argument"), the step said NBD_CONNECT_FAILED, and the
guest came up without its VirtIO drivers. A connect is read-write without the option.

MK Dec 2026
"""
import re
import shutil
import subprocess

import pytest

from test_virtio_injection_node_prereqs_824 import _injection_node_script


def _connect_line():
    script = _injection_node_script()
    m = re.search(r'qemu-nbd (--connect="/dev/nbd\$n"[^;]*?) "\$VOL"', script)
    assert m, 'the qemu-nbd connect of the file-based branch is not in the node script'
    return m.group(1)


def test_the_connect_passes_no_argument_to_read_only():
    opts = _connect_line()
    assert '--read-only=' not in opts and '-r=' not in opts, opts
    # the drivers are written into the disk: the connect must not be read-only either
    assert '--read-only' not in opts.split() and '-r' not in opts.split(), opts


@pytest.mark.skipif(shutil.which('qemu-nbd') is None, reason='qemu-nbd is not installed')
def test_qemu_nbd_parses_the_options_of_the_connect(tmp_path):
    # the options as the node script passes them, against a device that is not there: qemu-nbd
    # gets past its option parsing and fails on the device, never on an option
    img = tmp_path / 'disk.raw'
    img.write_bytes(b'\0' * 1024 * 1024)
    opts = _connect_line().replace('"/dev/nbd$n"', str(tmp_path / 'no-such-nbd'))
    r = subprocess.run(['qemu-nbd', *opts.split(), str(img)], capture_output=True, text=True, timeout=30)
    assert "doesn't allow an argument" not in r.stderr and 'unrecognized option' not in r.stderr, r.stderr
    assert 'invalid option' not in r.stderr, r.stderr
