"""The node installer (packaging/ocfs2/ocfs2-install) edits /etc/fstab only where /etc is a
directory of its own: with /etc a symbolic link, the edit would go through it to wherever it
points. Such a root stops the edit, and the fstab behind the link stays as it was.

MK Nov 2026
"""
import os

from pegaprox.core import ocfs2_files as F
from _ocfs2_node import DATA
from _ocfs2_scripts import STOREID
from test_ocfs2_node_installer_writes_only_its_paths import Box


def test_an_etc_that_is_a_link_stops_the_fstab_edit(tmp_path):
    box = Box(os.path.realpath(tmp_path / 'node'))
    real = os.path.join(str(tmp_path), 'etc-elsewhere')
    os.rename(box.p('etc'), real)
    os.symlink(real, box.p('etc'))
    with open(os.path.join(real, 'fstab')) as fh:
        before = fh.read()
    for change in ({'fstab_set': {STOREID: F.fstab_line(STOREID, DATA, 4096)}}, {'fstab_remove': [STOREID]}):
        out, res = box.install(**change)
        assert not res['ok'] and 'below a symbolic link' in res['error'], out.stdout
        with open(os.path.join(real, 'fstab')) as fh:
            assert fh.read() == before
