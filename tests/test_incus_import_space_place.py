"""The room of an import where Incus puts it (core/incus_backups.py import_space): the whole
tarball first to /var/lib/incus/backups on the member that gets it (the volume of
storage.backups_volume when the member has one, else its own root file system, read with df
over SSH), then the disk onto the pool. Phase 3a read twice the length on the pool, which
passes a member whose root file system is full while its pool sits on a disk of its own.
Not read is no room: the import is refused (fail closed), a plan may ask without that.

On the lab fake and its SSH side (tests/_incus_ssh_fake.py answers df from the fake's spool).
MK Dec 2026 (#542, phase 4a)
"""
import pytest

from _incus_backup_env import _go_like_sockets, _nothing_held_after, manager  # noqa: F401
from _incus_env import lab_fake
from _incus_fake_ops import backup_tarball
from _incus_ssh_lab import CID as SSH_CID, ssh_lab
from pegaprox.core import incus_backups
from pegaprox.core.incus_backups import df_row
from pegaprox.core.incus_policy import Caller

MIB = 1 << 20
GIB = 1 << 30
ROOT_TOTAL = 25 * GIB
ADMIN = Caller('admin', 'root', SSH_CID)


class _Page:
    def __init__(self, data):
        self.data, self.pos, self.reads = data, 0, 0

    def read(self, n=-1):
        self.reads += 1
        out = self.data[self.pos:self.pos + (len(self.data) if n is None or n < 0 else n)]
        self.pos += len(out)
        return out


def _import(mgr, size, caller=ADMIN, name='imp1'):
    data = backup_tarball(name, size=size)
    page = _Page(data)
    return mgr.import_backup(page, len(data), name=name, member='incus-2', caller=caller), page


def _df_runs(ssh, member='incus-2'):
    return [r for r in ssh.runs_on(member) if r.ran('df')]


@pytest.fixture
def lab_ssh(db, tmp_path, monkeypatch):
    with ssh_lab(db, tmp_path, monkeypatch) as (fake, ssh, mgr):
        fake.listen_as('incus-2')
        assert mgr.refresh_cache(force=True)
        yield fake, ssh, mgr


def test_the_old_check_of_twice_the_pool_passes_a_full_root_fs(lab_ssh):
    """The pool sits on a disk of its own with room for anything; the root file system,
    where Incus writes the upload first, has 1 MiB left. The import is refused before a byte
    of it goes out, and names the place."""
    fake, ssh, mgr = lab_ssh
    fake.members['incus-2']['_pools'] = {'local': (0, 100 * GIB)}
    fake.set_spool('incus-2', free=MIB, total=ROOT_TOTAL)
    r, page = _import(mgr, 3 * MIB)
    assert (r['http_status'], r['code']) == (507, 'INCUS_NO_SPACE'), r
    assert '/var/lib/incus/backups on incus-2 has 1 MiB free' in r['error']
    assert page.reads == 0 and fake.backup_uploads == []
    assert [(r.command, r.sudo) for r in _df_runs(ssh)] == [('df -P -B1 /var/lib/incus/backups', False)]


def test_with_room_on_the_root_fs_the_import_goes_and_its_disk_needs_room_on_the_pool(lab_ssh):
    fake, ssh, mgr = lab_ssh
    fake.members['incus-2']['_pools'] = {'local': (0, 100 * GIB)}
    fake.set_spool('incus-2', free=10 * GIB, total=ROOT_TOTAL)
    r, _page = _import(mgr, 3 * MIB)
    assert r['success'], r
    space = mgr.import_space(mgr._client, 'local', 'incus-2', MIB, disk=200 * GIB)
    assert space['ok'] is False and space['failure']['code'] == 'INCUS_NO_SPACE'
    assert 'local on incus-2 has 102400 MiB free, the import needs 204800 MiB' in space['failure']['error']


def test_a_dir_pool_on_the_root_fs_needs_the_tarball_and_the_disk_on_that_one_disk(lab_ssh):
    fake, ssh, mgr = lab_ssh
    # the lab: the dir pool local is a directory of the member's root file system
    fake.members['incus-2']['_pools'] = {'local': (ROOT_TOTAL - 5 * MIB, ROOT_TOTAL)}
    fake.set_spool('incus-2', free=5 * MIB, total=ROOT_TOTAL)
    r, page = _import(mgr, 3 * MIB)
    assert (r['http_status'], r['code']) == (507, 'INCUS_NO_SPACE') and 'needs 6 MiB' in r['error'], r
    assert page.reads == 0
    # gzip: the tarball is small, the disk it unpacks to is not
    space = mgr.import_space(mgr._client, 'local', 'incus-2', MIB, disk=3 * MIB)
    assert space['ok'] and space['checked'] and 'more on that disk' in space['text']


def test_the_backups_volume_is_read_over_rest_and_df_is_not_run(lab_ssh):
    fake, ssh, mgr = lab_ssh
    fake.set_spool('incus-2', backups_volume='local/backups')
    fake.members['incus-2']['_pools'] = {'local': (0, 5 * MIB)}
    r, _page = _import(mgr, 3 * MIB)
    assert (r['http_status'], r['code']) == (507, 'INCUS_NO_SPACE') and 'needs 6 MiB' in r['error'], r
    assert _df_runs(ssh) == []
    space = mgr.import_space(mgr._client, 'local', 'incus-2', 2 * MIB)
    assert space['ok'] and 'local/backups on incus-2 (storage.backups_volume)' in space['spool']['where']


@pytest.fixture
def lab_no_ssh(db):
    with lab_fake(incus3='Online') as fake:
        fake.listen_as('incus-2')
        m = manager(fake, cid=SSH_CID)
        yield fake, m
        m.stop()


def test_a_place_that_was_not_read_is_no_room_for_an_import_but_a_plan_may_ask(lab_no_ssh):
    fake, mgr = lab_no_ssh
    r, page = _import(mgr, MIB)
    assert (r['http_status'], r['code']) == (409, 'INCUS_SPOOL_UNCHECKED'), r
    assert 'Store the SSH key of the cluster' in r['error'] and 'storage.backups_volume' in r['error']
    assert page.reads == 0 and fake.backup_uploads == []
    space = mgr.import_space(mgr._client, 'local', 'incus-2', MIB, strict=False)
    assert space['ok'] is True and space['checked'] is False and 'could not be read' in space['text']
    # a pool short of the disk is still no room, read or not
    fake.members['incus-2']['_pools'] = {'local': (0, MIB // 2)}
    space = mgr.import_space(mgr._client, 'local', 'incus-2', MIB, strict=False)
    assert space['ok'] is False and space['failure']['code'] == 'INCUS_NO_SPACE'


def test_a_pool_whose_room_does_not_read_refuses_the_import(lab_ssh, monkeypatch):
    fake, ssh, mgr = lab_ssh
    fake.fail('/1.0/storage-pools/local/resources', status=500, message='boom')
    r, page = _import(mgr, MIB)
    assert r['success'] is False and 'The free space of local could not be read' in r['error'], r
    assert page.reads == 0


@pytest.mark.parametrize('text,row', [
    ('Filesystem     1-blocks       Used   Available Capacity Mounted on\n'
     '/dev/sda1   25149710336 2944364544 22205345792      12% /\n', (25149710336, 22205345792)),
    ('Filesystem 1B-blocks Used Available Use% Mounted on\n/dev/sdb1 1000 400 600 40% /var/lib/incus/storage-pools/x\n',
     (1000, 600)),
    ('Filesystem 1B-blocks Used Available Use% Mounted on\n', None),
    ('df: /var/lib/incus/backups: No such file or directory\n', None),
    ('Filesystem 1B-blocks Used Available Use% Mounted on\n/dev/sda1 0 0 0 0% /\n', None),
    ('', None),
])
def test_df_is_read_from_its_last_row_and_nothing_else_passes(text, row):
    assert df_row(text) == row


def test_the_xhm_cap_reads_its_variable_with_a_ceiling(monkeypatch):
    for raw, gb in (('', 100), ('0.5', 0.5), ('4096', 2048), ('0', 100), ('-3', 100), ('lots', 100)):
        monkeypatch.setenv('PEGAPROX_INCUS_XHM_MAX_GB', raw)
        assert incus_backups.xhm_max_bytes() == int(gb * GIB)
