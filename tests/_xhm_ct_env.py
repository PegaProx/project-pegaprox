"""What the tests of the container moves share (core/xhm_incus_ct.py): the Incus lab fake with
real 7.0.2 tarballs, each member at an address of its own and spooling to its backups volume;
the Proxmox VE stub of tests/_incus_fake_xhm.py behind the SSH seams of core/xhm; both in the
registry the runs read; and a task as the start route builds it, its scratch directory in
the test's tmp dir. Import the fixtures by name.

MK Dec 2026 (#542, phase 4a)
"""
import io
import tarfile
import uuid

import pytest

from _incus_backup_env import manager, vmid_of  # noqa: F401
from _incus_env import lab_fake
from _incus_fake import _set_status
from _incus_fake_xhm import PveCluster
from pegaprox.core import ha, incus_tarball as tb, xhm, xhm_incus_ct as ct
from pegaprox.core.incus_policy import Caller
from pegaprox.core.xhm import XHMigrationTask
from pegaprox.globals import cluster_managers

CID = 'inc0ct5'
PVE = 'pve-lab'
ADMIN = Caller('admin', 'root', CID)
VZDUMP = ['vzdump', '200', '--mode', 'stop', '--compress', '0', '--stdout', '--quiet', '1']


@pytest.fixture
def lab(tmp_path):
    with lab_fake(incus3='Online') as fake:
        fake.workdir = str(tmp_path / 'fake')
        fake.real_backups = True
        for member in list(fake.members):
            fake.set_spool(member, backups_volume='local/backups')
            fake.listen_as(member)
        yield fake


@pytest.fixture
def incus(db, lab, monkeypatch):
    m = manager(lab, cid=CID)
    monkeypatch.setitem(cluster_managers, CID, m)
    yield m
    m.stop()


@pytest.fixture
def pve(tmp_path, monkeypatch):
    p = PveCluster(workdir=tmp_path / 'pve', cluster_id=PVE)
    p.patch(monkeypatch, xhm)
    monkeypatch.setitem(cluster_managers, PVE, p)
    return p


@pytest.fixture
def quick(monkeypatch):
    """No waits, and room on the PegaProx host whatever this machine has."""
    monkeypatch.setattr(ct, 'POLL', 0.01)
    monkeypatch.setattr(tb, 'free_bytes', lambda path: 64 << 30)


def make_task(tmp_path, direction, vmid, *, source_node='', target_node='', storage='local', network_map=None,
              start_after=False, remove_source=False, target_member='', vm_name='', **config):
    """A task as xhm_start builds it for a container move, its scratch in tmp_path."""
    mid = uuid.uuid4().hex[:8]
    to_incus = direction == 'pve_to_incus'
    cfg = dict(config, network_map=dict(network_map or {}), start_after=start_after, remove_source=remove_source)
    t = XHMigrationTask(mid, direction, PVE if to_incus else CID, source_node, str(vmid), CID if to_incus else PVE,
                        target_member if to_incus else target_node, storage, vm_name=vm_name, config=cfg,
                        vm_type='lxc', user='root', ip='127.0.0.1', target_project='default' if to_incus else '',
                        target_member=target_member if to_incus else '', caller=None if to_incus else ADMIN,
                        target_caller=ADMIN if to_incus else None)
    t.scratch = str(tmp_path / f'xhm-{mid}-scratch')
    return t


def run(task):
    """The run of the task as the route starts it (a user job), in this thread."""
    fn = ct.run_pve_ct_to_incus if task.direction == 'pve_to_incus' else ct.run_incus_ct_to_pve
    ha.as_job(fn, 'cross-hypervisor migration')(task)
    return task


def stopped(lab, mgr, name, project='default'):
    _set_status(lab.instance(name, project), 'Stopped', lab.now())
    assert mgr.refresh_cache(force=True)
    return vmid_of(mgr, name, project)


def imports(lab):
    return [c for c in lab.calls if c.method == 'POST' and c.path == '/1.0/instances']


def owners(entries):
    """{name: (kind, uid, gid, link, data)} of rootfs entries (_incus_fake_tar.entry rows)."""
    return {e['name']: (e['type'], e['uid'], e['gid'], e['link'], e['data']) for e in entries}


def tar_of(rows, fmt=tarfile.GNU_FORMAT):
    """A tar stream of rows (name, kind, uid, gid, data or link), kinds file, dir, symlink,
    hardlink, block: what a test hands as the stdout of a vzdump."""
    buf = io.BytesIO()
    kinds = {'file': tarfile.REGTYPE, 'dir': tarfile.DIRTYPE, 'symlink': tarfile.SYMTYPE,
             'hardlink': tarfile.LNKTYPE, 'block': tarfile.BLKTYPE}
    with tarfile.open(fileobj=buf, mode='w', format=fmt) as tw:
        for name, kind, uid, gid, data in rows:
            ti = tarfile.TarInfo(name)
            ti.type, ti.uid, ti.gid = kinds[kind], uid, gid
            ti.mode = 0o755 if kind == 'dir' else 0o644
            if kind in ('symlink', 'hardlink'):
                ti.linkname = data
                tw.addfile(ti)
            elif kind == 'file':
                ti.size = len(data)
                tw.addfile(ti, io.BytesIO(data))
            else:
                tw.addfile(ti)
    return buf.getvalue()


def vzdump_gives(pve, stdout, rc=0, stderr=''):
    """The next vzdumps on the stub answer stdout (bytes) and exit rc."""
    def answer(node, args, chan, run_, done):
        return done(rc, stdout, stderr)
    pve._cmd_vzdump = answer
