"""What the tests of core/incus_ssh.py share: the lab (tests/_incus_env.py) with its SSH side,
a manager built from the stored row with the SSH fake's key, a known_hosts of the test's own,
and the clocks of the module turned down.

    with ssh_lab(db, tmp_path, monkeypatch) as (fake, ssh, mgr):
        mgr.get_node_syslog('incus-2')

MK Dec 2026 - Incus support, phase 3a
"""
import contextlib
import time

from _incus_env import lab_fake, lab_ssh, make_ssh_key, manager_from_db, ssh_row, store, trusted_identity
from pegaprox.core import incus_ssh

CID = 'inc0ssh3a'
KEY = make_ssh_key('pegaprox-tests')


def known_hosts(tmp_path, monkeypatch):
    """A known_hosts of the test's own (conftest does not move it), TOFU as shipped."""
    from pegaprox.utils import ssh_security
    path = tmp_path / 'known_hosts'
    monkeypatch.setattr(ssh_security, '_KNOWN_HOSTS', str(path))
    monkeypatch.delenv('PEGAPROX_SSH_STRICT_HOST_KEYS', raising=False)
    return path


def fast(monkeypatch, **more):
    """The waits of the module at test speed."""
    knobs = dict(REBOOT_POLL=0.05, LOOK_TIMEOUT=2, CONNECT_TIMEOUT=3, REBOOT_ANSWER=3, QUEUE_WAIT=5,
                 CLEAR_AFTER={'completed': 600, 'failed': 600})
    knobs.update(more)
    for name, value in knobs.items():
        monkeypatch.setattr(incus_ssh, name, value)


@contextlib.contextmanager
def ssh_lab(db, tmp_path, monkeypatch, cid=CID, key=KEY, **fast_knobs):
    """The lab with all three members online (incus-3 without internet), its SSH side, and
    a connected manager whose row has the key and the SSH fake's ports."""
    known_hosts(tmp_path, monkeypatch)
    fast(monkeypatch, **fast_knobs)
    with lab_fake(incus3='Online') as fake, lab_ssh(fake, key) as ssh:
        store(db, cid, fake, trusted_identity(fake), **ssh_row(ssh, key))
        mgr = manager_from_db(db, cid)
        try:
            assert mgr.connect(), mgr.connection_error
            assert mgr.refresh_cache(force=True)
            yield fake, ssh, mgr
        finally:
            mgr.stop()


def wait_task(task, seconds=20):
    """The update task once it ended (completed or failed)."""
    deadline = time.monotonic() + seconds
    while task.status not in ('completed', 'failed') and time.monotonic() < deadline:
        time.sleep(0.02)
    return task


def ran(ssh, member, *argv):
    """The runs on `member` that ran a step starting with argv."""
    return [r for r in ssh.runs_on(member) if r.ran(*argv)]
