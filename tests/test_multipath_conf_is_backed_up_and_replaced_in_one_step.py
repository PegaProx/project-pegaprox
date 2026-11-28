"""multipath.conf is backed up next to itself and then replaced in one rename.

The Easy Setup wrote it with `echo ... | base64 -d > /etc/multipath.conf`: the old file was
truncated before the new one had arrived, so a cut connection or a full disk left an empty
or half file, and multipathd read that at its next restart. The node command of
_mp_write_script is run here through a real bash against a file in a temporary directory.

MK Nov 2026
"""
import hashlib
import os
import shlex
import shutil
import stat
import subprocess
import time

import pytest

from pegaprox.api import datacenter as dc

OLD = 'defaults {\n    user_friendly_names no\n}\n'
NEW = dc.generate_multipath_conf('pure', 'service-time')


def _run(target, data, digest=None, path_prefix=None):
    script = dc._mp_write_script(digest or hashlib.sha256(data.encode()).hexdigest(), target=str(target))
    env = dict(os.environ)
    if path_prefix:
        env['PATH'] = f'{path_prefix}:{env.get("PATH", "/usr/bin:/bin")}'
    return subprocess.run(['bash', '-c', script], input=data, capture_output=True, text=True,
                          env=env, timeout=30)


def _leftovers(d):
    return sorted(p.name for p in d.iterdir() if '.pegaprox.' in p.name)


@pytest.fixture
def etc(tmp_path):
    # tmp_path itself holds what conftest puts there
    d = tmp_path / 'etc'
    d.mkdir()
    return d


def test_the_old_file_is_kept_and_the_new_one_moved_into_place(etc):
    target = etc / 'multipath.conf'
    target.write_text(OLD)
    target.chmod(0o600)
    old_inode = target.stat().st_ino

    r = _run(target, NEW)
    assert r.returncode == 0, r.stderr
    lines = r.stdout.strip().splitlines()
    assert lines[-1] == 'written'
    backup = next(ln[len('backup='):] for ln in lines if ln.startswith('backup='))
    assert os.path.dirname(backup) == str(etc)
    assert os.path.basename(backup).startswith('multipath.conf.bak.')
    assert open(backup).read() == OLD
    # cp -p: the backup keeps the mode of the old file
    assert stat.S_IMODE(os.stat(backup).st_mode) == 0o600
    assert target.read_text() == NEW
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    # a new inode: the file was renamed over the old one, not written into it
    assert target.stat().st_ino != old_inode
    assert _leftovers(etc) == []


def test_a_second_run_in_the_same_second_keeps_the_first_backup(etc):
    target = etc / 'multipath.conf'
    target.write_text(OLD)
    assert _run(target, NEW).returncode == 0
    assert _run(target, NEW + '# again\n').returncode == 0
    backups = sorted(p for p in etc.iterdir() if p.name.startswith('multipath.conf.bak.'))
    assert len(backups) == 2
    assert sorted(p.read_text() for p in backups) == sorted([OLD, NEW])


def test_a_run_that_picked_its_backup_name_first_never_copies_over_the_backup_of_another(tmp_path, etc):
    """B takes its backup name, A writes all the way through in the same second, then B
    copies. With a name that was only tested for, B's copy of A's new file went onto the
    one backup of the original."""
    bindir, hold = tmp_path / 'bin', tmp_path / 'hold'
    bindir.mkdir()
    hold.mkdir()
    (bindir / 'date').write_text('#!/bin/sh\necho 20261128120000\n')
    # cp of the run with HOLD set waits until the test lets it go
    (bindir / 'cp').write_text('#!/bin/sh\n'
                               'if [ -n "${HOLD:-}" ]; then\n'
                               '  : > "$HOLD/waiting"\n'
                               '  n=0\n'
                               '  while [ ! -e "$HOLD/go" ] && [ $n -lt 600 ]; do sleep 0.05; n=$((n+1)); done\n'
                               'fi\n'
                               f'exec {shlex.quote(shutil.which("cp"))} "$@"\n')
    for name in ('date', 'cp'):
        (bindir / name).chmod(0o755)
    target = etc / 'multipath.conf'
    target.write_text(OLD)
    new_a, new_b = NEW, NEW + '# the second run\n'

    script_b = dc._mp_write_script(hashlib.sha256(new_b.encode()).hexdigest(), target=str(target))
    env_b = dict(os.environ, HOLD=str(hold), PATH=f'{bindir}:{os.environ.get("PATH", "/usr/bin:/bin")}')
    b = subprocess.Popen(['bash', '-c', script_b], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True, env=env_b)
    try:
        b.stdin.write(new_b)
        b.stdin.close()
        for _ in range(600):
            if (hold / 'waiting').exists() or b.poll() is not None:
                break
            time.sleep(0.05)
        assert (hold / 'waiting').exists(), 'B never reached its backup copy'
        a = _run(target, new_a, path_prefix=bindir)
        assert a.returncode == 0, a.stderr
    finally:
        (hold / 'go').touch()
        _out, err_b = b.communicate(timeout=60)
    assert b.returncode == 0, err_b
    assert target.read_text() == new_b
    backups = sorted(p for p in etc.iterdir() if p.name.startswith('multipath.conf.bak.20261128120000'))
    # one backup per run: the original from A, A's file from B
    assert sorted(p.read_text() for p in backups) == sorted([OLD, new_a])
    assert _leftovers(etc) == []


def test_without_an_old_file_there_is_no_backup(etc):
    target = etc / 'multipath.conf'
    r = _run(target, NEW)
    assert r.returncode == 0 and r.stdout.strip() == 'written'
    assert target.read_text() == NEW
    assert [p.name for p in etc.iterdir()] == ['multipath.conf']


def test_a_file_that_arrived_damaged_changes_nothing(etc):
    target = etc / 'multipath.conf'
    target.write_text(OLD)
    r = _run(target, NEW[:-20], digest=hashlib.sha256(NEW.encode()).hexdigest())
    assert r.returncode == 72 and 'damaged' in r.stderr
    assert target.read_text() == OLD
    assert [p.name for p in etc.iterdir()] == ['multipath.conf']


def test_no_backup_no_write(tmp_path, etc):
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    cp = bindir / 'cp'
    cp.write_text('#!/bin/sh\necho "cp: cannot create regular file: No space left on device" >&2\nexit 1\n')
    cp.chmod(0o755)
    target = etc / 'multipath.conf'
    target.write_text(OLD)

    r = _run(target, NEW, path_prefix=bindir)
    assert r.returncode == 74 and 'could not back up' in r.stderr
    assert target.read_text() == OLD
    assert [p.name for p in etc.iterdir()] == ['multipath.conf']


def test_the_target_is_quoted_and_only_the_digest_is_in_the_command():
    script = dc._mp_write_script('ab' * 32, target="/tmp/odd dir/multipath.conf")
    assert "'/tmp/odd dir/multipath.conf'" in script
    assert 'defaults' not in script


@pytest.mark.parametrize('bad', ['default\n}\nblacklist_exceptions {', 'nope'])
def test_the_generator_takes_only_known_vendors_and_policies(bad):
    with pytest.raises(ValueError):
        dc.generate_multipath_conf(bad, 'service-time')
    with pytest.raises(ValueError):
        dc.generate_multipath_conf('default', bad)
