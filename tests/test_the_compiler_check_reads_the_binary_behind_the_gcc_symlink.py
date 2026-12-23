"""HRDN-7222 must read the gcc binary's mode, not its symlink's (#1456).

On Debian /usr/bin/gcc is a symlink to gcc-12 and a symlink's own mode
is always 777, so `stat` without -L failed the 750/700 test on every
node, however the binary itself was permissioned.
"""
import subprocess
from pathlib import Path

import pytest


def _check(tmp_path, mode):
    binary = tmp_path / 'gcc-12'
    binary.write_text('')
    binary.chmod(mode)
    link = tmp_path / 'gcc'
    link.symlink_to(binary)

    src = (Path(__file__).resolve().parents[1]
           / 'pegaprox' / 'core' / 'manager.py').read_text()
    line = next(l for l in src.splitlines() if 'which gcc' in l)
    cmd = line.strip()
    cmd = cmd.replace('$(which gcc)', str(link))

    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()


def test_the_compiler_check_reads_the_binary_behind_the_gcc_symlink(tmp_path):
    assert _check(tmp_path, 0o750) == 'OK'


# the mode as a whole: a gcc others may run (755), or one with a setuid, setgid or sticky bit
# (4750, 2700, 1750), is no restricted compiler, though its digits hold 750 or 700
@pytest.mark.parametrize('mode,want', [(0o700, 'OK'), (0o755, 'FAIL'), (0o4750, 'FAIL'),
                                       (0o2700, 'FAIL'), (0o1750, 'FAIL')])
def test_only_the_mode_750_or_700_passes(tmp_path, mode, want):
    assert _check(tmp_path, mode) == want
