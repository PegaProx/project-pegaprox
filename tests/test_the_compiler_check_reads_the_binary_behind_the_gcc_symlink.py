"""HRDN-7222 must read the gcc binary's mode, not its symlink's (#1456).

On Debian /usr/bin/gcc is a symlink to gcc-12 and a symlink's own mode
is always 777, so `stat` without -L failed the 750/700 test on every
node, however the binary itself was permissioned.
"""
import subprocess
from pathlib import Path


def test_the_compiler_check_reads_the_binary_behind_the_gcc_symlink(tmp_path):
    binary = tmp_path / 'gcc-12'
    binary.write_text('')
    binary.chmod(0o750)
    link = tmp_path / 'gcc'
    link.symlink_to(binary)

    src = (Path(__file__).resolve().parents[1]
           / 'pegaprox' / 'core' / 'manager.py').read_text()
    line = next(l for l in src.splitlines() if 'which gcc' in l)
    cmd = line.split('"', 1)[1].rsplit('"', 1)[0].replace('\\"', '"')
    cmd = cmd.replace('$(which gcc)', str(link))

    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    assert result.stdout.strip() == 'OK'
