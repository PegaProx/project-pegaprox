"""SQLCipher, and with it a database encrypted with AES-256, on every platform PegaProx installs on.

requirements.txt gives Linux x86_64 sqlcipher3-binary and Linux aarch64, macOS and Windows the
sqlcipher3 wheel, on every Python PegaProx runs on. Everywhere else (32-bit ARM first) it gives
none: pip would build the sqlcipher3 source with conan, which knows no armv7l, and that one
failed build stops the whole `pip install -r` of update.sh and the updater.
packaging/sqlcipher3/install.sh fills that gap, and only that one:

  * it does nothing where requirements.txt brings a package (the same machines as the markers),
    nor next to an installed sqlcipher3 or sqlcipher3-binary: the two share one directory
  * else a wheel for the machine, or the pinned sqlcipher3 source, hash-checked, built in a
    throwaway venv without build isolation (no conan) and installed from that file alone
  * what it installed comes out again when it does not open a keyed database
  * a missing compiler or header is named by its Debian package before anything is built

The Docker image runs it on every platform after the requirements (arm/v7 builds, the others
only check, a plain image fails the build); deploy.sh brings the build tools from apt where it
builds and restarts PegaProx after a new SQLCipher, whose next start encrypts the database.

The script runs here against a stand-in python that records what pip is asked for, and for
real against a Python with and one without SQLCipher. NS Dec 2026
"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import textwrap

import pytest

try:
    from packaging.markers import Marker
except ImportError:  # pip always vendors it
    from pip._vendor.packaging.markers import Marker

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, 'packaging', 'sqlcipher3', 'install.sh')
PACKAGES = ('sqlcipher3-binary', 'sqlcipher3')
PYTHONS = ('3.10', '3.11', '3.12', '3.13', '3.14')
SDIST_SHA256 = 'b02a3edfc554c9197d63ab4c38a30f7682eec65b10e5be2c9285a0d6ffb7a29a'

# (sys_platform, platform_machine) -> the package pip installs there, None: the script's job
PLATFORMS = {
    ('linux', 'x86_64'): 'sqlcipher3-binary',
    ('linux', 'aarch64'): 'sqlcipher3',
    ('darwin', 'arm64'): 'sqlcipher3',
    ('darwin', 'x86_64'): 'sqlcipher3',
    ('win32', 'AMD64'): 'sqlcipher3',
    ('win32', 'ARM64'): 'sqlcipher3',
    ('win32', 'x86'): 'sqlcipher3',
    ('linux', 'armv7l'): None,
    ('linux', 'armv6l'): None,
    ('linux', 'i686'): None,
    ('linux', 'ppc64le'): None,
    ('linux', 's390x'): None,
    ('linux', 'riscv64'): None,
}


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _requirement_lines():
    for line in _read('requirements.txt').splitlines():
        line = line.split('#', 1)[0].strip()
        m = re.match(r'^([A-Za-z0-9_.-]+)\s*[<>=!~][^;]*(?:;\s*(.+))?$', line)
        if m and m.group(1).lower() in PACKAGES:
            yield m.group(1).lower(), m.group(2)


def _installs(sys_platform, machine, python):
    env = {'sys_platform': sys_platform, 'platform_machine': machine, 'python_version': python,
           'platform_python_implementation': 'CPython', 'os_name': 'nt' if sys_platform == 'win32' else 'posix'}
    return sorted(n for n, marker in _requirement_lines() if marker is None or Marker(marker).evaluate(env))


@pytest.mark.parametrize('python', PYTHONS)
@pytest.mark.parametrize('where', sorted(PLATFORMS), ids=lambda w: f'{w[0]}-{w[1]}')
def test_pip_gives_each_platform_one_package_at_most_on_every_python(where, python):
    want = PLATFORMS[where]
    assert _installs(*where, python) == ([want] if want else [])


def _script_machines():
    """The Linux machines the script leaves to requirements.txt, as its own check names them."""
    m = re.search(r'sys\.platform == "linux" and platform\.machine\(\) not in \(([^)]*)\)', _read('packaging', 'sqlcipher3', 'install.sh'))
    assert m, 'the machine check of install.sh moved'
    return set(re.findall(r'"([^"]+)"', m.group(1)))


def test_the_script_and_deploy_sh_leave_exactly_the_machines_of_the_markers_to_pip():
    by_pip = {machine for (plat, machine), pkg in PLATFORMS.items() if plat == 'linux' and pkg}
    assert _script_machines() == by_pip
    m = re.search(r'elif ((?:\[ "\$\(uname -m\)" = \w+ \](?: \|\| )?)+); then', _read('deploy.sh'))
    assert m, 'the machine test of deploy.sh moved'
    assert set(re.findall(r'= (\w+) \]', m.group(1))) == by_pip


def test_requirements_has_no_line_that_builds_the_source():
    # an armv7l line would be built with conan at every pip install -r there, and fail it
    for name, marker in _requirement_lines():
        assert 'armv7' not in (marker or '') and 'armv6' not in (marker or ''), (name, marker)


def test_the_source_is_pinned_and_hash_checked_without_conan():
    text = _read('packaging', 'sqlcipher3', 'install.sh')
    assert 'SDIST=sqlcipher3==0.6.4' in text
    assert f'SDIST_SHA256={SDIST_SHA256}' in text
    assert "WHEEL='sqlcipher3>=0.6.4'" in text
    # the floor of the wheel is the floor of requirements.txt
    assert any(re.match(r'^sqlcipher3>=0\.6\.4;', ln) for ln in _read('requirements.txt').splitlines())
    build = text[text.index('"$work/build/bin/python" -m pip wheel'):]
    build = build[:build.index('; then')]
    for flag in ('--no-deps', '--no-build-isolation', '--no-binary=sqlcipher3', '--require-hashes', '-r "$work/source.txt"'):
        assert flag in build, flag


def test_the_image_checks_sqlcipher_on_every_platform_after_the_requirements():
    docker = _read('Dockerfile')
    apt = docker[docker.index('RUN apt-get update'):docker.index('rm -rf /var/lib/apt/lists/*')]
    for pkg in ('gcc', 'libssl-dev'):
        assert re.search(rf'\s{re.escape(pkg)}\s', apt), pkg
    # arm/v7 also has g++, whose libstdc++ headers bring libc6-dev
    assert re.search(r'arm/v7.*g\+\+', apt)
    copy = docker.index('COPY packaging/sqlcipher3/install.sh /tmp/sqlcipher3-install.sh')
    run = docker.index('RUN pip install --no-cache-dir --upgrade pip', copy)
    step = docker[run:docker.index('\n\n', run)]
    assert step.index('pip install --no-cache-dir -r requirements.txt') \
        < step.index('bash /tmp/sqlcipher3-install.sh "$(command -v python3)"') \
        < step.index('rm -f /tmp/sqlcipher3-install.sh')
    # not behind a platform test: amd64 and arm64 are checked as well
    assert 'TARGETARCH' not in step and '--check' not in step
    # and nowhere a SQLCipher package by name, which could land next to the other one
    assert not re.search(r'pip install[^\n]*sqlcipher3', docker)


def test_deploy_sh_builds_where_pip_has_none_and_restarts_after_a_new_one():
    deploy = _read('deploy.sh')
    # the checkout copy brings the script along, the clone has it anyway
    assert 'cp "$SCRIPT_DIR/packaging/sqlcipher3/"* "$INSTALL_DIR/packaging/sqlcipher3/"' in deploy
    req = deploy.index('"$INSTALL_DIR/venv/bin/pip" install -q -r "$INSTALL_DIR/requirements.txt"')
    block = deploy[deploy.index('SQLCIPHER_NEW=false'):deploy.index('# Step 5/6') if '# Step 5/6' in deploy else None]
    assert deploy.index('SQLCIPHER_NEW=false') > req
    assert 'bash "$SQLCIPHER_SH" --check "$INSTALL_DIR/venv/bin/python"' in block
    assert 'apt-get install -y -qq gcc libc6-dev libssl-dev python3-dev' in block
    assert block.index('apt-get install -y -qq gcc') < block.index('if bash "$SQLCIPHER_SH" "$INSTALL_DIR/venv/bin/python"; then')
    tail = deploy[deploy.index('systemctl enable pegaprox'):]
    assert re.search(r'if \[ "\$SQLCIPHER_NEW" = true \]; then\s+#[^\n]*\n\s+systemctl restart pegaprox\s+else\s+systemctl start pegaprox', tail)


UPDATE_START = 'SQLCIPHER_SH="packaging/sqlcipher3/install.sh"'


def _update_sh_step():
    """The SQLCipher step of update.sh: from its first line to the esac that closes it."""
    lines = _read('update.sh').splitlines()
    first = next(i for i, ln in enumerate(lines) if ln == UPDATE_START)
    last = next(i for i, ln in enumerate(lines) if i > first and ln == 'esac')
    return first, last, '\n'.join(lines[first:last + 1]) + '\n'


def test_update_sh_builds_where_pip_has_none_before_the_restart():
    """update.sh only ran `pip install -r`, which has no SQLCipher line for 32-bit ARM: an
    install updated that way stayed on plain SQLite."""
    text = _read('update.sh')
    pip = text.index('./venv/bin/python -m pip install -q -r requirements.txt')
    step = text.index(UPDATE_START)
    assert pip < step < text.index('CRYPTO_OK=true') < text.index('systemctl restart')
    _, _, block = _update_sh_step()
    by_pip = {machine for (plat, machine), pkg in PLATFORMS.items() if plat == 'linux' and pkg}
    m = re.search(r'^\s+(Linux/[^)]+)\) ;;$', block, re.M)
    assert m and {w.split('/')[1] for w in m.group(1).split('|')} == by_pip
    assert block.index('--check venv/bin/python') < block.index('bash "$SQLCIPHER_SH" venv/bin/python')


@pytest.mark.parametrize('system,machine,loads,builds,want', [
    ('Linux', 'armv7l', False, True, ['--check venv/bin/python', 'venv/bin/python']),
    ('Linux', 'armv6l', False, False, ['--check venv/bin/python', 'venv/bin/python']),
    ('Linux', 'armv7l', True, True, ['--check venv/bin/python']),
    ('Linux', 'x86_64', False, True, []),
    ('Linux', 'aarch64', False, True, []),
    ('Darwin', 'arm64', False, True, []),
])
def test_the_update_sh_step_runs_the_script_only_where_it_has_to(tmp_path, system, machine, loads, builds, want):
    _, _, block = _update_sh_step()
    inst = tmp_path / 'inst'
    (inst / 'packaging' / 'sqlcipher3').mkdir(parents=True)
    (inst / 'venv' / 'bin').mkdir(parents=True)
    _exe(str(inst / 'venv' / 'bin' / 'python'), '#!/bin/bash\nexit 0\n')
    calls = tmp_path / 'calls'
    _exe(str(inst / 'packaging' / 'sqlcipher3' / 'install.sh'), textwrap.dedent(f'''\
        #!/bin/bash
        echo "$*" >> {calls}
        if [ "$1" = --check ]; then exit {0 if loads else 1}; fi
        exit {0 if builds else 1}
    '''))
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    _exe(str(bin_dir / 'uname'), f'#!/bin/bash\n[ "$1" = -s ] && echo {system} || echo {machine}\n')
    # as update.sh runs it: set -e, the colors of its head
    (tmp_path / 'step.sh').write_text("set -e\nYELLOW=''\nNC=''\n" + block + 'echo step-done\n')
    out = subprocess.run(['bash', str(tmp_path / 'step.sh')], cwd=str(inst), capture_output=True, text=True,
                         timeout=60, env={'PATH': f'{bin_dir}:{os.environ["PATH"]}'})

    assert out.returncode == 0 and 'step-done' in out.stdout, out
    assert (calls.read_text().splitlines() if calls.exists() else []) == want
    built_none = len(want) == 2 and not builds
    assert ('the database stays plain SQLite' in out.stdout) is built_none


def _shellcheck():
    return os.environ.get('SHELLCHECK') or shutil.which('shellcheck')


@pytest.mark.skipif(not _shellcheck(), reason='shellcheck is not installed')
def test_shellcheck_has_nothing_to_say_about_the_sqlcipher_step_of_update_sh():
    out = subprocess.run([_shellcheck(), '-s', 'bash', '-f', 'json', os.path.join(ROOT, 'update.sh')],
                         capture_output=True, text=True, timeout=120)
    first, last, _ = _update_sh_step()
    hit = [f for f in json.loads(out.stdout or '[]') if first + 1 <= f['line'] <= last + 1]
    assert not hit, hit


def test_the_scripts_parse_with_bash():
    for path in (SCRIPT, os.path.join(ROOT, 'deploy.sh'), os.path.join(ROOT, 'update.sh')):
        out = subprocess.run(['bash', '-n', path], capture_output=True, text=True, timeout=30)
        assert out.returncode == 0, (path, out.stderr)


@pytest.mark.skipif(not _shellcheck(), reason='shellcheck is not installed')
def test_shellcheck_has_nothing_to_say_about_the_script_or_the_new_lines_of_deploy_sh():
    out = subprocess.run([_shellcheck(), '-s', 'bash', SCRIPT], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stdout
    # deploy.sh has findings of its own from before; none of them may be in the SQLCipher step
    out = subprocess.run([_shellcheck(), '-s', 'bash', '-f', 'json', os.path.join(ROOT, 'deploy.sh')],
                         capture_output=True, text=True, timeout=120)
    lines = _read('deploy.sh').splitlines()

    def block(start):
        # from the line with `start` to the fi that closes the if it is in or opens
        first = next(i for i, ln in enumerate(lines, 1) if start in ln)
        indent = len(lines[first - 1]) - len(lines[first - 1].lstrip())
        last = next(i for i, ln in enumerate(lines, 1) if i > first and ln.strip() == 'fi'
                    and len(ln) - len(ln.lstrip()) <= indent)
        return range(first - 1, last + 1)
    mine = set(block('SQLCIPHER_NEW=false')) | set(block('if [ -d "$SCRIPT_DIR/packaging/sqlcipher3" ]')) \
        | set(block('if [ "$SQLCIPHER_NEW" = true ]'))
    hit = [f for f in json.loads(out.stdout or '[]') if f['line'] in mine]
    assert not hit, hit


# -- the script, against a stand-in python ------------------------------------------------------

FAKE_PY = textwrap.dedent(r'''
    #!/bin/bash
    # stands in for the Python of an install: records every call, answers from $STATE
    # the calls of the install's python, and apart from them those of the build venv
    if [ "$0" = "$INSTALL_PY" ]; then printf '%s\n' "$*" >> "$STATE/calls"; else printf '%s\n' "$*" >> "$STATE/build-calls"; fi
    if [ "$1" = -I ] && [ "$2" = - ]; then
      cat > /dev/null
      if [ -f "$STATE/loads" ]; then echo "4.19.0 community"; exit 0; fi
      echo "ImportError: No module named sqlcipher3" >&2; exit 1
    fi
    if [ "$1" = -I ] && [ "$2" = -c ]; then
      case $3 in
        *'not in ("x86_64", "aarch64")'*) case $FAKE_MACHINE in x86_64|aarch64) exit 1 ;; *) exit 0 ;; esac ;;
        *importlib.metadata*) [ -f "$STATE/installed" ] && cat "$STATE/installed"; exit 0 ;;
        *'print(platform.machine())'*) echo "$FAKE_MACHINE"; exit 0 ;;
        *Python.h*) [ "${FAKE_PYH:-1}" = 1 ]; exit ;;
        *) exit 0 ;;
      esac
    fi
    if [ "$1" = -I ] && [ "$2" = -m ] && [ "$3" = venv ]; then
      mkdir -p "$4/bin" && ln -s "$0" "$4/bin/python"; exit 0
    fi
    if [ "$1" = -m ] && [ "$2" = pip ]; then
      shift 2
      [ "$1" = --disable-pip-version-check ] && shift
      case $1 in
        uninstall) rm -f "$STATE/loads" "$STATE/installed"; exit 0 ;;
        wheel)
          while [ $# -gt 0 ]; do
            case $1 in -r) cp "$2" "$STATE/source.txt"; shift ;; -w) out=$2; shift ;; esac; shift
          done
          [ "${FAKE_BUILD_RC:-0}" = 0 ] || exit "$FAKE_BUILD_RC"
          mkdir -p "$out" && touch "$out/sqlcipher3-0.6.4-cp311-cp311-linux_armv7l.whl"; exit 0 ;;
      esac
      case " $* " in
        *' --only-binary=:all: '*)
          [ "${FAKE_WHEEL:-0}" = 1 ] || exit 1
          echo "sqlcipher3 0.7.0" > "$STATE/installed"
          [ "${FAKE_WHEEL_LOADS:-0}" = 1 ] && touch "$STATE/loads"; exit 0 ;;
        *' --no-index '*)
          echo "sqlcipher3 0.6.4" > "$STATE/installed"
          [ "${FAKE_BUILT_LOADS:-1}" = 1 ] && touch "$STATE/loads"; exit 0 ;;
      esac
      # setuptools and wheel into the build venv
      exit 0
    fi
    exit 0
''').lstrip()

FAKE_CC = textwrap.dedent(r'''
    #!/bin/bash
    # a compiler that has every header but the ones in $FAKE_NO_HEADERS
    want=$(sed -n 's/^#include <\(.*\)>$/\1/p')
    case " ${FAKE_NO_HEADERS:-} " in *" $want "*) exit 1 ;; esac
    exit 0
''').lstrip()


def _exe(path, text):
    with open(path, 'w') as fh:
        fh.write(text)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture
def run(tmp_path):
    state = tmp_path / 'state'
    state.mkdir()
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    py = tmp_path / 'venv' / 'bin' / 'python'
    py.parent.mkdir(parents=True)
    _exe(str(py), FAKE_PY)
    # what the script calls besides python, and the compiler only where a case wants one
    for tool in ('bash', 'mktemp', 'rm', 'cat', 'sed', 'mkdir', 'cp', 'touch', 'ln'):
        os.symlink(shutil.which(tool), bin_dir / tool)
    tmp = tmp_path / 'tmp'
    tmp.mkdir()

    def go(*args, machine='armv7l', cc=True, **env):
        if cc:
            _exe(str(bin_dir / 'cc'), FAKE_CC)
        elif (bin_dir / 'cc').exists():
            (bin_dir / 'cc').unlink()
        e = {'PATH': str(bin_dir), 'STATE': str(state), 'FAKE_MACHINE': machine, 'TMPDIR': str(tmp),
             'INSTALL_PY': str(py), **{k: str(v) for k, v in env.items()}}
        out = subprocess.run(['bash', SCRIPT, *args, str(py)], capture_output=True, text=True, timeout=60, env=e)
        calls = (state / 'calls').read_text().splitlines() if (state / 'calls').exists() else []
        pip = [c for c in calls if c.startswith('-m pip ')]
        return out, pip, state
    go.tmp = tmp
    return go


def test_a_python_that_loads_sqlcipher_is_left_alone(run):
    (run.tmp.parent / 'state' / 'loads').touch()
    for args in ((), ('--check',), ('--from-source',)):
        out, pip, _ = run(*args)
        assert out.returncode == 0 and 'loads SQLCipher 4.19.0 community' in out.stdout, out
        assert pip == []


def test_check_only_tells(run):
    out, pip, _ = run('--check')
    assert out.returncode == 1 and 'does not load SQLCipher' in out.stdout
    assert pip == []


@pytest.mark.parametrize('machine', ['x86_64', 'aarch64'])
def test_where_requirements_brings_a_package_it_installs_none(run, machine):
    out, pip, _ = run(machine=machine)
    assert out.returncode == 1 and 'requirements.txt brings SQLCipher for this machine' in out.stdout
    assert pip == []


@pytest.mark.parametrize('installed', ['sqlcipher3-binary 0.6.0', 'sqlcipher3 0.6.4'])
def test_an_installed_package_that_does_not_load_is_never_joined_by_another(run, installed):
    (run.tmp.parent / 'state' / 'installed').write_text(installed + '\n')
    out, pip, state = run()
    assert out.returncode == 1 and 'is installed but does not load SQLCipher; left as it is' in out.stdout
    assert installed in out.stdout
    # and how to take it out, which nothing here does
    assert 'pip uninstall sqlcipher3 sqlcipher3-binary, then run this again' in out.stdout
    assert pip == [] and (state / 'installed').read_text().strip() == installed


def test_a_wheel_for_the_machine_is_taken_where_pypi_has_one(run):
    out, pip, _ = run(machine='i686', FAKE_WHEEL=1, FAKE_WHEEL_LOADS=1)
    assert out.returncode == 0 and 'wheel for i686 installed, SQLCipher 4.19.0' in out.stdout, out
    assert len(pip) == 1 and "--only-binary=:all: --no-deps sqlcipher3>=0.6.4" in pip[0]


def test_a_wheel_that_does_not_load_comes_out_and_the_source_is_built(run):
    out, pip, state = run(FAKE_WHEEL=1, FAKE_WHEEL_LOADS=0)
    assert out.returncode == 0, out
    assert 'does not load SQLCipher here, building the source instead' in out.stdout
    assert any(' uninstall -q -y sqlcipher3' in c for c in pip)
    assert (state / 'installed').read_text().strip() == 'sqlcipher3 0.6.4'


def test_the_source_build_is_pinned_isolated_from_the_install_and_leaves_nothing_behind(run):
    out, pip, state = run()
    assert out.returncode == 0 and 'built and installed, SQLCipher 4.19.0 community' in out.stdout, out
    assert (state / 'source.txt').read_text() == f'sqlcipher3==0.6.4 --hash=sha256:{SDIST_SHA256}\n'
    calls = (state / 'calls').read_text().splitlines()
    venv = [c for c in calls if c.startswith('-I -m venv ')]
    assert len(venv) == 1
    build_venv = venv[0].split()[-1]
    assert build_venv.startswith(str(run.tmp)) and not os.path.exists(build_venv)
    # setuptools and wheel only into the build venv, which builds; the install gets the wheel alone
    built = (state / 'build-calls').read_text().splitlines()
    assert any('install' in c and 'setuptools>=69 wheel' in c for c in built)
    assert any(' wheel ' in f' {c} ' and '--no-build-isolation' in c for c in built)
    install = [c for c in pip if ' install ' in c]
    assert install[0].startswith('-m pip --disable-pip-version-check install -q --no-cache-dir --only-binary=:all:')
    assert install[-1].endswith('.whl') and '--no-deps --no-index' in install[-1]
    assert not any('setuptools' in c or ' wheel ' in f' {c} ' for c in pip)
    assert os.listdir(run.tmp) == []


def test_from_source_skips_the_wheel(run):
    out, pip, _ = run('--from-source')
    assert out.returncode == 0, out
    assert not any('--only-binary' in c for c in pip)


@pytest.mark.parametrize('machine', ['x86_64', 'aarch64'])
def test_from_source_is_the_build_on_a_machine_requirements_covers_too(run, machine):
    """--from-source is the admin asking for the build: a machine whose wheel pip cannot take
    gets it, where the plain run leaves it to requirements.txt."""
    out, pip, _ = run('--from-source', machine=machine)
    assert out.returncode == 0, out
    assert not any('--only-binary' in c for c in pip)
    assert pip[-1].endswith('.whl') and '--no-deps --no-index' in pip[-1]


def test_a_build_that_does_not_load_comes_out_again(run):
    out, pip, state = run(FAKE_BUILT_LOADS=0)
    assert out.returncode == 1 and 'the build does not load SQLCipher here, taken out again' in out.stdout
    assert pip[-1].endswith('uninstall -q -y sqlcipher3') and not (state / 'installed').exists()


def test_a_failed_build_installs_nothing(run):
    out, pip, state = run(FAKE_BUILD_RC=1)
    assert out.returncode == 1 and 'the build failed' in out.stdout
    assert not any('--no-index' in c for c in pip) and not (state / 'installed').exists()
    assert os.listdir(run.tmp) == []


@pytest.mark.parametrize('cc,env,named', [
    (False, {}, 'without gcc'),
    (True, {'FAKE_NO_HEADERS': 'stdlib.h openssl/evp.h'}, 'without libc6-dev (Debian'),
    (True, {'FAKE_NO_HEADERS': 'openssl/evp.h'}, 'without libssl-dev (Debian'),
    (True, {'FAKE_PYH': 0}, 'without python3-dev (Debian'),
    (True, {'FAKE_NO_HEADERS': 'openssl/evp.h', 'FAKE_PYH': 0}, 'without libssl-dev python3-dev (Debian'),
])
def test_what_the_build_needs_is_named_by_its_package_before_anything_is_built(run, cc, env, named):
    out, pip, state = run(cc=cc, **env)
    assert out.returncode == 1 and named in out.stdout, out.stdout
    assert not (state / 'build-calls').exists()
    assert not (state / 'calls').read_text().count('-m venv')


def test_wrong_usage(run, tmp_path):
    out = subprocess.run(['bash', SCRIPT], capture_output=True, text=True, timeout=30)
    assert out.returncode == 2 and 'usage:' in out.stderr
    out = subprocess.run(['bash', SCRIPT, str(tmp_path / 'nothing-here')], capture_output=True, text=True, timeout=30)
    assert out.returncode == 2 and 'is no Python' in out.stderr


# -- the script against real Pythons ------------------------------------------------------------

def _loads_here():
    try:
        import sqlcipher3
        return bool(sqlcipher3.connect(':memory:').execute('PRAGMA cipher_version').fetchone())
    except Exception:
        return False


@pytest.mark.skipif(not _loads_here(), reason='this Python has no SQLCipher')
def test_a_real_python_with_sqlcipher_opens_a_keyed_database_that_is_not_plain_on_disk(tmp_path):
    tmp = tmp_path / 'tmp'
    tmp.mkdir()
    out = subprocess.run(['bash', SCRIPT, '--check', sys.executable], capture_output=True, text=True,
                         timeout=60, env={**os.environ, 'TMPDIR': str(tmp)})
    assert out.returncode == 0 and re.search(r'loads SQLCipher 4\.\d+', out.stdout), out
    # and its check database is gone again
    assert os.listdir(tmp) == []


def test_a_real_python_without_sqlcipher_is_told_and_left_as_it_is(tmp_path):
    venv = tmp_path / 'venv'
    subprocess.run([sys.executable, '-m', 'venv', '--without-pip', str(venv)], check=True, timeout=120)
    py = str(venv / 'bin' / 'python')
    out = subprocess.run(['bash', SCRIPT, '--check', py], capture_output=True, text=True, timeout=60)
    assert out.returncode == 1 and 'does not load SQLCipher' in out.stdout, out
    import platform
    if sys.platform == 'linux' and platform.machine() in _script_machines():
        out = subprocess.run(['bash', SCRIPT, py], capture_output=True, text=True, timeout=60)
        assert out.returncode == 1 and 'requirements.txt brings SQLCipher for this machine' in out.stdout, out
