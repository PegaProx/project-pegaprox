"""The cetrafs install script (core/cetrafs.py): the pinned key is checked before anything is
written, the source is a signed one, the storage plugin, its UI package and a modprobe never
come into it, no Proxmox VE daemon is touched, and nothing a caller sends can become a command.

The script also runs here with every command that would change the host replaced by a stub
that only writes down that it was called: the order of what happens is then what bash did,
not what a reading of the text suggests.

MK Dec 2026
"""
import glob
import os
import re
import shutil
import stat
import subprocess
import textwrap

import pytest

from pegaprox.core import cetrafs

FPR = cetrafs.KEY_FINGERPRINT


@pytest.fixture(scope='module')
def script():
    return cetrafs.install_script()


def _at(script, needle):
    i = script.find(needle)
    assert i >= 0, needle
    return i


def test_the_default_script_carries_the_pinned_repository_key_and_fingerprint(script):
    assert f"KEY_FPR={FPR}\n" in script
    assert "REPO_URL=https://cetrafs.com/apt-registry\n" in script
    assert "KEY_URL=https://cetrafs.com/apt-registry/cetrafs.asc\n" in script
    assert "SUITE=trixie\n" in script
    assert FPR == '55B345703869995CB9BE8FD738911A78339C4A37'


def test_no_placeholder_is_left(script):
    assert re.search(r'__[A-Z_]+__', script) is None


def test_the_fingerprint_is_compared_before_any_keyring_or_source_is_written(script):
    check = _at(script, '[ "$fpr" = "$KEY_FPR" ]')
    for write in ('install -m 0644 "$tmp/keyring.gpg" "$KEYRING"', 'install -m 0644 "$tmp/src" "$SRC"',
                  'install -d -m 0755 /etc/apt/keyrings', 'apt-get update -o', 'apt-get install -y'):
        assert check < _at(script, write), write
    # and exactly one key: a second one in the file would be trusted by the keyring as well
    assert _at(script, '[ "$npub" = 1 ]') < _at(script, 'install -m 0644 "$tmp/keyring.gpg"')


def test_the_kernel_and_the_proxmox_version_are_checked_before_anything_else(script):
    first_change = min(_at(script, 'curl -fsSL'), _at(script, 'apt-get update -o'), _at(script, 'install -d'))
    assert _at(script, 'PP_ERR kernel-unsupported') < first_change
    assert _at(script, 'PP_ERR pve-too-old') < first_change


def test_the_source_is_signed_and_never_trusted(script):
    assert 'trusted=yes' not in script.lower() and 'trusted: yes' not in script.lower()
    assert 'Signed-By: $KEYRING' in script
    assert '[trusted' not in script and 'allow-insecure' not in script.lower()


def test_the_plugin_and_its_ui_package_are_never_installed_and_the_module_never_loaded(script):
    assert cetrafs.UI_PACKAGE not in script and cetrafs.PLUGIN_PACKAGE not in script
    assert 'CetraFSPlugin' not in script and 'PVE/Storage' not in script
    assert 'modprobe' not in script and 'insmod' not in script
    assert '--no-install-recommends "${PKGS[@]}"' in script
    assert 'PKGS=(cetrafs-dkms cetrafs-tools)' in script
    assert cetrafs.PACKAGES == ('cetrafs-dkms', 'cetrafs-tools')


def test_the_key_comes_over_https_only(script):
    assert "--proto '=https'" in script
    with pytest.raises(ValueError):
        cetrafs.install_script(key_url='http://cetrafs.com/apt-registry/cetrafs.asc')


@pytest.mark.parametrize('url', [
    "https://evil.example/x'; rm -rf / #",
    'https://evil.example/$(id)',
    'https://evil.example/`id`',
    'https://evil.example/a b',
    'https://evil.example/x\nid',
    'https://evil.example/x?y=1&z',
    'ftp://evil.example/x',
    'file:///etc/shadow',
    '',
    None,
    'https://' + 'a' * 300,
])
def test_no_url_a_caller_sends_reaches_the_script_as_a_command(url):
    with pytest.raises(ValueError):
        cetrafs.install_script(repo_url=url)
    with pytest.raises(ValueError):
        cetrafs.install_script(key_url=url)


@pytest.mark.parametrize('fpr', ['', 'zz' * 20, FPR[:-1], FPR + '0', FPR + '; id', '0x' + FPR[2:], None, 42,
                                 FPR.replace('5', '$')])
def test_the_fingerprint_is_40_hex_digits(fpr):
    with pytest.raises(ValueError):
        cetrafs.install_script(fingerprint=fpr)


def test_a_fingerprint_in_groups_of_four_is_taken_and_upper_cased():
    grouped = '55b3 4570 3869 995c b9be 8fd7 3891 1a78 339c 4a37'
    assert cetrafs.check_fingerprint(grouped) == FPR
    assert f'KEY_FPR={FPR}\n' in cetrafs.install_script(fingerprint=grouped)


def test_force_is_only_a_real_true():
    assert 'FORCE=1\n' in cetrafs.install_script(force=True)
    for value in (False, 'yes', 1, 'true', None):
        assert 'FORCE=0\n' in cetrafs.install_script(force=value)


# --- what the node answered ------------------------------------------------------------------

def test_an_installed_node_is_read_from_the_last_line():
    r = cetrafs.install_result(0, 'noise\nPP_OK installed 0.11.1 7.0.14-26-pve\n')
    assert r['success'] and not r['already_installed'] and r['version'] == '0.11.1'
    r = cetrafs.install_result(0, 'PP_OK already_installed 0.11.1 7.0.14-26-pve\n')
    assert r['success'] and r['already_installed']


@pytest.mark.parametrize('out,code', [
    ('PP_ERR kernel-unsupported 6.8.12-4-pve\n', 'kernel-unsupported'),
    ('PP_ERR key-fingerprint-mismatch DEADBEEF\n', 'key-fingerprint-mismatch'),
    ('PP_ERR headers-missing proxmox-headers-7.0.14-26-pve\n', 'headers-missing'),
    ('PP_ERR dkms-build-failed 7.0.14-26-pve\n', 'dkms-build-failed'),
    ('PP_ERR something-new\n', 'unexpected'),
    ('', 'unexpected'),
])
def test_a_refusal_keeps_its_code(out, code):
    r = cetrafs.install_result(3, out)
    assert not r['success'] and r['error_code'] == code and r['error']


def test_an_ok_line_with_a_failed_exit_is_no_success():
    assert not cetrafs.install_result(1, 'PP_OK installed 0.11.1 7.0.14-26-pve\n')['success']
    assert not cetrafs.install_result(0, 'PP_OK installed\n')['success']


# --- the script run with stubs ----------------------------------------------------------------

_STUBS = {
    'pveversion': 'echo "pve-manager/9.1.4/0123abcd (running kernel: $FAKE_KERNEL)"',
    'uname': 'echo "$FAKE_KERNEL"',
    'dpkg-query': textwrap.dedent('''\
        for a; do p=$a; done
        case "$*" in *'${Version}'*) echo "${FAKE_VERSION:-0.11.1}"; exit 0 ;; esac
        # an upgrade whose build fails: installed until the stub's package install, half after it,
        # installed again once the earlier version is put back
        if [ -n "${FAKE_HALF_AFTER:-}" ] && [ "$p" = cetrafs-dkms ]; then
          if [ -e "$CALLS.half" ]; then echo 'install ok half-configured'; else echo 'install ok installed'; fi
          exit 0
        fi
        # proxmox-default-headers: missing with FAKE_NODH until the apt-get stub put them in
        if [ -n "${FAKE_NODH:-}" ] && [ "$p" = proxmox-default-headers ]; then
          [ -e "$CALLS.dh" ] && { echo 'install ok installed'; exit 0; }
          exit 1
        fi
        if [ -n "${FAKE_HALF:-}" ] && [ "$p" = "$FAKE_HALF" ]; then echo 'install ok half-configured'; exit 0; fi
        [ "${FAKE_DPKG:-}" = installed ] && { echo 'install ok installed'; exit 0; }
        exit 1'''),
    # status: the running kernel with FAKE_BUILT, and every kernel an autoinstall built
    # (FAKE_BUILDS); only an autoinstall is noted
    'dkms': textwrap.dedent('''\
        if [ "$1" = install ] || [ "$1" = autoinstall ]; then
          echo "dkms $*" >> "$CALLS"
          k=; while [ $# -gt 0 ]; do [ "$1" = -k ] && k=$2; shift; done
          [ -n "${FAKE_BUILDS:-}" ] && : > "$CALLS.built-$k"
          exit 0
        fi
        [ -n "${FAKE_BUILT:-}" ] && echo "cetrafs/0.11.1, $FAKE_KERNEL, x86_64: installed"
        for f in "$CALLS".built-*; do [ -e "$f" ] && echo "cetrafs/0.11.1, ${f##*.built-}, x86_64: installed"; done
        exit 0'''),
    # a compiler on the path, whatever the host has; the test without one leaves it out
    'gcc': 'exit 0',
    'curl': textwrap.dedent('''\
        echo "curl $*" >> "$CALLS"
        while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
        printf '%s\\n' '-----BEGIN PGP PUBLIC KEY BLOCK-----' 'xx' '-----END PGP PUBLIC KEY BLOCK-----' > "$out"'''),
    'gpg': textwrap.dedent('''\
        echo "gpg $*" >> "$CALLS"
        case " $* " in
          *" --show-keys "*) printf '%b' "$FAKE_COLONS" ;;
          *" --dearmor "*) while [ $# -gt 0 ]; do [ "$1" = --output ] && out=$2; shift; done; : > "$out" ;;
        esac'''),
    # writes only under FAKE_ROOT: a test that wants the files to change says where they are
    'install': textwrap.dedent('''\
        echo "install $*" >> "$CALLS"
        for a; do last=$a; done
        if [ -n "${FAKE_ROOT:-}" ] && [ "${last#"$FAKE_ROOT"/}" != "$last" ] && [ "$1" != -d ]; then
          src=; prev=; for a; do [ "$a" = "$last" ] && src=$prev; prev=$a; done
          cat "$src" > "$last"
        fi'''),
    # -s: what apt would do. Headers only by default; FAKE_SIM_KERNEL puts the newer kernel of a
    # node that is behind first, then many header lines (more than a pipe holds)
    'apt-get': textwrap.dedent('''\
        echo "apt-get $*" >> "$CALLS"
        if [ "$1" = -s ]; then
          : > "$CALLS.simdone"
          [ -n "${FAKE_SIM_FAIL:-}" ] && exit 100
          if [ -n "${FAKE_SIM_KERNEL:-}" ]; then
            echo 'Inst proxmox-kernel-7.0 [7.0.14-30] (7.0.14-35 Proxmox:stable [amd64])'
            echo 'Inst proxmox-kernel-7.0.14-35-pve-signed (7.0.14-35 Proxmox:stable [amd64])'
            for i in $(seq 1 6000); do echo 'Inst proxmox-headers-7.0.14-35-pve (7.0.14-35 Proxmox:stable [amd64])'; done
          fi
          [ -n "${FAKE_SIM_REMOVE:-}" ] && echo 'Remv pve-headers (8.4.0)'
          echo 'Inst proxmox-default-headers (2.1.0 Proxmox:stable [amd64])'
          echo 'Inst proxmox-headers-7.0 (7.0.14-35 Proxmox:stable [amd64])'
          echo 'Inst proxmox-headers-7.0.14-35-pve (7.0.14-35 Proxmox:stable [amd64])'
          echo 'Conf proxmox-default-headers (2.1.0 Proxmox:stable [amd64])'
          exit 0
        fi
        case " $* " in
          *" proxmox-default-headers "*) [ -n "${FAKE_DH_FAIL:-}" ] && exit 100; : > "$CALLS.dh" ;;
          *" cetrafs-dkms="*) [ -n "${FAKE_NO_RESTORE:-}" ] && exit 100; /bin/rm -f "$CALLS.half" ;;
          *" cetrafs-dkms cetrafs-tools "*) [ -n "${FAKE_HALF_AFTER:-}" ] && : > "$CALLS.half" ;;
        esac
        exit 0'''),
    # policy as apt prints it: the candidate, and the source of each version (FAKE_ORIGIN)
    'apt-cache': textwrap.dedent('''\
        for a; do p=$a; done
        if [ "$p" = proxmox-default-headers ] && [ "${FAKE_DHCAND+x}" = x ]; then echo "  Candidate: $FAKE_DHCAND"; exit 0; fi
        c=${FAKE_CAND:-1.0}
        printf '%s:\\n  Installed: (none)\\n  Candidate: %s\\n  Version table:\\n     %s 500\\n' "$p" "$c" "$c"
        # what apt lists before our source for that very version: a dpkg status, another source
        [ -n "${FAKE_STATUS_FIRST:-}" ] && printf '        100 /var/lib/dpkg/status\\n'
        [ -n "${FAKE_ORIGIN_FIRST:-}" ] && printf '        500 %s trixie/main amd64 Packages\\n' "$FAKE_ORIGIN_FIRST"
        printf '        500 %s trixie/main amd64 Packages\\n' "${FAKE_ORIGIN:-https://cetrafs.com/apt-registry}"'''),
    # a copy to a name ending in FAKE_CP_FAIL fails (a full disk, say); every other one is real
    'cp': textwrap.dedent('''\
        for a; do last=$a; done
        [ -n "${FAKE_CP_FAIL:-}" ] && case $last in *"$FAKE_CP_FAIL") exit 1 ;; esac
        exec /bin/cp "$@"'''),
    # the clock of the script: its first read the start, every later one FAKE_LATE seconds on,
    # and FAKE_SIM_TAKES more once apt simulated the headers
    'date': textwrap.dedent('''\
        [ "$*" = +%s ] || exec /bin/date "$@"
        x=0; [ -e "$CALLS.simdone" ] && x=${FAKE_SIM_TAKES:-0}
        if [ -e "$CALLS.date" ]; then echo $(( 1000000 + ${FAKE_LATE:-0} + x )); else : > "$CALLS.date"; echo 1000000; fi'''),
    # the trap still clears its temp dir; what else the script removes is only noted
    'rm': textwrap.dedent('''\
        echo "rm $*" >> "$CALLS"
        for a; do case $a in /tmp/pp-cetrafs-*) /bin/rm -rf -- "$a" ;; esac; done'''),
    'systemctl': 'echo "systemctl $*" >> "$CALLS"',
    'modprobe': 'echo "modprobe $*" >> "$CALLS"',
}


def _host_has_a_cetrafs_source():
    # the script reads the apt sources of the host it runs on; one naming cetrafs stops it early
    for f in ['/etc/apt/sources.list'] + glob.glob('/etc/apt/sources.list.d/*'):
        try:
            with open(f, encoding='utf-8', errors='replace') as fh:
                if 'cetrafs' in fh.read().lower():
                    return True
        except OSError:
            pass
    return False


@pytest.fixture
def stubbed(tmp_path):
    if shutil.which('bash') is None:
        pytest.skip('no bash')
    if _host_has_a_cetrafs_source():
        pytest.skip('this host has an apt source for cetrafs of its own')
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    for name, body in _STUBS.items():
        p = bindir / name
        p.write_text('#!/bin/bash\n' + body + '\n')
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
    calls = tmp_path / 'calls'
    calls.write_text('')
    # the kernels of the node: never the ones of the host the tests run on
    boot, mods = tmp_path / 'boot', tmp_path / 'modules'
    boot.mkdir()
    mods.mkdir()

    def run(kernel='7.0.14-26-pve', colons=f'pub:-:4096:1:38911A78339C4A37:::::::scESC::::::23::0:\\nfpr:::::::::{FPR}:\\n',
            script=None, path=None, **fake):
        env = dict(os.environ, PATH=f'{bindir}:{path or os.environ.get("PATH", "/usr/bin:/bin")}', FAKE_KERNEL=kernel,
                   FAKE_COLONS=colons, CALLS=str(calls), **{f'FAKE_{k.upper()}': v for k, v in fake.items()})
        text = script or cetrafs.install_script()
        for line, there in (('BOOT_DIR=/boot\n', boot), ('MODULES_DIR=/lib/modules\n', mods)):
            assert text.count(line) == 1, line
            text = text.replace(line, f'{line.split("=")[0]}={there}\n')
        r = subprocess.run(['bash', '-c', text], capture_output=True, text=True, env=env, timeout=60)
        return r, calls.read_text()
    run.bindir = bindir

    def add_kernel(name, headers=True):
        (boot / f'vmlinuz-{name}').write_text('')
        if headers:
            (mods / name / 'build' / 'include').mkdir(parents=True)
    run.add_kernel = add_kernel
    return run


@pytest.mark.parametrize('kernel', ['6.8.12-4-pve', '7.4.1-1-pve', '7.10.2-1-pve', '17.0.1', 'garbage'])
def test_on_another_kernel_nothing_is_fetched_or_installed(stubbed, kernel):
    r, calls = stubbed(kernel=kernel)
    assert r.stdout.strip().splitlines()[-1].startswith('PP_ERR kernel-unsupported'), r.stdout
    assert r.returncode == 3
    assert calls == ''


def test_a_key_with_another_fingerprint_writes_nothing(stubbed):
    other = 'DEADBEEF' * 5
    r, calls = stubbed(colons=f'pub:-:4096:1:X:::::::scESC::::::23::0:\\nfpr:::::::::{other}:\\n')
    assert r.stdout.strip().splitlines()[-1] == f'PP_ERR key-fingerprint-mismatch {other}', r.stdout
    assert 'curl ' in calls and '--show-keys' in calls
    assert 'install ' not in calls and 'apt-get' not in calls and '--dearmor' not in calls


def test_a_second_key_in_the_file_writes_nothing_either(stubbed):
    two = (f'pub:-:4096:1:X:::::::scESC::::::23::0:\\nfpr:::::::::{FPR}:\\n'
           f'pub:-:4096:1:Y:::::::scESC::::::23::0:\\nfpr:::::::::{"AB" * 20}:\\n')
    r, calls = stubbed(colons=two)
    assert r.stdout.strip().splitlines()[-1] == 'PP_ERR key-not-single 2', r.stdout
    assert 'install ' not in calls and 'apt-get' not in calls


def test_the_pinned_key_is_written_and_only_then_apt_runs(stubbed):
    r, calls = stubbed()
    lines = calls.splitlines()
    writes = [i for i, ln in enumerate(lines) if ln.startswith('install ')]
    apt = [i for i, ln in enumerate(lines) if ln.startswith('apt-get ')]
    show = [i for i, ln in enumerate(lines) if '--show-keys' in ln]
    assert show and writes and apt, calls
    assert show[0] < writes[0] < apt[0]
    assert any(cetrafs.KEYRING in ln for ln in lines if ln.startswith('install '))
    assert any(cetrafs.SOURCE_FILE in ln for ln in lines if ln.startswith('install '))
    # the stubbed dpkg-query says nothing is installed: the script stops there, never with an OK
    assert r.stdout.strip().splitlines()[-1].startswith('PP_ERR apt-install-failed'), r.stdout
    assert 'modprobe' not in calls and cetrafs.UI_PACKAGE not in calls


def test_a_repository_without_the_packages_takes_back_what_this_run_wrote(stubbed):
    r, calls = stubbed(cand='(none)')
    assert r.stdout.strip().splitlines()[-1] == 'PP_ERR repo-unreadable', r.stdout
    removed = [ln for ln in calls.splitlines() if ln.startswith('rm ') and 'pp-cetrafs-' not in ln]
    assert any(cetrafs.SOURCE_FILE in ln for ln in removed) and any(cetrafs.KEYRING in ln for ln in removed), calls
    assert not any(ln.startswith('apt-get install') for ln in calls.splitlines())


def test_a_dkms_build_that_fails_in_the_postinst_is_named_so(stubbed):
    # the headers are there, the package install ran, and dpkg left cetrafs-dkms half-configured
    r, calls = stubbed(half='cetrafs-dkms')
    assert r.stdout.strip().splitlines()[-1] == 'PP_ERR dkms-build-failed 7.0.14-26-pve', r.stdout
    assert r.returncode == 6
    # the packages came in: their source stays for the next try
    assert not [ln for ln in calls.splitlines() if ln.startswith('rm ') and cetrafs.SOURCE_FILE in ln]


def _without_a_compiler(tmp_path, bindir):
    # the host's own tools, every C compiler left out: a node that never had gcc
    sysbin = tmp_path / 'sysbin'
    sysbin.mkdir()
    cc = re.compile(r'(.*-)?(gcc|cc|c89|c99|clang)(-[0-9.]+)?$')
    for d in ('/usr/local/bin', '/usr/bin', '/bin', '/usr/sbin', '/sbin'):
        if not os.path.isdir(d):
            continue
        for name in os.listdir(d):
            if cc.fullmatch(name) or (sysbin / name).exists():
                continue
            src = os.path.join(d, name)
            if os.path.isfile(src) and os.access(src, os.X_OK):
                (sysbin / name).symlink_to(src)
    (bindir / 'gcc').unlink()
    return str(sysbin)


def test_a_node_without_gcc_gets_it_before_the_dkms_build_and_stops_when_apt_cannot(stubbed, tmp_path):
    # dkms only recommends a compiler and the install takes no recommends: a node without gcc
    # failed its build at the first file ("gcc: not found")
    r, calls = stubbed(path=_without_a_compiler(tmp_path, stubbed.bindir))
    lines = calls.splitlines()
    gcc = [i for i, ln in enumerate(lines) if ln.startswith('apt-get install') and ln.split()[-1] == 'gcc']
    pkgs = [i for i, ln in enumerate(lines) if ln.startswith('apt-get install') and 'cetrafs-dkms' in ln]
    assert gcc and '--no-install-recommends' in lines[gcc[0]], calls
    # the stub installs nothing, so there is still no compiler: stop before the packages
    assert r.stdout.strip().splitlines()[-1] == 'PP_ERR apt-install-failed gcc', r.stdout
    assert r.returncode == 5 and not pkgs
    removed = [ln for ln in lines if ln.startswith('rm ') and 'pp-cetrafs-' not in ln]
    assert any(cetrafs.SOURCE_FILE in ln for ln in removed), calls


def test_a_node_with_a_compiler_is_not_given_another(stubbed):
    r, calls = stubbed(half='cetrafs-dkms')
    assert not [ln for ln in calls.splitlines() if ln.startswith('apt-get install') and ln.split()[-1] == 'gcc']


def test_a_failed_build_takes_cetrafs_dkms_out_again_so_apt_keeps_working(stubbed):
    # half-configured, the package would stop every later apt run of the node on its postinst
    r, calls = stubbed(half='cetrafs-dkms')
    lines = calls.splitlines()
    rm = [i for i, ln in enumerate(lines) if ln.startswith('apt-get remove') and ln.split()[-1] == 'cetrafs-dkms']
    pkgs = [i for i, ln in enumerate(lines) if ln.startswith('apt-get install') and 'cetrafs-dkms' in ln]
    assert rm and pkgs and pkgs[0] < rm[0], calls
    # only that package: the tools and the source stay for the next try
    assert not [ln for ln in lines if ln.startswith('apt-get remove') and 'cetrafs-tools' in ln]
    assert not [ln for ln in lines if ln.startswith('apt-get purge')]
    assert r.stdout.strip().splitlines()[-1] == 'PP_ERR dkms-build-failed 7.0.14-26-pve', r.stdout


def test_the_first_errors_of_the_build_log_go_with_a_failed_build(script):
    # the end of make.log only says that make gave up; the first error says why
    body = script[_at(script, '_mlog() {'):]
    body = body[:body.index('\n}\n')]
    assert "grep -m 6 -E 'error:|not found|fatal'" in body and "sed 's/^/apt: /'" in body
    out = 'apt: /bin/sh: 1: gcc: not found\nPP_ERR dkms-build-failed 7.0.14-30-pve\n'
    assert cetrafs.install_result(6, out)['log'] == ['/bin/sh: 1: gcc: not found']


def test_a_good_install_needs_no_plugin_file_and_touches_no_proxmox_daemon(stubbed):
    # without a storage plugin there is nothing for pvedaemon or pveproxy to load; a restart
    # would end the node's running tasks (KillMode=control-group)
    r, calls = stubbed(script=cetrafs.install_script(force=True), dpkg='installed', built='1')
    last = r.stdout.strip().splitlines()[-1]
    assert last.startswith('PP_OK installed ') and last.endswith(' 7.0.14-26-pve') and r.returncode == 0, r.stdout
    assert not [ln for ln in calls.splitlines() if ln.startswith('systemctl ')], calls
    installs = [ln for ln in calls.splitlines() if ln.startswith('apt-get install') and 'cetrafs-dkms' in ln]
    assert installs and all(ln.split()[-2:] == ['cetrafs-dkms', 'cetrafs-tools'] for ln in installs), calls
    assert cetrafs.PLUGIN_PACKAGE not in calls


def test_a_node_that_has_both_packages_and_the_build_is_already_installed_without_a_plugin(stubbed):
    r, calls = stubbed(dpkg='installed', built='1')
    last = r.stdout.strip().splitlines()[-1]
    assert last.startswith('PP_OK already_installed ') and last.endswith(' 7.0.14-26-pve'), r.stdout
    # nothing fetched, written or installed
    assert r.returncode == 0 and calls == ''


def test_the_end_of_the_apt_log_goes_with_the_error():
    out = 'apt: E: Sub-process /usr/bin/dpkg returned an error code (1)\nPP_ERR apt-install-failed cetrafs-tools\n'
    res = cetrafs.install_result(5, out)
    assert res['error_code'] == 'apt-install-failed'
    assert res['log'] == ['E: Sub-process /usr/bin/dpkg returned an error code (1)']
    assert cetrafs.install_result(0, 'PP_OK installed 0.11.1 7.0.14-26-pve\n')['log'] == []


# --- proxmox-default-headers, for the kernels updates bring -------------------------------------
# A kernel installed before its headers never gets the module (Proxmox VE headers run no DKMS
# hook); one that comes with them in the same apt run is built at its postinst (lab, 21.12.2026)

def _apt_installs(calls, name):
    return [i for i, ln in enumerate(calls.splitlines()) if ln.startswith('apt-get install') and ln.split()[-1] == name]


def _notes(out):
    return [ln for ln in out.splitlines() if ln.startswith('PP_NOTE ')]


def test_the_default_headers_come_after_the_packages_and_without_recommends(stubbed):
    r, calls = stubbed(script=cetrafs.install_script(force=True), dpkg='installed', built='1', nodh='1')
    lines = calls.splitlines()
    pkgs = [i for i, ln in enumerate(lines) if ln.startswith('apt-get install') and 'cetrafs-dkms' in ln]
    dh = _apt_installs(calls, 'proxmox-default-headers')
    assert pkgs and dh and pkgs[-1] < dh[0], calls
    assert '--no-install-recommends' in lines[dh[0]]
    assert 'PP_NOTE default-headers installed' in _notes(r.stdout)
    assert r.stdout.strip().splitlines()[-1].startswith('PP_OK installed ') and r.returncode == 0, r.stdout


def test_an_installed_node_without_the_default_headers_fetches_nothing_and_says_so(stubbed):
    # that way runs before the key check: no apt-get at all, the headers come with force
    r, calls = stubbed(dpkg='installed', built='1', nodh='1')
    assert r.stdout.strip().splitlines()[-1].startswith('PP_OK already_installed ') and r.returncode == 0, r.stdout
    assert _notes(r.stdout) == ['PP_NOTE default-headers missing'] and calls == '', (r.stdout, calls)
    r, calls = stubbed(script=cetrafs.install_script(force=True), dpkg='installed', built='1', nodh='1')
    assert 'PP_NOTE default-headers installed' in _notes(r.stdout) and _apt_installs(calls, 'proxmox-default-headers')


@pytest.mark.parametrize('fake,state', [({'dhcand': '(none)'}, 'unavailable'), ({'dhcand': ''}, 'unavailable'),
                                        ({'dh_fail': '1'}, 'failed')])
def test_default_headers_apt_cannot_give_never_fail_the_install(stubbed, fake, state):
    r, calls = stubbed(script=cetrafs.install_script(force=True), dpkg='installed', built='1', nodh='1', **fake)
    assert f'PP_NOTE default-headers {state}' in _notes(r.stdout), r.stdout
    assert r.stdout.strip().splitlines()[-1].startswith('PP_OK installed ') and r.returncode == 0, r.stdout
    assert bool(_apt_installs(calls, 'proxmox-default-headers')) == (state == 'failed'), calls


def test_headers_a_node_has_are_left_as_they_are(stubbed):
    r, calls = stubbed(dpkg='installed', built='1')
    assert _notes(r.stdout) == ['PP_NOTE default-headers present'] and calls == '', (r.stdout, calls)


def test_the_newest_kernel_is_built_when_its_headers_came_after_it(stubbed):
    stubbed.add_kernel('7.0.14-26-pve')
    stubbed.add_kernel('7.0.14-35-pve')
    stubbed.add_kernel('7.0.2-6-pve')
    r, calls = stubbed(dpkg='installed', built='1', builds='1')
    # only cetrafs, in the version built for the running kernel
    assert [ln for ln in calls.splitlines() if ln.startswith('dkms ')] == ['dkms install -m cetrafs -v 0.11.1 -k 7.0.14-35-pve'], calls
    assert 'PP_NOTE built 7.0.14-35-pve' in _notes(r.stdout), r.stdout
    assert r.stdout.strip().splitlines()[-1].startswith('PP_OK already_installed ') and r.returncode == 0
    # built now: the next install leaves it
    r, calls2 = stubbed(dpkg='installed', built='1', builds='1')
    assert calls2.count('dkms install') == 1 and not [n for n in _notes(r.stdout) if 'built' in n]


def test_a_build_that_fails_for_the_newest_kernel_is_said_and_fails_nothing(stubbed):
    stubbed.add_kernel('7.0.14-35-pve')
    for script, ok in ((None, 'PP_OK already_installed '), (cetrafs.install_script(force=True), 'PP_OK installed ')):
        r, calls = stubbed(script=script, dpkg='installed', built='1')
        assert 'PP_NOTE not-built 7.0.14-35-pve' in _notes(r.stdout), r.stdout
        assert r.stdout.strip().splitlines()[-1].startswith(ok) and r.returncode == 0, r.stdout


@pytest.mark.parametrize('kernels', [
    [('7.0.14-26-pve', True)],                              # the newest is the running one
    [('7.0.14-35-pve', False)],                             # the newest has no headers: DKMS cannot build it
    [('7.4.1-1-pve', True)],                                # outside the series DKMS builds for
    [('6.17.13-21-pve', True), ('7.0.2-6-pve', True)],      # older than the running one
    [('7.0.14-26-pve', True), ('7.0.2-6-pve', True)],
    [],
])
def test_no_build_for_a_kernel_that_is_not_the_newest_or_cannot_get_one(stubbed, kernels):
    for name, headers in kernels:
        stubbed.add_kernel(name, headers)
    r, calls = stubbed(dpkg='installed', built='1', builds='1')
    assert 'dkms ' not in calls, calls
    assert _notes(r.stdout) == ['PP_NOTE default-headers present'], r.stdout


def test_the_build_for_the_newest_kernel_has_its_own_time_inside_the_install_time(script):
    code = '\n'.join(ln for ln in script.splitlines() if not ln.lstrip().startswith('#'))
    assert 'timeout "$left" dkms install -m cetrafs -v "$v" -k "$k"' in code and 'autoinstall' not in code
    assert f'left=$(( {cetrafs.INSTALL_TIMEOUT} - 60 - $(date +%s) + START ))' in script
    assert f'[ "$left" -gt {cetrafs.BUILD_TIMEOUT} ] && left={cetrafs.BUILD_TIMEOUT}' in script
    assert cetrafs.BUILD_TIMEOUT + 300 < cetrafs.INSTALL_TIMEOUT
    # on both ways to an OK, the full one after the build for the running kernel
    newest = [m.start() for m in re.finditer(r'^\s*_newest ', script, re.M)]
    assert len(newest) == 2
    assert newest[0] < _at(script, 'PP_OK already_installed')
    assert _at(script, 'PP_ERR dkms-build-failed $kr"; exit 6; }') < _at(script, 'apt-get install -y --no-install-recommends "$DEFAULT_HEADERS"')
    assert newest[1] < _at(script, 'echo "PP_OK installed')
    # every apt-get install of the script comes after the key check
    check = _at(script, '[ "$fpr" = "$KEY_FPR" ]')
    assert all(m.start() > check for m in re.finditer(r'apt-get install', script))


def test_what_came_of_the_default_headers_is_read_from_the_notes():
    out = ('PP_NOTE default-headers installed\nPP_NOTE built 7.0.14-35-pve\n'
           'PP_OK installed 0.11.1 7.0.14-26-pve\n')
    r = cetrafs.install_result(0, out)
    assert r['success'] and r['default_headers'] == 'installed' and r['built_also'] == ['7.0.14-35-pve']
    assert r['not_built'] == []
    r = cetrafs.install_result(0, 'PP_NOTE default-headers missing\nPP_NOTE not-built 7.0.14-35-pve\n'
                                  'PP_OK already_installed 0.11.1 7.0.14-26-pve\n')
    assert r['default_headers'] == 'missing' and r['not_built'] == ['7.0.14-35-pve'] and r['built_also'] == []
    # an answer without notes (a node of an older install) says nothing about them
    r = cetrafs.install_result(0, 'PP_OK installed 0.11.1 7.0.14-26-pve\n')
    assert r['default_headers'] is None and r['built_also'] == [] and r['not_built'] == []


@pytest.mark.parametrize('line', ['PP_NOTE default-headers maybe', 'PP_NOTE default-headers', 'PP_NOTE built $(id)',
                                  'PP_NOTE built 7.0.14-35-pve extra', 'PP_NOTE not-built ' + 'x' * 70,
                                  'PP_NOTE built -rf', ' PP_NOTE  built  ;'])
def test_a_note_that_is_not_one_of_ours_is_left_out(line):
    r = cetrafs.install_result(0, f'{line}\nPP_OK installed 0.11.1 7.0.14-26-pve\n')
    assert r['success'] and r['default_headers'] is None and r['built_also'] == [] and r['not_built'] == []


@pytest.mark.parametrize('fake', [{'sim_kernel': '1'}, {'sim_remove': '1'}])
def test_headers_that_would_bring_a_kernel_or_take_a_package_are_held(stubbed, fake):
    # a node behind the repository: the headers upgraded the kernel meta package and brought the
    # newer kernel along (lab, 21.12.2026). The install of a storage never picks the next kernel
    r, calls = stubbed(script=cetrafs.install_script(force=True), dpkg='installed', built='1', nodh='1', **fake)
    assert 'PP_NOTE default-headers held' in _notes(r.stdout), r.stdout
    assert not _apt_installs(calls, 'proxmox-default-headers'), calls
    sims = [ln for ln in calls.splitlines() if ln.startswith('apt-get -s install')]
    assert sims and sims[0].split()[-1] == 'proxmox-default-headers' and '--no-install-recommends' in sims[0]
    assert r.stdout.strip().splitlines()[-1].startswith('PP_OK installed ') and r.returncode == 0, r.stdout


def test_headers_alone_are_simulated_first_and_then_installed(stubbed):
    r, calls = stubbed(script=cetrafs.install_script(force=True), dpkg='installed', built='1', nodh='1')
    lines = calls.splitlines()
    sim = [i for i, ln in enumerate(lines) if ln.startswith('apt-get -s install')]
    inst = _apt_installs(calls, 'proxmox-default-headers')
    assert sim and inst and sim[0] < inst[0], calls
    assert 'PP_NOTE default-headers installed' in _notes(r.stdout)


def test_a_simulation_apt_refuses_installs_nothing(stubbed):
    r, calls = stubbed(script=cetrafs.install_script(force=True), dpkg='installed', built='1', nodh='1', sim_fail='1')
    assert 'PP_NOTE default-headers failed' in _notes(r.stdout) and not _apt_installs(calls, 'proxmox-default-headers')
    assert r.stdout.strip().splitlines()[-1].startswith('PP_OK installed ') and r.returncode == 0


# --- the source of the packages, and what an early stop gives back -------------------------------

def test_packages_another_source_would_give_are_refused_and_nothing_stays(stubbed):
    # Signed-By binds the pinned key to our source, not apt's choice between sources
    r, calls = stubbed(origin='http://mirror.example/cetrafs')
    assert r.stdout.strip().splitlines()[-1] == 'PP_ERR other-origin cetrafs-dkms', r.stdout
    assert r.returncode == 5 and not [ln for ln in calls.splitlines() if ln.startswith('apt-get install')], calls
    removed = [ln for ln in calls.splitlines() if ln.startswith('rm ') and 'pp-cetrafs-' not in ln]
    assert any(cetrafs.SOURCE_FILE in ln for ln in removed) and any(cetrafs.KEYRING in ln for ln in removed), calls
    assert cetrafs.install_result(5, r.stdout)['error_code'] == 'other-origin'


def test_our_source_with_a_trailing_slash_is_ours(stubbed):
    r, _calls = stubbed(origin='https://cetrafs.com/apt-registry/', dpkg='installed', built='1',
                        script=cetrafs.install_script(force=True))
    assert r.stdout.strip().splitlines()[-1].startswith('PP_OK installed '), r.stdout


def test_an_early_stop_gives_files_of_an_earlier_install_their_content_back(stubbed, tmp_path):
    # a forced install over an earlier one (another key of a global admin, say) that stops before
    # any package came in: the earlier keyring and source are what they were
    root = tmp_path / 'root'
    root.mkdir()
    key, src = root / 'k.gpg', root / 'c.sources'
    key.write_text('EARLIER KEY')
    src.write_text('EARLIER SOURCE')
    text = cetrafs.install_script(force=True)
    text = text.replace(f'KEYRING={cetrafs.KEYRING}\n', f'KEYRING={key}\n').replace(
        f'SRC={cetrafs.SOURCE_FILE}\n', f'SRC={src}\n')
    r, calls = stubbed(script=text, cand='(none)', root=str(root))
    assert r.stdout.strip().splitlines()[-1] == 'PP_ERR repo-unreadable', r.stdout
    # the run did write both (the install stub writes under the root)
    assert f'install -m 0644' in calls and str(key) in calls and str(src) in calls
    assert key.read_text() == 'EARLIER KEY' and src.read_text() == 'EARLIER SOURCE'


def test_a_failed_package_install_with_nothing_of_cetrafs_in_takes_back_its_files(stubbed):
    r, calls = stubbed()
    assert r.stdout.strip().splitlines()[-1].startswith('PP_ERR apt-install-failed'), r.stdout
    removed = [ln for ln in calls.splitlines() if ln.startswith('rm ') and 'pp-cetrafs-' not in ln]
    assert any(cetrafs.SOURCE_FILE in ln for ln in removed) and any(cetrafs.KEYRING in ln for ln in removed), calls


def test_the_key_fetch_follows_no_redirect_off_https():
    script = cetrafs.install_script()
    assert "--proto-redir '=https'" in script and '--max-redirs 3' in script


def test_a_failed_upgrade_of_a_working_node_goes_back_to_its_version(stubbed):
    # the node had a working build: removing the package would leave its next mount or boot
    # without a module (bot round of PR 1451)
    r, calls = stubbed(script=cetrafs.install_script(force=True), dpkg='installed', built='1', half_after='1',
                       version='0.10.7')
    assert r.stdout.strip().splitlines()[-1] == 'PP_ERR dkms-build-failed 7.0.14-26-pve' and r.returncode == 6
    assert [ln for ln in calls.splitlines() if 'cetrafs-dkms=0.10.7' in ln and ln.startswith('apt-get install')]
    assert not [ln for ln in calls.splitlines() if ln.startswith('apt-get remove')], calls
    res = cetrafs.install_result(6, r.stdout)
    assert res['restored'] == '0.10.7' and res['error_code'] == 'dkms-build-failed'


def test_a_failed_upgrade_that_cannot_go_back_takes_the_package_out_and_says_so(stubbed):
    r, calls = stubbed(script=cetrafs.install_script(force=True), dpkg='installed', built='1', half_after='1',
                       no_restore='1')
    assert r.stdout.strip().splitlines()[-1] == 'PP_ERR dkms-build-failed 7.0.14-26-pve'
    assert [ln for ln in calls.splitlines() if ln.startswith('apt-get remove') and ln.split()[-1] == 'cetrafs-dkms']
    assert cetrafs.install_result(6, r.stdout)['restored'] is None


def _kept_paths(tmp_path, src_text):
    root = tmp_path / 'root'
    root.mkdir()
    key, src = root / 'k.gpg', root / 'c.sources'
    key.write_text('')               # the stub's dearmor writes an empty keyring: the same key
    src.write_text(src_text)
    text = cetrafs.install_script(force=True, keep=True)
    text = text.replace(f'KEYRING={cetrafs.KEYRING}\n', f'KEYRING={key}\n').replace(
        f'SRC={cetrafs.SOURCE_FILE}\n', f'SRC={src}\n')
    return text, root, key, src


def test_a_caller_who_is_no_global_admin_leaves_another_repository_as_it_is(stubbed, tmp_path):
    text, root, key, src = _kept_paths(tmp_path, 'Types: deb\nURIs: https://mirror.example/cetrafs\n')
    r, calls = stubbed(script=text, root=str(root), dpkg='installed', built='1')
    assert r.stdout.strip().splitlines()[-1] == 'PP_ERR managed-source-other' and r.returncode == 3, r.stdout
    assert src.read_text().startswith('Types: deb\nURIs: https://mirror.example') and 'install -m' not in calls
    # the same repository and key: nothing to keep apart, the install goes on
    src.write_text(f'Types: deb\nURIs: {cetrafs.REPO_DEFAULT}\n')
    r, _calls = stubbed(script=text, root=str(root), dpkg='installed', built='1')
    assert r.stdout.strip().splitlines()[-1].startswith('PP_OK installed '), r.stdout


def test_a_global_admin_replaces_another_repository():
    assert 'KEEP=0\n' in cetrafs.install_script(force=True) and 'KEEP=1\n' in cetrafs.install_script(keep=True)


# --- the second bot round of PR 1451 --------------------------------------------------------------

def test_the_first_source_apt_lists_for_the_version_has_to_be_ours(stubbed):
    # apt fetches a version from the first source it lists for it: ours second is not enough
    r, calls = stubbed(origin_first='http://mirror.example/cetrafs')
    assert r.stdout.strip().splitlines()[-1] == 'PP_ERR other-origin cetrafs-dkms', r.stdout
    assert not [ln for ln in calls.splitlines() if ln.startswith('apt-get install')], calls
    # the dpkg status of an installed version is no source: ours after it counts
    r, _calls = stubbed(status_first='1', dpkg='installed', built='1', script=cetrafs.install_script(force=True))
    assert r.stdout.strip().splitlines()[-1].startswith('PP_OK installed '), r.stdout


@pytest.mark.parametrize('which,code', [('keyring.before', 'keyring-write-failed'), ('src.before', 'source-write-failed')])
def test_a_file_of_an_earlier_install_that_cannot_be_saved_first_stops_before_any_write(stubbed, tmp_path, which, code):
    root = tmp_path / 'root'
    root.mkdir()
    key, src = root / 'k.gpg', root / 'c.sources'
    key.write_text('EARLIER KEY')
    src.write_text('EARLIER SOURCE')
    text = cetrafs.install_script(force=True)
    text = text.replace(f'KEYRING={cetrafs.KEYRING}\n', f'KEYRING={key}\n').replace(
        f'SRC={cetrafs.SOURCE_FILE}\n', f'SRC={src}\n')
    r, calls = stubbed(script=text, root=str(root), cp_fail=which)
    assert r.stdout.strip().splitlines()[-1] == f'PP_ERR {code}' and r.returncode == 4, r.stdout
    # neither file was written over nor taken away
    assert key.read_text() == 'EARLIER KEY' and src.read_text() == 'EARLIER SOURCE'
    assert not [ln for ln in calls.splitlines() if ln.startswith('install -m 0644')], calls
    assert not [ln for ln in calls.splitlines() if ln.startswith('rm ') and 'pp-cetrafs-' not in ln], calls


def test_with_too_little_time_left_the_default_headers_and_the_newest_build_stay_out(stubbed):
    # 900 s for the install, 60 kept for the answer: 700 s gone leaves 140
    stubbed.add_kernel('7.0.14-26-pve')
    stubbed.add_kernel('7.0.14-35-pve')
    r, calls = stubbed(script=cetrafs.install_script(force=True), dpkg='installed', built='1', nodh='1', builds='1',
                       late='700')
    notes = _notes(r.stdout)
    assert 'PP_NOTE default-headers late' in notes and 'PP_NOTE not-built 7.0.14-35-pve' in notes, r.stdout
    assert not [ln for ln in calls.splitlines() if ln.startswith('apt-get -s')], calls
    assert not _apt_installs(calls, 'proxmox-default-headers') and 'dkms install' not in calls
    assert r.stdout.strip().splitlines()[-1].startswith('PP_OK installed ') and r.returncode == 0, r.stdout
    assert cetrafs.install_result(0, r.stdout)['default_headers'] == 'late'
    # with the time there, both run
    r, calls = stubbed(script=cetrafs.install_script(force=True), dpkg='installed', built='1', nodh='1', builds='1',
                       late='100')
    assert 'PP_NOTE default-headers installed' in _notes(r.stdout) and 'dkms install' in calls, r.stdout


def test_the_simulation_of_the_headers_has_its_own_bound(script):
    assert 'timeout 120 apt-get -s install -y --no-install-recommends "$DEFAULT_HEADERS"' in script
    # the real install of them is never cut short
    assert 'timeout' not in next(ln for ln in script.splitlines()
                                 if 'apt-get install -y --no-install-recommends "$DEFAULT_HEADERS"' in ln)


def test_the_time_is_read_again_after_the_simulation_of_the_headers(stubbed):
    # the simulation took its time: with less than five minutes left the real run stays out
    r, calls = stubbed(script=cetrafs.install_script(force=True), dpkg='installed', built='1', nodh='1',
                       late='100', sim_takes='500')
    assert [ln for ln in calls.splitlines() if ln.startswith('apt-get -s')], calls
    assert 'PP_NOTE default-headers late' in _notes(r.stdout) and not _apt_installs(calls, 'proxmox-default-headers')
    assert r.stdout.strip().splitlines()[-1].startswith('PP_OK installed ') and r.returncode == 0, r.stdout
