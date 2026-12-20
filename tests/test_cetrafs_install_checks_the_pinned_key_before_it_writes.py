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
        if [ -n "${FAKE_HALF:-}" ] && [ "$p" = "$FAKE_HALF" ]; then echo 'install ok half-configured'; exit 0; fi
        [ "${FAKE_DPKG:-}" = installed ] && { echo 'install ok installed'; exit 0; }
        exit 1'''),
    'dkms': '[ -n "${FAKE_BUILT:-}" ] && echo "cetrafs/0.11.1, $FAKE_KERNEL, x86_64: installed"; exit 0',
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
    'install': 'echo "install $*" >> "$CALLS"',
    'apt-get': 'echo "apt-get $*" >> "$CALLS"',
    'apt-cache': 'echo "Candidate: ${FAKE_CAND:-1.0}"',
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

    def run(kernel='7.0.14-26-pve', colons=f'pub:-:4096:1:38911A78339C4A37:::::::scESC::::::23::0:\\nfpr:::::::::{FPR}:\\n',
            script=None, path=None, **fake):
        env = dict(os.environ, PATH=f'{bindir}:{path or os.environ.get("PATH", "/usr/bin:/bin")}', FAKE_KERNEL=kernel,
                   FAKE_COLONS=colons, CALLS=str(calls), **{f'FAKE_{k.upper()}': v for k, v in fake.items()})
        r = subprocess.run(['bash', '-c', script or cetrafs.install_script()], capture_output=True, text=True,
                           env=env, timeout=60)
        return r, calls.read_text()
    run.bindir = bindir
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
