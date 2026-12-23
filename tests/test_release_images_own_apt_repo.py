"""The appliance images install from apt.pegaprox.com, trusted with the key of the checkout.

release-images.yml took pegaprox from the third-party package registry (packages.gyptazy.com),
fetched that registry's key from git.gyptazy.com, and python3-flask-sock and python3-xenapi
off cdn.gyptazy.com with hashes taken on first use. Both images now install from PegaProx's
own signed repository: the key is packaging/apt/pegaprox-archive-keyring.asc of the checkout,
checked against the fingerprint the workflow pins before a job trusts it, and the wait for
the release looks for exactly the version apt-repo.yml gives the tag (deb-version.sh: v1.6.1
is 1.6.1+pegaprox1). The workflow only runs on a release; here its pieces run with apt
stubbed.

NS Dec 2026
"""
import os
import re
import shutil
import subprocess
import time
from email.utils import formatdate

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WF = os.path.join(ROOT, '.github', 'workflows', 'release-images.yml')
APT = os.path.join(ROOT, 'packaging', 'apt')
KEYRING = os.path.join(APT, 'pegaprox-archive-keyring.asc')
CHECK_KEY = os.path.join(APT, 'check-archive-key.sh')
FPR = '5E04573B40647A94F0DE28F8493AF556F30B55C1'
CHECK_LINE = ('bash packaging/apt/check-archive-key.sh packaging/apt/pegaprox-archive-keyring.asc '
              '"$APT_KEY_FINGERPRINT"')
WAIT = 'Auf PegaProx-Paket im APT-Repo warten'

needs_gpg = pytest.mark.skipif(not shutil.which('gpg'), reason='needs gpg')


def _read(path):
    with open(path, encoding='utf-8') as fh:
        return fh.read()


def _dedent(block, indent):
    return ''.join(line[len(indent):] if line.startswith(indent) else line.lstrip(' ')
                   for line in block.splitlines(True))


def _job(name):
    m = re.search(rf'^  {re.escape(name)}:\n(.*?)(?=^  [a-z][\w-]*:$|\Z)', _read(WF), re.M | re.S)
    assert m, f'release-images.yml has no job {name}'
    return m.group(1)


def _step(job, name):
    text = _job(job)
    start = text.index(f'      - name: {name}\n')
    nxt = re.search(r'^      - (name|uses):', text[start + 1:], re.M)
    return text[start:start + 1 + nxt.start()] if nxt else text[start:]


def _run_block(step):
    m = re.search(r'^        run: \|\n(.*)', step, re.M | re.S)
    assert m, step
    return _dedent(m.group(1), ' ' * 10)


# --- what the workflow says --------------------------------------------------------------------------

def test_no_image_build_reaches_a_third_party_host():
    wf = _read(WF)
    for host in ('packages.gyptazy.com', 'cdn.gyptazy.com', 'git.gyptazy.com'):
        assert host not in wf, host
    assert 'gyptazy' not in wf.lower()
    # no key off the network, no debs with sums taken on first use
    assert not re.search(r'\b(curl|wget)\b[^\n]*\.(asc|gpg|key)\b', wf)
    assert 'repository.key' not in wf and 'deb.sha256' not in wf


def test_every_source_is_ours():
    wf = _read(WF)
    lines = re.findall(r'deb \[signed-by=(\S+)\] (\S+) (\S+) (\w+)', wf)
    # the wait in prepare, the LXC template, the VM image
    assert len(lines) == 3, lines
    assert {tuple(x[1:]) for x in lines} == {('https://apt.pegaprox.com', '${DEBIAN_RELEASE}', 'main')}
    assert sorted(x[0] for x in lines) == ['$(pwd)/apt-root/etc/apt/keyrings/pegaprox.asc',
                                           '/etc/apt/keyrings/pegaprox.asc', '/etc/apt/keyrings/pegaprox.asc']
    assert re.search(r'^  DEBIAN_RELEASE: "trixie"$', wf, re.M)
    # and what signed-by names is the file of the checkout, in each of the three
    assert 'cp packaging/apt/pegaprox-archive-keyring.asc apt-root/etc/apt/keyrings/pegaprox.asc' in wf
    assert 'source: ${GITHUB_WORKSPACE}/packaging/apt/pegaprox-archive-keyring.asc' in wf
    assert ('sudo install -m 0644 packaging/apt/pegaprox-archive-keyring.asc '
            '/mnt/img/etc/apt/keyrings/pegaprox.asc') in wf


def test_the_pinned_fingerprint_is_the_one_the_readmes_give():
    m = re.search(r'^  APT_KEY_FINGERPRINT: "([0-9A-F]{40})"$', _read(WF), re.M)
    assert m and m.group(1) == FPR
    m = re.search(r'Signing key: \*\*`([0-9A-F ]+)`\*\*', _read(os.path.join(APT, 'README.md')))
    assert m and m.group(1).replace(' ', '') == FPR
    assert '5E04 573B 4064 7A94 F0DE  28F8 493A F556 F30B 55C1' in _read(os.path.join(ROOT, 'README.md'))


def test_every_job_checks_the_key_before_it_trusts_it():
    for job, before in (('build-lxc', 'distrobuilder-Definition schreiben'),
                        ('build-vm', 'Dateien per qemu-nbd einhängen')):
        text = _job(job)
        assert CHECK_LINE in _step(job, 'APT-Schlüssel prüfen')
        assert text.index('uses: actions/checkout@') < text.index('- name: APT-Schlüssel prüfen') \
            < text.index(f'- name: {before}')
    prep = _job('prepare')
    assert prep.index('uses: actions/checkout@') < prep.index(f'- name: {WAIT}')
    wait = _run_block(_step('prepare', WAIT))
    assert wait.index(CHECK_LINE) < wait.index('cp packaging/apt/pegaprox-archive-keyring.asc') \
        < wait.index('apt-get $APT_OPTS update')
    # the job that reads the key file checks it, and the one with write access does not read it
    for job in ('prepare', 'build-lxc', 'build-vm'):
        assert CHECK_LINE in _job(job), job
    assert 'pegaprox-archive-keyring.asc' not in _job('publish')


def test_prepare_checks_out_without_credentials_and_only_for_a_release():
    prep = _job('prepare')
    assert re.search(r"^      - uses: actions/checkout@[0-9a-f]{40} # v[\d.]+\n"
                     r"        if: steps\.ver\.outputs\.is_release == 'true'\n"
                     r"        with:\n          persist-credentials: false\n", prep, re.M)
    # the tag reaches the wait through env, not as an expression inside its script
    step = _step('prepare', WAIT)
    assert "        if: steps.ver.outputs.is_release == 'true'\n" in step
    assert '          VERSION: ${{ steps.ver.outputs.version }}\n' in step
    assert '${{' not in _run_block(step)


# --- check-archive-key.sh ------------------------------------------------------------------------------

def _check_key(tmp_path, path, fpr):
    tmp = tmp_path / 'tmp'
    tmp.mkdir(exist_ok=True)
    r = subprocess.run(['bash', CHECK_KEY, str(path), fpr], capture_output=True, text=True, timeout=60,
                       env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'TMPDIR': str(tmp),
                            'HOME': str(tmp_path)})
    return r, tmp


@pytest.fixture(scope='module')
def other_key(tmp_path_factory):
    """A throwaway key, armored: what a changed keyring file would hold."""
    if not shutil.which('gpg'):
        pytest.skip('needs gpg')
    d = tmp_path_factory.mktemp('otherkey')
    home = d / 'gnupg'
    home.mkdir(mode=0o700)
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'GNUPGHOME': str(home)}
    subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '', '--quick-gen-key',
                    'Not PegaProx <other@invalid>', 'ed25519', 'sign', '1d'],
                   env=env, check=True, capture_output=True, timeout=120)
    armored = subprocess.run(['gpg', '--batch', '--armor', '--export'], env=env, check=True,
                             capture_output=True, timeout=60).stdout
    subprocess.run(['gpgconf', '--kill', 'all'], env=env, capture_output=True, timeout=60)
    path = d / 'other.asc'
    path.write_bytes(armored)
    return path


@needs_gpg
@pytest.mark.parametrize('fpr', [FPR, '5E04 573B 4064 7A94 F0DE  28F8 493A F556 F30B 55C1'])
def test_the_key_of_the_checkout_passes(tmp_path, fpr):
    r, tmp = _check_key(tmp_path, KEYRING, fpr)
    assert r.returncode == 0, r.stderr
    assert r.stdout == f'{KEYRING}: {FPR}\n'
    # its own GNUPGHOME is gone again
    assert not os.listdir(tmp)


@needs_gpg
def test_another_key_fails(tmp_path, other_key):
    r, tmp = _check_key(tmp_path, other_key, FPR)
    assert r.returncode == 1 and not r.stdout
    held = re.search(r"holds '([^']*)', expected (\w+)$", r.stderr.strip())
    assert held and re.fullmatch(r'[0-9A-F]{40}', held.group(1)) and held.group(1) != FPR
    assert held.group(2) == FPR
    assert not os.listdir(tmp)


@needs_gpg
def test_a_second_key_next_to_ours_fails(tmp_path, other_key):
    both = tmp_path / 'both.asc'
    with open(KEYRING, 'rb') as fh:
        both.write_bytes(fh.read() + other_key.read_bytes())
    r, _ = _check_key(tmp_path, both, FPR)
    assert r.returncode == 1 and not r.stdout
    held = re.search(r"holds '([^']*)'", r.stderr).group(1).split()
    assert len(held) == 2 and FPR in held


@needs_gpg
def test_a_file_without_the_key_fails(tmp_path):
    junk = tmp_path / 'junk.asc'
    junk.write_text('not a key\n')
    for path in (junk, tmp_path / 'missing.asc'):
        r, _ = _check_key(tmp_path, path, FPR)
        assert r.returncode == 1 and 'holds no OpenPGP key' in r.stderr, r.stderr


@pytest.mark.parametrize('fpr', ['493AF556F30B55C1', FPR.lower(), 'X' * 40, FPR + '0'])
def test_a_short_or_odd_fingerprint_is_refused(tmp_path, fpr):
    r, _ = _check_key(tmp_path, KEYRING, fpr)
    assert r.returncode == 1 and 'is not a full fingerprint' in r.stderr


# --- the wait for the release's package ------------------------------------------------------------------

def _wait(tmp_path, version, answers, signed_ago=60, prerelease='', retries=4, fpr=FPR):
    """The wait step as the runner runs it (bash -e), in a work dir holding the files of
    packaging/apt it reads. apt-get and sleep are stubbed; apt-cache madison answers one entry
    of `answers` per poll, the last one again after that. `signed_ago` is the age of the
    InRelease apt fetched, None for one without a Date."""
    work = tmp_path / 'work'
    (work / 'packaging' / 'apt').mkdir(parents=True)
    for name in ('check-archive-key.sh', 'deb-version.sh', 'pegaprox-archive-keyring.asc'):
        shutil.copy(os.path.join(APT, name), work / 'packaging' / 'apt' / name)
    lists = work / 'apt-root' / 'var' / 'lib' / 'apt' / 'lists'
    lists.mkdir(parents=True)
    date = '' if signed_ago is None else f'Date: {formatdate(time.time() - signed_ago)}\n'
    (lists / 'apt.pegaprox.com_dists_trixie_InRelease').write_text(
        f'-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: PegaProx\nSuite: trixie\n{date}')
    log, ans, bindir, tmp = tmp_path / 'calls.log', tmp_path / 'answers', tmp_path / 'bin', tmp_path / 'tmp'
    for d in (ans, bindir, tmp):
        d.mkdir()
    for i, versions in enumerate(answers, 1):
        (ans / str(i)).write_text(''.join(f' pegaprox | {v} | https://apt.pegaprox.com trixie/main amd64 Packages\n'
                                          for v in versions))
    stubs = {
        'apt-get': f'#!/bin/sh\necho "apt-get $*" >> "{log}"\n',
        'apt-cache': (f'#!/bin/sh\necho "apt-cache $*" >> "{log}"\n'
                      f'n=$(( $(cat "{ans}/n" 2>/dev/null || echo 0) + 1 ))\necho "$n" > "{ans}/n"\n'
                      f'[ -f "{ans}/$n" ] || n={len(answers)}\ncat "{ans}/$n"\n'),
        'sleep': f'#!/bin/sh\necho "sleep $*" >> "{log}"\n',
    }
    for name, body in stubs.items():
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    env = {'PATH': f'{bindir}:/usr/bin:/bin', 'HOME': str(tmp_path), 'TMPDIR': str(tmp),
           'VERSION': version, 'PRERELEASE': prerelease, 'APT_POLL_RETRIES': str(retries),
           'APT_POLL_INTERVAL': '30', 'DEBIAN_RELEASE': 'trixie', 'APT_KEY_FINGERPRINT': fpr}
    r = subprocess.run(['bash', '-e', '-c', _run_block(_step('prepare', WAIT))], cwd=work, capture_output=True,
                       text=True, timeout=120, env=env)
    calls = log.read_text().splitlines() if log.exists() else []
    return r, calls, work


def _sleeps(calls):
    return [c for c in calls if c.startswith('sleep')]


@needs_gpg
def test_the_wait_takes_exactly_the_version_of_the_tag(tmp_path):
    # what a prefix match took for 1.6.1: the build of before the suffix, 1.6.10, another suffix
    r, calls, work = _wait(tmp_path, 'v1.6.1', [['1.6.0+pegaprox1'],
                                                ['1.6.1', '1.6.10+pegaprox1', '1.6.1+pegaprox10'],
                                                ['1.6.0+pegaprox1', '1.6.1+pegaprox1']])
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'Waiting for pegaprox 1.6.1+pegaprox1 on apt.pegaprox.com' in r.stdout
    assert 'Found: pegaprox=1.6.1+pegaprox1' in r.stdout
    assert _sleeps(calls) == ['sleep 30', 'sleep 30', 'sleep 600']
    root = work / 'apt-root'
    assert (root / 'etc/apt/sources.list.d/pegaprox.list').read_text() == \
        f'deb [signed-by={root}/etc/apt/keyrings/pegaprox.asc] https://apt.pegaprox.com trixie main\n'
    with open(KEYRING, 'rb') as fh:
        assert (root / 'etc/apt/keyrings/pegaprox.asc').read_bytes() == fh.read()
    # apt reads that list and nothing of the runner's own sources
    update = [c for c in calls if c.startswith('apt-get')][0].split()
    assert f'Dir::Etc::sourcelist={root}/etc/apt/sources.list.d/pegaprox.list' in update
    assert 'Dir::Etc::sourceparts=-' in update


@needs_gpg
@pytest.mark.parametrize('signed_ago,sleeps', [(60, ['sleep 600']), (3000, ['sleep 600']), (7200, []),
                                               (None, ['sleep 600'])])
def test_a_fresh_repo_gets_ten_minutes_for_the_pages_cache(tmp_path, signed_ago, sleeps):
    r, calls, _ = _wait(tmp_path, 'v1.6.1', [['1.6.1+pegaprox1']], signed_ago=signed_ago)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _sleeps(calls) == sleeps


@needs_gpg
def test_a_release_that_does_not_show_up_fails_after_the_retries(tmp_path):
    r, calls, _ = _wait(tmp_path, 'v1.6.1', [['1.6.0+pegaprox1']], retries=3)
    assert r.returncode == 1
    assert '::error::pegaprox 1.6.1+pegaprox1 did not show up on apt.pegaprox.com before the timeout' in r.stdout
    assert _sleeps(calls) == ['sleep 30'] * 3


@needs_gpg
@pytest.mark.parametrize('version,prerelease', [('v1.7.0-rc1', ''), ('1.7.0-rc1', 'false'), ('v1.6.1', 'true')])
def test_a_pre_release_fails_at_once(tmp_path, version, prerelease):
    """apt-repo.yml keeps pre-releases out of the repository: no 75 minutes of polling."""
    r, calls, _ = _wait(tmp_path, version, [[]], prerelease=prerelease)
    assert r.returncode == 1
    assert f'::error::{version} is a pre-release: apt.pegaprox.com carries full releases only' in r.stdout
    assert calls == []


@needs_gpg
def test_a_changed_key_stops_the_wait_before_apt(tmp_path):
    r, calls, _ = _wait(tmp_path, 'v1.6.1', [['1.6.1+pegaprox1']], fpr='0' * 40)
    assert r.returncode == 1
    assert f"check-archive-key: packaging/apt/pegaprox-archive-keyring.asc holds '{FPR}'" in r.stderr
    assert calls == []
