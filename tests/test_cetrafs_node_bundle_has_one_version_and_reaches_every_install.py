"""The cetrafs node bundle (packaging/cetrafs, core/cetrafs.py): one version line in every file,
a stamp the status reads, a writer that writes its fixed paths and nothing else, a unit that
orders the boot as a SAN datastore needs it and gives its script the time the script waits,
and the directory in every kind of install (git and deploy.sh, the in-app update, the deb,
the rpm, the image). Every shell script of the integration parses with bash and has nothing
for shellcheck to say (skipped without shellcheck; CI has 0.9.0).

MK Dec 2026
"""
import configparser
import json
import os
import re
import shutil
import subprocess

import pytest

from pegaprox.core import cetrafs
from _cetrafs_fakes import ROOT_DIR, FakeNode, have_bash

PKG = os.path.join(ROOT_DIR, 'packaging', 'cetrafs')
FILES = sorted(os.listdir(PKG))


def _read(*parts):
    with open(os.path.join(ROOT_DIR, *parts), encoding='utf-8') as fh:
        return fh.read()


# --- the version line and the stamp -------------------------------------------------------

def test_every_file_carries_the_one_version_within_its_first_three_lines():
    for src, _path, _mode in cetrafs.BUNDLE_FILES:
        head = _read('packaging', 'cetrafs', src).split('\n')[:3]
        assert '# PegaProx cetrafs node bundle 1' in head, src
    b = cetrafs.bundle()
    assert b['version'] == 1 and re.fullmatch(r'[0-9a-f]{64}', b['sha256'])
    assert [f['path'] for f in b['files']] == sorted(p for _s, p, _m in cetrafs.BUNDLE_FILES)


def test_a_file_without_its_version_line_or_with_another_version_is_no_bundle(tmp_path, monkeypatch):
    for src, _p, _m in cetrafs.BUNDLE_FILES:
        shutil.copy(os.path.join(PKG, src), tmp_path / src)
    monkeypatch.setattr(cetrafs, 'packaging_dir', lambda: str(tmp_path))
    assert cetrafs.bundle()['version'] == 1
    unit = tmp_path / 'pegaprox-cetrafs@.service'
    unit.write_text(unit.read_text().replace('node bundle 1', 'node bundle 2'))
    with pytest.raises(cetrafs.BundleError, match='different versions'):
        cetrafs.bundle()
    unit.write_text('[Unit]\n' + unit.read_text().split('\n', 3)[3])
    with pytest.raises(cetrafs.BundleError, match='no version line'):
        cetrafs.bundle()
    unit.unlink()
    with pytest.raises(cetrafs.BundleError, match='not part of this install'):
        cetrafs.bundle()
    assert cetrafs.shipped() is None


def test_the_stamp_says_the_version_and_the_checksum_and_the_manifest_sends_it_last():
    b = cetrafs.bundle()
    stamp = cetrafs.bundle_stamp(b)
    assert stamp.splitlines()[1:] == ['FORMAT=1', f"VERSION={b['version']}", f"SHA256={b['sha256']}"]
    lines = cetrafs.bundle_manifest(b).splitlines()
    assert lines[0] == 'pegaprox-cetrafs-bundle 1' and lines[-1] == 'end 3'
    paths = [ln.split()[1] for ln in lines[1:-1]]
    assert paths[-1] == cetrafs.BUNDLE_CONF
    assert sorted(paths[:-1]) == sorted(p for _s, p, _m in cetrafs.BUNDLE_FILES)
    assert cetrafs.shipped() == {'version': b['version'], 'sha256': b['sha256']}


def test_the_status_reads_the_stamp_and_the_files_the_writer_leaves():
    from _cetrafs_fakes import answer
    ship = cetrafs.shipped()
    f = cetrafs.node_facts('n1', answer())
    assert f['bundle'] == {'present': True, 'version': ship['version'], 'sha256': ship['sha256']}
    assert cetrafs.bundle_current(f, ship) is True
    gone = cetrafs.node_facts('n1', answer(bundle_file=[f'{cetrafs.MOUNT_SCRIPT} no', f'{cetrafs.UNIT_FILE} yes']))
    assert gone['bundle']['present'] is False and cetrafs.bundle_current(gone, ship) is False
    assert cetrafs.node_facts('n1', answer(bundle='none'))['bundle'] == {'present': False, 'version': None,
                                                                         'sha256': None}
    assert cetrafs.node_facts('n1', answer(drop=('bundle',)))['bundle'] is None


# --- the writer ------------------------------------------------------------------------------

pytest_bash = pytest.mark.skipif(not have_bash(), reason='no bash')


@pytest.fixture
def node(tmp_path):
    return FakeNode(tmp_path)


def _write(node, manifest):
    r = node.script(cetrafs.BUNDLE_SCRIPT, manifest)
    return r, cetrafs.bundle_result(r.returncode, r.stdout)


@pytest_bash
def test_the_writer_puts_each_file_in_place_with_its_mode_and_reloads_systemd_once(node):
    b = cetrafs.bundle()
    r, res = _write(node, cetrafs.bundle_manifest(b))
    assert res['ok'] and res['changed'] == 3, r.stdout + r.stderr
    for f in b['files']:
        p = node.path(f['path'])
        with open(p, 'rb') as fh:
            assert fh.read() == f['data']
        assert os.stat(p).st_mode & 0o777 == f['mode']
    assert node.read(cetrafs.BUNDLE_CONF) == cetrafs.bundle_stamp(b)
    assert node.called('systemctl') == ['daemon-reload']
    # the stamp after the reload: it says the version once systemd has the unit
    assert r.stdout.splitlines()[-2] == f'written {cetrafs.BUNDLE_CONF}'


@pytest_bash
def test_a_second_run_changes_nothing_and_reloads_nothing(node):
    manifest = cetrafs.bundle_manifest()
    _write(node, manifest)
    r, res = _write(node, manifest)
    assert res['ok'] and res['changed'] == 0, r.stdout
    assert node.called('systemctl') == ['daemon-reload']


def _manifest_with(records):
    import base64
    import hashlib
    lines = ['pegaprox-cetrafs-bundle 1']
    for path, mode, data in records:
        lines.append(f"file {path} {mode} {hashlib.sha256(data).hexdigest()} {base64.b64encode(data).decode()}")
    return '\n'.join(lines + [f'end {len(records)}']) + '\n'


@pytest_bash
@pytest.mark.parametrize('records,code', [
    ([('/etc/passwd', '0644', b'root::0:0::/:/bin/sh\n'), (cetrafs.BUNDLE_CONF, '0644', b'x\n')], 'path-refused'),
    ([(cetrafs.MOUNT_SCRIPT, '4755', b'#!/bin/bash\n'), (cetrafs.BUNDLE_CONF, '0644', b'x\n')], 'path-refused'),
    ([(cetrafs.BUNDLE_CONF, '0644', b'x\n'), (cetrafs.MOUNT_SCRIPT, '0755', b'#!/bin/bash\n')], 'manifest-format'),
])
def test_the_writer_refuses_a_path_or_mode_off_its_list_and_writes_nothing(node, records, code):
    r, res = _write(node, _manifest_with(records))
    assert res['error_code'] == code, r.stdout
    assert not os.path.exists(node.path(cetrafs.MOUNT_SCRIPT))
    assert not os.path.exists(node.path(cetrafs.BUNDLE_CONF)) and node.called('systemctl') == []


@pytest_bash
def test_a_file_that_did_not_arrive_as_sent_or_a_cut_manifest_writes_nothing(node):
    text = cetrafs.bundle_manifest()
    bad = text.replace(text.split('\n')[1].split()[3], '0' * 64, 1)
    assert _write(node, bad)[1]['error_code'] == 'checksum'
    assert _write(node, text.rsplit('end ', 1)[0])[1]['error_code'] == 'manifest-cut'
    assert _write(node, '')[1]['error_code'] == 'no-manifest'
    assert not os.path.exists(node.path(cetrafs.MOUNT_SCRIPT)) and not os.path.exists(node.path(cetrafs.UNIT_FILE))


@pytest_bash
def test_the_writer_never_writes_through_a_symbolic_link(node, tmp_path):
    os.makedirs(node.path('/usr/lib/pegaprox'), exist_ok=True)
    victim = tmp_path / 'victim'
    victim.write_text('keep\n')
    os.symlink(str(victim), node.path(cetrafs.MOUNT_SCRIPT))
    r, res = _write(node, cetrafs.bundle_manifest())
    assert res['error_code'] == 'link-refused', r.stdout
    assert victim.read_text() == 'keep\n'


def test_an_answer_without_its_ok_line_is_no_success():
    assert not cetrafs.bundle_result(0, 'written /x\n')['ok']
    assert not cetrafs.bundle_result(5, 'PP_OK bundle 2\n')['ok']
    assert cetrafs.bundle_result(5, 'PP_ERR write-failed /usr/lib/pegaprox/cetrafs-mount\n')['error_code'] == \
        'write-failed'
    assert cetrafs.bundle_result(124, '')['error_code'] == 'unexpected'


# --- the unit --------------------------------------------------------------------------------

def _unit():
    cp = configparser.ConfigParser(strict=True, interpolation=None)
    cp.optionxform = str
    cp.read_string(_read('packaging', 'cetrafs', 'pegaprox-cetrafs@.service'))
    return cp


def test_the_unit_mounts_after_the_san_and_pmxcfs_and_before_the_guests_and_ha():
    u = _unit()
    after = u['Unit']['After'].split()
    for dep in ('network-online.target', 'iscsid.service', 'open-iscsi.service', 'multipathd.service',
                'pve-cluster.service', 'blk-availability.service'):
        assert dep in after, dep
    assert u['Unit']['Wants'].split() == ['network-online.target']
    assert set(u['Unit']['Before'].split()) == {'pve-guests.service', 'pve-ha-lrm.service'}
    assert 'Requires' not in u['Unit']
    assert u['Install']['WantedBy'] == 'multi-user.target'


def test_the_unit_is_a_oneshot_that_runs_the_mount_script_of_the_bundle():
    s = _unit()['Service']
    assert s['Type'] == 'oneshot' and s['RemainAfterExit'] == 'yes'
    assert s['ExecStart'] == f'{cetrafs.MOUNT_SCRIPT} start %i'
    assert s['ExecStop'] == f'{cetrafs.MOUNT_SCRIPT} stop %i'


def test_the_unit_gives_the_start_the_device_wait_and_the_registration_watch_and_the_flows_wait_longer():
    s = _unit()['Service']
    start, stop = int(s['TimeoutStartSec']), int(s['TimeoutStopSec'])
    script = _read('packaging', 'cetrafs', 'cetrafs-mount')
    wait = int(re.search(r'^WAIT=([0-9]+)$', script, re.M).group(1))
    stop_for = int(re.search(r'^STOP_FOR=([0-9]+)$', script, re.M).group(1))
    # 120 s for the device, then 120 s the module watches a row this node left uncleanly
    assert wait == 120 and wait + 120 + 30 <= start <= 330
    # the umount retries and the holder list fit into the stop
    assert stop == 120 and stop_for + 15 < stop
    node = cetrafs.NODE_SCRIPT
    start_wait = int(re.search(r'timeout ([0-9]+) systemctl start', node).group(1))
    stop_wait = int(re.search(r'timeout ([0-9]+) systemctl stop', node).group(1))
    assert start < start_wait < cetrafs.UP_TIMEOUT
    assert stop < stop_wait < cetrafs.STOP_TIMEOUT


# --- every kind of install --------------------------------------------------------------------

def test_the_directory_holds_the_bundle_and_nothing_else():
    assert FILES == sorted(src for src, _p, _m in cetrafs.BUNDLE_FILES)
    assert os.path.realpath(cetrafs.packaging_dir()) == os.path.realpath(PKG)
    assert os.access(os.path.join(PKG, 'cetrafs-mount'), os.X_OK)


def test_the_in_app_update_ships_every_file_and_the_modules():
    listed = json.loads(_read('version.json'))['update_files']
    for f in ['packaging/cetrafs/' + n for n in FILES] + ['pegaprox/core/cetrafs.py', 'pegaprox/core/cetrafs_flows.py',
                                                           'pegaprox/core/cetrafs_state.py',
                                                           'pegaprox/api/cetrafs.py', 'pegaprox/api/cetrafs_openapi.py']:
        assert listed.count(f) == 1, f


def test_the_image_the_deb_the_rpm_and_deploy_sh_carry_the_directory():
    assert 'COPY --chown=pegaprox:pegaprox packaging/cetrafs/ packaging/cetrafs/' in _read('Dockerfile')
    rows = [ln.split() for ln in _read('debian', 'install').splitlines() if ln.strip()]
    assert ['packaging/cetrafs', 'usr/lib/pegaprox/packaging'] in rows
    assert 'cp -a * %{buildroot}%{_libexecdir}/pegaprox/' in _read('packaging', 'rpm', 'pegaprox.spec')
    assert 'cp "$SCRIPT_DIR/packaging/cetrafs/"* "$INSTALL_DIR/packaging/cetrafs/"' in _read('deploy.sh')


def test_the_files_keep_the_house_rules():
    for name in FILES:
        text = _read('packaging', 'cetrafs', name)
        assert chr(0x2014) not in text and chr(0x2013) not in text, name
        assert not [c for c in text if ord(c) > 126 and c not in '\n'], name


# --- the shell of the integration ------------------------------------------------------------

def _scripts(tmp_path):
    out = {'cetrafs-mount': os.path.join(PKG, 'cetrafs-mount')}
    for name, text in (('install', cetrafs.install_script()), ('status', cetrafs.STATUS_SCRIPT),
                       ('caw', cetrafs.CAW_SCRIPT), ('bundle', cetrafs.BUNDLE_SCRIPT), ('node', cetrafs.NODE_SCRIPT),
                       # MK Dec 2026 - the LUN read, the format and the read back of the guided add
                       ('luns', cetrafs.LUNS_SCRIPT), ('format', cetrafs.FORMAT_SCRIPT), ('uuid', cetrafs.UUID_SCRIPT)):
        p = tmp_path / f'{name}.sh'
        p.write_text('#!/bin/bash\n' + text)
        out[name] = str(p)
    return out


@pytest_bash
def test_every_script_parses_with_bash(tmp_path):
    for name, path in _scripts(tmp_path).items():
        r = subprocess.run(['bash', '-n', path], capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, (name, r.stderr)


def _shellcheck():
    return os.environ.get('SHELLCHECK') or shutil.which('shellcheck')


@pytest.mark.skipif(not _shellcheck(), reason='shellcheck is not installed')
def test_shellcheck_has_nothing_to_say(tmp_path):
    for name, path in _scripts(tmp_path).items():
        r = subprocess.run([_shellcheck(), '-s', 'bash', path], capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, (name, r.stdout)


def test_the_node_scripts_take_their_root_only_from_the_test_variables():
    for name, text in (('cetrafs-mount', _read('packaging', 'cetrafs', 'cetrafs-mount')),
                       ('node', cetrafs.NODE_SCRIPT), ('bundle', cetrafs.BUNDLE_SCRIPT), ('luns', cetrafs.LUNS_SCRIPT),
                       ('format', cetrafs.FORMAT_SCRIPT), ('uuid', cetrafs.UUID_SCRIPT)):
        assert 'ROOT=${PEGAPROX_CETRAFS_ROOT:-}' in text, name
        code = '\n'.join(ln for ln in text.splitlines() if not ln.lstrip().startswith('#'))
        assert not re.search(r'(^|[;&|\s])(source|eval|\.)\s', code), name
        assert 'PEGAPROX_' not in re.sub(r'PEGAPROX_CETRAFS_(ROOT|PATH|WAIT)', '', code), name


@pytest_bash
def test_a_run_after_one_whose_reload_failed_reloads_although_the_files_are_the_same(node):
    # the first run wrote the unit, its daemon-reload failed and no stamp was written: the
    # retry finds identical bytes, and without a reload systemd kept the old unit
    manifest = cetrafs.bundle_manifest()
    node.flag('reload-fail')
    _r, res = _write(node, manifest)
    assert res['error_code'] == 'daemon-reload-failed'
    node.flag('reload-fail', on=False)
    r, res = _write(node, manifest)
    # only the stamp is new, and systemd reloads before it says this bundle
    assert res['ok'] and res['changed'] == 1 and 'unchanged ' + cetrafs.UNIT_FILE in r.stdout, r.stdout
    assert node.called('systemctl') == ['daemon-reload', 'daemon-reload']
    assert node.read(cetrafs.BUNDLE_CONF) == cetrafs.bundle_stamp(cetrafs.bundle())
