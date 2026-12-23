"""The OCFS2 node installer (packaging/ocfs2/ocfs2-install) run for real in a root of its own:

  * it writes the bundle and the domain files, each with its one mode, atomically, and reads
    every file back against its sha256; the same manifest a second time changes nothing
    and says so for every record
  * a path outside its list, a mode the list does not give, content that does not match its
    sha256, a symbolic link at the target, on the way there or where the original would be
    kept is refused; a manifest with one bad record changes nothing at all, content that
    does not match its sha256 included, a manifest cut short or with records lost on the
    way neither
  * a file PegaProx did not write is kept as .pegaprox-orig the first time and only then,
    and a removal puts it back; a file nobody can tell PegaProx wrote is not removed, and
    a release leaves it in place without failing
  * the list of what PegaProx wrote is never lost to a copy that could not be written, and
    a restore that stops halfway keeps the original for the next run; a file goes on the
    list before it goes in, and an original is kept only as a whole copy
  * the fstab entry of a datastore goes in with its marker and out again, the copy of
    /etc/fstab taken with it goes once the file matches it again, and an entry for the same
    mountpoint someone else wrote stops the edit
  * without a test root it runs as root only
  * Python's list of paths and modes (ocfs2_files.ALLOWED) is the installer's, plus the
    reclaim list of the nightly trim; an fstab entry without the trim marker of bundle 2 is
    refused
  * parse_install() reads only the whole answer as success

MK Nov 2026
"""
import base64
import hashlib
import os
import re
import shutil
import subprocess

import pytest

from pegaprox.core import ocfs2_files as F
from _ocfs2_node import DATA, NodeRoot, dirs, stub
from _ocfs2_scripts import PKG, STOREID, link_tools

INSTALLER = os.path.join(PKG, 'ocfs2-install')


class Box:
    def __init__(self, base):
        self.node = NodeRoot(base)
        link_tools(self.node.real)
        self.root = self.node.root
        # the probe's node answers uid 0; the files of a test root are the test's own
        os.unlink(os.path.join(self.node.bin, 'id'))
        self.f('etc/fstab', '/dev/pve/root / ext4 errors=remount-ro 0 1\n')
        # what the probe's node has of PegaProx is not the installer's to know
        shutil.rmtree(self.p('etc/pegaprox'))
        for d in ('etc/default', 'etc/sysctl.d', 'etc/apt/apt.conf.d', 'etc/systemd/system', 'usr/lib'):
            dirs(self.p(d))
        for f in ('etc/default/o2cb', 'etc/ocfs2/cluster.conf', 'etc/systemd/system/o2cb.service.d/50-pegaprox.conf',
                  'etc/systemd/system/ocfs2.service.d/50-pegaprox.conf'):
            os.unlink(self.p(f))

    def p(self, rel):
        return os.path.join(self.root, rel.lstrip('/'))

    def f(self, rel, text):
        dirs(os.path.dirname(self.p(rel)))
        with open(self.p(rel), 'w') as fh:
            fh.write(text)

    def read(self, rel):
        with open(self.p(rel)) as fh:
            return fh.read()

    def run(self, text, root=True, env=None):
        e = {'PATH': f'{self.node.bin}:{self.node.real}', 'HOME': self.node.base, 'LANG': 'C',
             'PEGAPROX_OCFS2_PATH': f'{self.node.bin}:{self.node.real}'}
        if root:
            e['PEGAPROX_OCFS2_ROOT'] = self.root
        e.update(env or {})
        return subprocess.run([os.path.join(self.node.real, 'bash'), INSTALLER], input=text, capture_output=True,
                              text=True, env=e, timeout=60)

    def install(self, *args, **kw):
        text, keys = F.manifest(*args, **kw)
        out = self.run(text)
        return out, F.parse_install(out.returncode, out.stdout, out.stderr, keys)

    def tree(self):
        out = {}
        for d, _dirs, files in os.walk(self.root):
            for name in files:
                p = os.path.join(d, name)
                st = os.lstat(p)
                with open(p, 'rb') as fh:
                    out[p] = (st.st_mode, st.st_mtime_ns, fh.read())
        return out


@pytest.fixture
def box(tmp_path):
    return Box(os.path.realpath(tmp_path))


def _domain_files():
    from _ocfs2_scripts import DATASTORE_ROW, DOMAIN_ROW
    files = dict(F.domain_files(DOMAIN_ROW))
    files.update(F.datastore_files(DOMAIN_ROW['name'], DATASTORE_ROW)[0])
    files.update(F.bundle_files())
    return files


def test_it_writes_the_bundle_and_the_domain_files_and_a_second_run_changes_nothing(box):
    files = _domain_files()
    line = F.fstab_line(STOREID, DATA, 4096)
    out, res = box.install(files, fstab_set={STOREID: line})
    assert res['ok'], (res, out.stdout, out.stderr)
    assert res['changed'] == len(files) + 1
    for path, data in files.items():
        data = data.encode() if isinstance(data, str) else data
        with open(box.p(path), 'rb') as fh:
            assert fh.read() == data, path
        assert oct(os.stat(box.p(path)).st_mode & 0o7777) == oct(F.mode_of(path)), path
    assert box.read('etc/fstab').splitlines()[-2:] == [
        f'# pegaprox-ocfs2 {STOREID}: managed by PegaProx, it goes with the datastore', line]
    assert sorted(box.read('var/lib/pegaprox-ocfs2/ocfs2-installed').split()) == sorted(files)
    # nothing left behind next to the files
    assert not [p for p in box.tree() if os.path.basename(p).startswith('.pegaprox-')]

    before = box.tree()
    out, res = box.install(files, fstab_set={STOREID: line})
    assert res['ok'] and res['changed'] == 0 and out.stdout.splitlines()[-1] == '~~end pp-ocfs2-install ok 0'
    assert {e['result'] for e in res['entries']} == {'unchanged'}
    assert box.tree() == before


def test_check_mode_compares_and_writes_nothing(box):
    files = {F.DOMAIN_CONF: 'FORMAT=1\n', '/usr/lib/pegaprox/ocfs2-san': b'#!/bin/bash\n'}
    box.install({F.DOMAIN_CONF: 'FORMAT=1\n'})
    before = box.tree()
    out, res = box.install(files, fstab_set={STOREID: F.fstab_line(STOREID, DATA, 4096)}, check=True)
    assert res['ok'] and res['changed'] == 2, res
    assert [(e['key'], e['result']) for e in res['entries']] == [
        (F.DOMAIN_CONF, 'same'), ('/usr/lib/pegaprox/ocfs2-san', 'missing'), (f'fstab {STOREID}', 'missing')]
    assert box.tree() == before


@pytest.mark.parametrize('record', [
    'file /etc/passwd 0644 {sha} {b64}',
    'file /etc/pegaprox/ocfs2/../../passwd.conf 0644 {sha} {b64}',
    'file /etc/pegaprox/ocfs2/domain.conf 0755 {sha} {b64}',
    'file /usr/lib/pegaprox/ocfs2-san 0644 {sha} {b64}',
    'file /etc/pegaprox/ocfs2/domain.conf 0644 nothex {b64}',
    'file /etc/pegaprox/ocfs2/domain.conf 0644 {sha} not*base64',
    'file /etc/pegaprox/ocfs2/domain.conf 0644 ' + '0' * 64 + ' {b64}',
    'remove /etc/fstab',
    'release /etc/fstab',
    'release /etc/default/o2cb now',
    'fstab-set ocfsdata /dev/sdc /mnt/pve/ocfsdata ocfs2 ' + F.fstab_line(STOREID, DATA, 4096).split()[3] + ' 0 0',
    'fstab-set ocfsdata ' + F.fstab_line(STOREID, DATA, 4096).replace('/mnt/pve/ocfsdata', '/'),
    'fstab-set ocfsdata ' + F.fstab_line(STOREID, DATA, 4096).replace('noauto,', ''),
    'fstab-set ocfsdata ' + F.fstab_line(STOREID, DATA, 4096).replace(' 0 0', ' 0 2'),
    'fstab-remove ../etc',
    'chmod /etc/fstab 0777',
])
def test_a_record_outside_its_rules_refuses_the_whole_manifest(box, record):
    import base64
    import hashlib
    data = b'FORMAT=1\n'
    good = f'file /etc/pegaprox/ocfs2/bundle.conf 0644 {hashlib.sha256(data).hexdigest()} ' \
           f'{base64.b64encode(data).decode()}'
    rec = record.format(sha=hashlib.sha256(data).hexdigest(), b64=base64.b64encode(data).decode())
    before = box.tree()
    out = box.run(f'pegaprox-ocfs2-manifest 1\nmode apply\n{good}\n{rec}\nend 2\n')
    res = F.parse_install(out.returncode, out.stdout, out.stderr)
    assert out.returncode == 3 and res['status'] == 'refused' and not res['ok'], out.stdout
    # the good record before it was not written either
    assert box.tree() == before


def test_content_that_does_not_match_its_sha256_is_never_put_in_place(box):
    box.install({F.DOMAIN_CONF: 'FORMAT=1\nCLUSTER=ppaaaaaaaaaa\n'})
    before = box.read(F.DOMAIN_CONF)
    text, keys = F.manifest({F.DOMAIN_CONF: 'FORMAT=1\nCLUSTER=ppbbbbbbbbbb\n'})
    text = text.replace(F.sha256('FORMAT=1\nCLUSTER=ppbbbbbbbbbb\n'), F.sha256('something else'))
    out = box.run(text)
    res = F.parse_install(out.returncode, out.stdout, out.stderr, keys)
    assert not res['ok'] and res['status'] == 'refused' and 'sha256' in res['error']
    assert box.read(F.DOMAIN_CONF) == before
    assert not [p for p in os.listdir(box.p('/etc/pegaprox/ocfs2')) if p.startswith('.')]


def test_a_symbolic_link_is_never_written_through(box, tmp_path):
    victim = tmp_path / 'victim'
    victim.write_text('keep\n')
    dirs(box.p('/etc/pegaprox/ocfs2'))
    os.symlink(str(victim), box.p(F.DOMAIN_CONF))
    out, res = box.install({F.DOMAIN_CONF: 'FORMAT=1\n'})
    assert not res['ok'] and 'symbolic link' in res['error']
    assert victim.read_text() == 'keep\n' and os.path.islink(box.p(F.DOMAIN_CONF))
    # nor a directory on the way
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.mkdir()
    os.symlink(str(elsewhere), box.p('/usr/lib/pegaprox'))
    out, res = box.install({'/usr/lib/pegaprox/ocfs2-san': b'#!/bin/bash\n'})
    assert not res['ok'] and 'symbolic link' in res['error'] and os.listdir(elsewhere) == []


def test_a_link_where_the_original_would_be_kept_stops_the_write(box, tmp_path):
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.write_text('not the original\n')
    box.f(F.O2CB_DEFAULTS, 'O2CB_ENABLED=false\n')
    os.symlink(str(elsewhere), box.p(F.O2CB_DEFAULTS + '.pegaprox-orig'))
    out, res = box.install({F.O2CB_DEFAULTS: 'O2CB_ENABLED=true\n'})
    assert not res['ok'] and 'pegaprox-orig is a symbolic link' in res['error'], out.stdout
    # the original is still where it was, nothing went through the link
    assert box.read(F.O2CB_DEFAULTS) == 'O2CB_ENABLED=false\n' and elsewhere.read_text() == 'not the original\n'
    os.symlink(str(elsewhere), box.p('etc/fstab.pegaprox-orig'))
    before = box.read('etc/fstab')
    out, res = box.install(fstab_set={STOREID: F.fstab_line(STOREID, DATA, 4096)})
    assert not res['ok'] and 'fstab.pegaprox-orig is a symbolic link' in res['error'], out.stdout
    assert box.read('etc/fstab') == before and elsewhere.read_text() == 'not the original\n'


def _grep_that_cannot_write_the_list(box):
    # the copy of the list goes to a full disk; every other grep works
    real = os.path.join(box.node.real, 'grep')
    stub(box.node.bin, 'grep', f'''\
        [ "$1" = -vxF ] && exec "{real}" "$@" > /dev/full
        exec "{real}" "$@"
    ''')


def test_the_list_of_what_pegaprox_wrote_survives_a_copy_that_cannot_be_written(box):
    box.install({F.CLUSTER_CONF: 'cluster:\n', F.DOMAIN_CONF: F.HEADER + '\n'})
    listed = box.read('var/lib/pegaprox-ocfs2/ocfs2-installed')
    assert sorted(listed.split()) == sorted([F.CLUSTER_CONF, F.DOMAIN_CONF])
    _grep_that_cannot_write_the_list(box)
    out, res = box.install({F.O2CB_DEFAULTS: 'O2CB_ENABLED=true\n'})
    assert not res['ok'] and 'could not be updated' in res['error'], out.stdout
    assert box.read('var/lib/pegaprox-ocfs2/ocfs2-installed') == listed
    out, res = box.install(removals=[F.CLUSTER_CONF])
    assert not res['ok'] and 'could not be updated' in res['error'], out.stdout
    assert box.read('var/lib/pegaprox-ocfs2/ocfs2-installed') == listed
    assert not [p for p in os.listdir(box.p('var/lib/pegaprox-ocfs2')) if p.startswith('.')]


def test_a_file_whose_listing_failed_is_listed_by_the_next_run_and_goes_at_the_removal(box):
    # MK Dec 2026 - a file put in place before the list took it read as unchanged to the next
    # run, which never listed it, and the removal left it behind as no file of PegaProx's
    box.install({F.DOMAIN_CONF: F.HEADER + '\n'})
    _grep_that_cannot_write_the_list(box)
    out, res = box.install({F.O2CB_DEFAULTS: 'O2CB_ENABLED=true\n'})
    assert not res['ok'] and 'could not be updated' in res['error'], out.stdout
    os.unlink(os.path.join(box.node.bin, 'grep'))
    out, res = box.install({F.O2CB_DEFAULTS: 'O2CB_ENABLED=true\n'})
    assert res['ok'], out.stdout
    assert F.O2CB_DEFAULTS in box.read('var/lib/pegaprox-ocfs2/ocfs2-installed').split()
    out, res = box.install(removals=[F.O2CB_DEFAULTS])
    assert res['ok'] and res['entries'][0]['result'] == 'removed', out.stdout
    assert not os.path.exists(box.p(F.O2CB_DEFAULTS))


def test_an_original_whose_copy_broke_off_is_not_kept_and_the_next_run_keeps_it_whole(box):
    # MK Dec 2026 - a copy cut short (a full disk) that stayed as .pegaprox-orig kept the next
    # run from taking a whole one, and the removal put the short one back
    box.f(F.O2CB_DEFAULTS, 'O2CB_ENABLED=false\nO2CB_STACK=o2cb\n')
    stub(box.node.bin, 'cp', '''\
        for a; do src=$dst; dst=$a; done
        head -c 5 "$src" > "$dst"
        exit 1
    ''')
    out, res = box.install({F.O2CB_DEFAULTS: 'O2CB_ENABLED=true\n'})
    assert not res['ok'] and 'could not be kept' in res['error'], out.stdout
    assert not os.path.exists(box.p(F.O2CB_DEFAULTS + '.pegaprox-orig'))
    assert not [n for n in os.listdir(box.p('etc/default')) if n.startswith('.')]
    assert box.read(F.O2CB_DEFAULTS) == 'O2CB_ENABLED=false\nO2CB_STACK=o2cb\n'
    os.unlink(os.path.join(box.node.bin, 'cp'))
    out, res = box.install({F.O2CB_DEFAULTS: 'O2CB_ENABLED=true\n'})
    assert res['ok'] and res['entries'][0]['original_kept'], out.stdout
    out, res = box.install(removals=[F.O2CB_DEFAULTS])
    assert res['ok'] and res['entries'][0]['result'] == 'restored'
    assert box.read(F.O2CB_DEFAULTS) == 'O2CB_ENABLED=false\nO2CB_STACK=o2cb\n'


def test_a_state_directory_another_user_can_change_stops_the_run_before_it_changes_anything(box, tmp_path):
    # that user could swap the temporary copy of the list for a link: the stand-in mktemp does
    # that for every file it makes, and the run refuses before it makes the first one
    victim = tmp_path / 'victim'
    victim.write_text('secret\n')
    victim.chmod(0o600)
    real = os.path.join(box.node.real, 'mktemp')
    stub(box.node.bin, 'mktemp', f'''\
        t=$("{real}" "$@") || exit 1
        rm -f -- "$t"; ln -s "{victim}" "$t"
        echo "$t"
    ''')
    box.f(F.O2CB_DEFAULTS, 'O2CB_ENABLED=false\n')
    dirs(box.p('var/lib/pegaprox-ocfs2'))
    os.chmod(box.p('var/lib/pegaprox-ocfs2'), 0o777)
    before = box.tree()
    why = (f'refused: /var/lib/pegaprox-ocfs2 belongs to user {os.getuid()} with mode 777: another user than root '
           'could have put files there; look at what it holds, then remove it or make it root:root 0755')
    for kw in ({'files': {F.O2CB_DEFAULTS: 'O2CB_ENABLED=true\n'}}, {'removals': [F.O2CB_DEFAULTS]}):
        out, res = box.install(**kw)
        assert victim.read_text() == 'secret\n' and victim.stat().st_mode & 0o777 == 0o600
        assert out.returncode == 3 and res['status'] == 'refused' and res['error'] == why, out.stdout
        # the distro's file as it was, no original kept, no list, nothing else
        assert box.tree() == before and box.read(F.O2CB_DEFAULTS) == 'O2CB_ENABLED=false\n'
    assert os.listdir(box.p('var/lib/pegaprox-ocfs2')) == []


def test_a_restore_that_stops_halfway_keeps_the_original_for_the_next_run(box):
    box.f(F.O2CB_DEFAULTS, 'O2CB_ENABLED=false\n')
    # one more listed file, so the copy of the list has something to write
    box.install({F.O2CB_DEFAULTS: 'O2CB_ENABLED=true\n', F.DOMAIN_CONF: F.HEADER + '\n'})
    _grep_that_cannot_write_the_list(box)
    out, res = box.install(removals=[F.O2CB_DEFAULTS])
    assert not res['ok'] and 'could not be updated' in res['error'], out.stdout
    os.unlink(os.path.join(box.node.bin, 'grep'))
    # the next run still knows which file is the original
    out, res = box.install(removals=[F.O2CB_DEFAULTS])
    assert res['ok'] and res['entries'][0]['result'] == 'restored', out.stdout
    assert box.read(F.O2CB_DEFAULTS) == 'O2CB_ENABLED=false\n'
    assert not os.path.exists(box.p(F.O2CB_DEFAULTS + '.pegaprox-orig'))
    assert box.read('var/lib/pegaprox-ocfs2/ocfs2-installed') == F.DOMAIN_CONF + '\n'


def test_a_file_pegaprox_did_not_write_is_kept_once_and_put_back_on_removal(box):
    box.f(F.O2CB_DEFAULTS, 'O2CB_ENABLED=false\n')
    out, res = box.install({F.O2CB_DEFAULTS: 'O2CB_ENABLED=true\n'})
    assert res['ok'] and res['entries'][0]['original_kept']
    assert box.read(F.O2CB_DEFAULTS + '.pegaprox-orig') == 'O2CB_ENABLED=false\n'
    # PegaProx's own file is never taken for the original, though it has no header
    out, res = box.install({F.O2CB_DEFAULTS: 'O2CB_ENABLED=true\nO2CB_STACK=o2cb\n'})
    assert res['ok'] and not res['entries'][0]['original_kept']
    assert box.read(F.O2CB_DEFAULTS + '.pegaprox-orig') == 'O2CB_ENABLED=false\n'
    # with the list gone the file can no longer be told PegaProx's, the kept original stays the first
    os.unlink(box.p('var/lib/pegaprox-ocfs2/ocfs2-installed'))
    out, res = box.install({F.O2CB_DEFAULTS: 'O2CB_ENABLED=true\nO2CB_STACK=o2cb\nO2CB_BOOTCLUSTER=x\n'})
    assert res['ok'] and box.read(F.O2CB_DEFAULTS + '.pegaprox-orig') == 'O2CB_ENABLED=false\n'
    out, res = box.install(removals=[F.O2CB_DEFAULTS])
    assert res['ok'] and res['entries'][0]['result'] == 'restored'
    assert box.read(F.O2CB_DEFAULTS) == 'O2CB_ENABLED=false\n'
    assert not os.path.exists(box.p(F.O2CB_DEFAULTS + '.pegaprox-orig'))
    # a cluster.conf PegaProx wrote where there was none goes again, and its directory stays
    box.install({F.CLUSTER_CONF: 'cluster:\n'})
    out, res = box.install({F.CLUSTER_CONF: 'cluster:\n\tname = ppaaaaaaaaaa\n'})
    assert not os.path.exists(box.p(F.CLUSTER_CONF + '.pegaprox-orig'))
    out, res = box.install(removals=[F.CLUSTER_CONF, F.DOMAIN_CONF])
    assert res['ok'] and [e['result'] for e in res['entries']] == ['removed', 'absent']
    assert not os.path.exists(box.p(F.CLUSTER_CONF))
    assert not os.path.exists(box.p('var/lib/pegaprox-ocfs2/ocfs2-installed'))


def test_a_file_nobody_can_tell_pegaprox_wrote_is_not_removed(box):
    box.f(F.CLUSTER_CONF, 'cluster:\n\tname = someother\n')
    out, res = box.install(removals=[F.CLUSTER_CONF])
    assert not res['ok'] and 'not written by PegaProx' in res['error']
    assert box.read(F.CLUSTER_CONF) == 'cluster:\n\tname = someother\n'
    # one with the header of a rendered file is PegaProx's, list or not
    box.f(F.DOMAIN_CONF, F.HEADER + '\nFORMAT=1\n')
    out, res = box.install(removals=[F.DOMAIN_CONF])
    assert res['ok'] and not os.path.exists(box.p(F.DOMAIN_CONF))


def test_a_release_leaves_a_file_pegaprox_did_not_write_where_it_is_and_goes_on(box):
    box.f(F.O2CB_DEFAULTS, 'O2CB_ENABLED=false\n')
    box.install({F.O2CB_DEFAULTS: 'O2CB_ENABLED=true\n', F.CLUSTER_CONF: 'cluster:\n'})
    out, res = box.install(releases=[F.CLUSTER_CONF, F.O2CB_DEFAULTS])
    assert res['ok'] and [e['result'] for e in res['entries']] == ['removed', 'restored'], out.stdout
    # what a teardown run again finds: the package's file back, which is none of PegaProx's
    out, res = box.install(releases=[F.CLUSTER_CONF, F.O2CB_DEFAULTS])
    assert res['ok'] and [e['result'] for e in res['entries']] == ['absent', 'foreign'], out.stdout
    assert res['changed'] == 0 and box.read(F.O2CB_DEFAULTS) == 'O2CB_ENABLED=false\n'
    out, res = box.install(releases=[F.O2CB_DEFAULTS], check=True)
    assert res['ok'] and res['entries'][0]['result'] == 'foreign'
    # a plain removal still stops at it
    out, res = box.install(removals=[F.O2CB_DEFAULTS])
    assert not res['ok'] and 'not written by PegaProx' in res['error']
    assert box.read(F.O2CB_DEFAULTS) == 'O2CB_ENABLED=false\n'


def test_the_fstab_entry_goes_in_with_its_marker_and_out_again(box):
    line = F.fstab_line(STOREID, DATA, 4096)
    out, res = box.install(fstab_set={STOREID: line})
    assert res['ok'] and res['entries'] == [{'key': f'fstab {STOREID}', 'result': 'set', 'original_kept': True,
                                             'fstab_orig': 'kept'}]
    assert box.read('/etc/fstab.pegaprox-orig') == '/dev/pve/root / ext4 errors=remount-ro 0 1\n'
    # a new window size replaces the line in place, the original stays the first one
    line2 = F.fstab_line(STOREID, DATA, 2048)
    out, res = box.install(fstab_set={STOREID: line2})
    assert res['ok'] and box.read('/etc/fstab').count(STOREID + ' ') == 1 and line2 in box.read('/etc/fstab')
    assert box.read('/etc/fstab.pegaprox-orig') == '/dev/pve/root / ext4 errors=remount-ro 0 1\n'
    assert not res['entries'][0]['original_kept']
    # the last entry out: the copy matches the file again and goes with it
    out, res = box.install(fstab_remove=[STOREID])
    assert res['ok'] and box.read('/etc/fstab') == '/dev/pve/root / ext4 errors=remount-ro 0 1\n'
    assert res['entries'][0]['fstab_orig'] == 'dropped' and not os.path.exists(box.p('/etc/fstab.pegaprox-orig'))
    out, res = box.install(fstab_remove=[STOREID])
    assert res['ok'] and res['entries'][0]['result'] == 'absent' and res['changed'] == 0
    assert res['entries'][0]['fstab_orig'] is None


def test_an_fstab_entry_someone_else_wrote_for_the_mountpoint_stops_the_edit(box):
    box.f('etc/fstab', '/dev/pve/root / ext4 errors=remount-ro 0 1\n/dev/sdz1 /mnt/pve/ocfsdata ext4 defaults 0 2\n')
    before = box.read('etc/fstab')
    out, res = box.install(fstab_set={STOREID: F.fstab_line(STOREID, DATA, 4096)})
    assert not res['ok'] and 'did not write' in res['error']
    assert box.read('etc/fstab') == before


@pytest.mark.parametrize('text', [
    '',
    'pegaprox-ocfs2-manifest 2\nmode apply\nend 0\n',
    'pegaprox-ocfs2-manifest 1\nmode go\nend 0\n',
    'pegaprox-ocfs2-manifest 1\nmode apply\nremove /etc/pegaprox/ocfs2/domain.conf\n',
    'pegaprox-ocfs2-manifest 1\nmode apply\nremove /etc/pegaprox/ocfs2/domain.conf\nend 2\n',
    'pegaprox-ocfs2-manifest 1\nmode apply\nremove /etc/pegaprox/ocfs2/domain.conf\nend 1\nremove /etc/default/o2cb\n',
    'pegaprox-ocfs2-manifest 1\nmode apply\nremove /etc/default/o2cb\nremove /etc/default/o2cb\nend 2\n',
])
def test_a_manifest_cut_short_or_grown_on_the_way_changes_nothing(box, text):
    box.install({F.DOMAIN_CONF: F.HEADER + '\n', F.O2CB_DEFAULTS: 'x\n'})
    before = box.tree()
    out = box.run(text)
    assert out.returncode == 3 and F.parse_install(out.returncode, out.stdout, out.stderr)['status'] == 'refused'
    assert box.tree() == before


def test_without_a_test_root_it_runs_as_root_only(box):
    stub(box.node.bin, 'id', 'echo 1000\n')
    out = box.run(F.manifest({F.DOMAIN_CONF: 'x'})[0], root=False)
    assert out.returncode == 3 and 'root only' in out.stdout


def test_pythons_list_of_paths_is_the_installers(box):
    paths = dict(F.ALLOWED)
    paths['/etc/pegaprox/ocfs2/ocfsdata.conf'] = 0o644
    out, res = box.install({p: (b'#!/bin/bash\n' if m == 0o755 else F.HEADER + '\n') for p, m in paths.items()})
    assert res['ok'] and res['changed'] == len(paths), res
    for p, m in paths.items():
        other = 0o644 if m == 0o755 else 0o755
        text, _k = F.manifest({p: 'x'})
        out = box.run(text.replace(f' {m:04o} ', f' {other:04o} '))
        assert out.returncode == 3 and 'takes mode' in out.stdout, p
    for p in ('/etc/pegaprox/ocfs2/x.conf.bak', '/etc/systemd/system/o2cb.service', '/usr/lib/pegaprox/ocfs2-other',
              '/etc/pegaprox/ocfs2/bundle', '/root/.ssh/authorized_keys'):
        assert F.mode_of(p) is None
        out = box.run(f'pegaprox-ocfs2-manifest 1\nmode apply\nremove {p}\nend 1\n')
        assert out.returncode == 3 and 'not a path this installer removes' in out.stdout, p


RECLAIM = '/etc/pegaprox/ocfs2/reclaim'


def test_the_installers_own_list_is_pythons_and_the_reclaim_list():
    with open(INSTALLER) as fh:
        text = fh.read()
    body = text[text.index('mode_of() {'):text.index('own_dir() {')]
    arms = {}
    for paths, mode in re.findall(r'\n\s+(/[^)]+)\)\s+echo (0[0-9]{3}) ;;', body):
        for p in re.split(r'\|\\?\s*', paths.replace('\\\n', '')):
            if p and '*' not in p:
                arms[p] = int(mode, 8)
    # the reclaim list is rendered with the domain files; until it is, it is the one extra path
    want = dict(F.ALLOWED)
    want.setdefault(RECLAIM, 0o644)
    assert arms == want


def test_the_reclaim_list_is_written_with_its_one_mode_and_no_suffix_takes_its_place(box):
    out = box.run(F.manifest({F.DOMAIN_CONF: 'x'})[0].replace(F.DOMAIN_CONF, RECLAIM))
    assert out.returncode == 0 and box.read(RECLAIM) == 'x', out.stdout
    assert oct(os.stat(box.p(RECLAIM)).st_mode & 0o7777) == oct(0o644)
    data = b'FORMAT=1\nOFF=\n'
    rec = f'{hashlib.sha256(data).hexdigest()} {base64.b64encode(data).decode()}'
    for bad in (f'file {RECLAIM} 0755 {rec}', f'file {RECLAIM}.d 0644 {rec}', f'file {RECLAIM}/x 0644 {rec}'):
        out = box.run(f'pegaprox-ocfs2-manifest 1\nmode apply\n{bad}\nend 1\n')
        assert out.returncode == 3, bad


def test_an_fstab_entry_without_the_trim_marker_is_refused(box):
    line = F.fstab_line(STOREID, DATA, 4096)
    assert line.split()[3].endswith(',X-fstrim.notrim')
    before = box.tree()
    for opts in (line.split()[3].replace(',X-fstrim.notrim', ''), line.split()[3] + ',discard',
                 line.split()[3].replace('X-fstrim', 'x-fstrim')):
        old = ' '.join(line.split()[:3] + [opts] + line.split()[4:])
        out = box.run(f'pegaprox-ocfs2-manifest 1\nmode apply\nfstab-set {STOREID} {old}\nend 1\n')
        assert out.returncode == 3 and 'options other than PegaProx sets' in out.stdout, opts
    assert box.tree() == before
    out, res = box.install(fstab_set={STOREID: line})
    assert res['ok'] and box.read('etc/fstab').splitlines()[-1] == line


@pytest.mark.parametrize('rc, out, why', [
    (0, '', 'did not start'),
    (124, '~~pp-ocfs2-install 1\n', 'did not finish'),
    (0, '~~pp-ocfs2-install 1\nwritten /etc/default/o2cb\n', 'did not come to its end'),
    (0, '~~pp-ocfs2-install 1\nwritten /etc/default/o2cb\n~~end pp-ocfs2-install ok 1\ngarbage\n', 'did not come'),
    (0, '~~pp-ocfs2-install 1\nwrote it all\n~~end pp-ocfs2-install ok 1\n', 'none it prints'),
    (0, '~~pp-ocfs2-install 1\nwritten /etc/default/o2cb\n~~end pp-ocfs2-install ok 2\n', 'count'),
    (0, '~~pp-ocfs2-install 1\n~~end pp-ocfs2-install ok 0\n', 'every record'),
    (1, '~~pp-ocfs2-install 1\nfailed /etc/default/o2cb could not be put in place\n'
        '~~end pp-ocfs2-install failed 0\n', 'could not be put in place'),
    (0, '~~pp-ocfs2-install 1\nunchanged /etc/default/o2cb\n~~end pp-ocfs2-install refused 0\n', 'ended refused'),
])
def test_only_the_whole_answer_of_the_installer_is_success(rc, out, why):
    res = F.parse_install(rc, 'banner of a login\n~~end pp-ocfs2-install ok 0\n' + out, '', ['/etc/default/o2cb'])
    assert res['ok'] is False and why in res['error'], res
    good = '~~pp-ocfs2-install 1\nunchanged /etc/default/o2cb\n~~end pp-ocfs2-install ok 0\n'
    assert F.parse_install(0, 'banner\n' + good, '', ['/etc/default/o2cb'])['ok'] is True


def test_run_install_sends_the_installer_with_the_manifest_on_stdin():
    from _ocfs2_node import FakeShell
    text, keys = F.manifest({F.DOMAIN_CONF: 'FORMAT=1\n'})
    shell = FakeShell((0, f'~~pp-ocfs2-install 1\nwritten {F.DOMAIN_CONF}\n~~end pp-ocfs2-install ok 1\n', ''))
    res = F.run_install(shell, text, keys)
    assert res['ok'] and shell.calls[0]['script'] == F.installer_script() and shell.calls[0]['data'] == text
    assert shell.calls[0]['timeout'] == F.INSTALL_TIMEOUT
