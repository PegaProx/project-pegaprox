"""Where the node scripts and the installer (packaging/ocfs2) keep their state since node bundle
13: /var/lib/pegaprox-ocfs2, root:root 0755, never the /var/lib/pegaprox that the PegaProx package
gives its service user (pegaprox:pegaprox 0750).

  * each writer (the fsck result, the trim state, the gate's HA marker, the installer's list,
    files and fstab) runs next to a racer that swaps every new entry of a directory another
    user can change for a link to a 0600 file outside the node. On a node that runs the
    package (the racer in its /var/lib/pegaprox) it works and nothing lands there; where its
    own directory is open to others it refuses. The file behind the link keeps its content
    and mode either way
  * no writer makes a directory before root alone can change the nearest one that is there:
    with the directory above its state directory swapped for a link to one outside the node
    (by a user who can change the one above that), nothing lands outside, not even an empty
    directory
  * on such a node a whole round works: install, the nightly trim, the gate and the lift of
    its maintenance, fsck and its status, and a teardown
  * an install refuses a manifest with one directory another user can change before it
    changes anything; it makes the state directory, sets one whose mode alone is off right,
    and refuses one that is a link or that another user owns or can write to
  * the first install moves what an older bundle kept in /var/lib/pegaprox, once: a regular
    file of root's that nobody else can write and that has no other name; anything else
    stays. Until then "mode check" reads the old list while root alone can change its
    directory
  * where another user can change /var/lib/pegaprox, that user can rename root's files there:
    only the list moves over, once each of its lines is a path the installer writes. The
    marker, the notes, the fsck results and the trim states stay, on the first install and
    on any later one, and the installer says so in one note the job log shows

MK Dec 2026
"""
import os
import shutil
import subprocess

import pytest

from pegaprox.core import nodejobs, ocfs2_files as F, ocfs2_flows as FL, ocfs2_steps as T
from _ocfs2_node import DATA, PACKAGE_UID, PORTALS, TARGET, dirs, owned_by, package_layout, stub
from _ocfs2_racer import Racer, untouched, victim
from _ocfs2_scripts import PKG, STOREID, ScriptNode, store_conf_v2

INSTALLER = os.path.join(PKG, 'ocfs2-install')
STATE = 'var/lib/pegaprox-ocfs2'
OLD = 'var/lib/pegaprox'
MP = f'/mnt/pve/{STOREID}'
OID = '0123456789abcdef'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path / 'node'))
    # the installer takes the test's own uid for root's, not the probe's 0
    os.unlink(os.path.join(n.bin, 'id'))
    n.rec('sleep')
    for d in ('etc/default', 'etc/sysctl.d', 'etc/apt/apt.conf.d', 'etc/systemd/system', 'usr/lib'):
        dirs(n.path(d))
    return n


def _install(node, **kw):
    text, keys = F.manifest(**kw)
    out = subprocess.run([os.path.join(node.real, 'bash'), INSTALLER], input=text, capture_output=True, text=True,
                         env=node.env(), timeout=120)
    return out, F.parse_install(out.returncode, out.stdout, out.stderr, keys)


def _step(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def _tree(root):
    out = {}
    for d, subdirs, files in os.walk(root):
        for name in subdirs + files:
            p = os.path.join(d, name)
            st = os.lstat(p)
            out[p] = (st.st_mode, st.st_size, st.st_mtime_ns)
    return out


def _offline(node):
    """offline everywhere, for fsck: unmounted here, in no DLM domain, the slot map empty"""
    node.set_mounts([('/etc/pve', 'fuse')])
    node.f('proc/self/mountinfo', '22 1 0:22 / /sys rw - sysfs sysfs rw\n'
                                  '25 1 252:2 / / rw - ext4 /dev/mapper/pve-root rw\n')
    node.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2(oid=OID))
    with open(os.path.join(node.state, 'fnodes'), 'w') as fh:
        fh.write('Not mounted')


# --- each writer next to a racer ---------------------------------------------------------------

def _fsck(node):
    _offline(node)
    return node.run_file('ocfs2-fsck', STOREID), f'{STATE}/ocfs2-fsck-{STOREID}.result'


def _trim(node):
    stub(node.bin, 'date', 'echo 1764547200\n')
    return node.run_file('ocfs2-trim'), f'{STATE}/ocfs2-trim/{STOREID}.state'


def _gate(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    return node.run_file('ocfs2-gate', wait=2), f'{STATE}/ocfs2-ha-maint'


WRITERS = {'fsck': _fsck, 'trim': _trim, 'gate': _gate}


@pytest.mark.parametrize('writer', sorted(WRITERS))
def test_on_a_node_with_the_package_a_racer_in_its_directory_gets_nowhere(node, tmp_path, writer):
    old = package_layout(node)
    # and the trim's directory in it, which the service user can make and own as well
    trim = os.path.join(old, 'ocfs2-trim')
    os.mkdir(trim)
    v = victim(tmp_path / 'victim')
    with Racer(old, v) as racer, Racer(trim, v) as racer_trim:
        out, written = WRITERS[writer](node)
    assert untouched(v), 'root wrote through the link the service user put in its directory'
    assert racer.swapped == racer_trim.swapped == [] and os.listdir(old) == ['ocfs2-trim'] and os.listdir(trim) == []
    assert os.path.isfile(node.path(written)) and not os.path.islink(node.path(written)), out.stdout
    assert oct(os.stat(node.path(written)).st_mode & 0o777) == '0o644'


@pytest.mark.parametrize('writer', sorted(WRITERS))
def test_a_state_directory_another_user_can_change_gets_nothing_written(node, tmp_path, writer):
    d = node.path(STATE)
    dirs(os.path.join(d, 'ocfs2-trim'))
    os.chmod(d, 0o777)
    v = victim(tmp_path / 'victim')
    with Racer(os.path.join(d, 'ocfs2-trim') if writer == 'trim' else d, v):
        out, written = WRITERS[writer](node)
    assert untouched(v), 'root wrote through a link in a directory another user can change'
    assert not os.path.lexists(node.path(written))
    assert 'can be changed by another user than root' in out.stdout, out.stdout
    if writer == 'gate':
        # no maintenance without the marker that lifts it again
        assert node.called('ha-manager') == [] and out.returncode == 1


def _hbwatch(node):
    out = subprocess.run([os.path.join(node.real, 'bash'), os.path.join(PKG, 'ocfs2-hbwatch'), '1'],
                         capture_output=True, text=True, env=node.env(), timeout=60)
    return out, 'run/pegaprox-ocfs2/hbwatch'


def _san_note(node):
    with open(os.path.join(node.state, 'sessions'), 'w') as fh:
        fh.write(f'tcp: [1] {PORTALS[0]}:3260,1 {TARGET} (non-flash)\ntcp: [2] {PORTALS[1]}:3260,1 {TARGET} (non-flash)\n')
    node.f('proc/uptime', '4711.25 9100.00\n')
    return node.run_file('ocfs2-san', wait=6), 'run/pegaprox/ocfs2-san.pair'


def _units_keep(node):
    node.set_unit('o2cb.service', 'enabled', 'inactive')
    node.set_unit('ocfs2.service', 'masked', 'inactive')
    call = T.units(['units-keep'])
    out = node.run_text(T.script('units'), data=call.data, timeout=120)
    res = T.parse(call, out.returncode, out.stdout, out.stderr)
    out.stdout += f"\n{res.get('error')}"
    return out, f'{STATE}/ocfs2-units-before'


# each writer, the directory above its state directory, and what the refusal says
ABOVE = {'fsck': (_fsck, 'var/lib'), 'trim': (_trim, 'var/lib'), 'gate': (_gate, 'var/lib'),
         'hbwatch': (_hbwatch, 'run'), 'san-note': (_san_note, 'run'), 'steps-note': (_units_keep, 'var/lib')}


@pytest.mark.parametrize('writer', sorted(ABOVE))
def test_no_writer_makes_a_directory_through_a_link_above_its_own(node, tmp_path, writer):
    run, above = ABOVE[writer]
    # what another user who can change the directory above `above` did: moved it away and put
    # a link to it in its place. A writer that runs mkdir -p first makes its state directory
    # out there, empty, before it finds the link
    for rel in ('var/lib/pegaprox-ocfs2', 'run/pegaprox-ocfs2', 'run/pegaprox'):
        if os.path.isdir(node.path(rel)):
            shutil.rmtree(node.path(rel))
    dirs(node.path(above))
    elsewhere = str(tmp_path / 'elsewhere')
    os.rename(node.path(above), elsewhere)
    os.symlink(elsewhere, node.path(above))
    if '/' in above:
        os.chmod(os.path.dirname(node.path(above)), 0o777)
    before = sorted(os.listdir(elsewhere))
    out, written = run(node)
    assert sorted(os.listdir(elsewhere)) == before, (writer, out.stdout[-600:])
    assert not os.path.lexists(node.path(written))
    if writer == 'san-note':
        assert out.returncode == 1 and 'cannot be noted in /run/pegaprox/ocfs2-san.pair' in out.stdout, out.stdout
    else:
        assert 'can be changed by another user than root' in out.stdout, out.stdout
    if writer == 'gate':
        assert node.called('ha-manager') == [] and out.returncode == 1


def test_an_install_with_a_racer_in_a_directory_it_writes_in_changes_nothing(node, tmp_path):
    d = node.path('etc/default')
    dirs(d)
    os.chmod(d, 0o777)
    node.f('etc/default/o2cb', 'O2CB_ENABLED=false\n')
    files = dict(F.bundle_files())
    files[F.O2CB_DEFAULTS] = 'O2CB_ENABLED=true\n'
    v = victim(tmp_path / 'victim')
    before = _tree(node.root)
    with Racer(d, v) as racer:
        out, res = _install(node, files=files)
    assert untouched(v) and racer.swapped == []
    assert out.returncode == 3 and res['status'] == 'refused', out.stdout
    assert res['error'] == 'refused: /etc/default or a directory above it can be changed by another user than root'
    # nothing at all: no script, no state directory, no original kept
    assert _tree(node.root) == before and not os.path.exists(node.path(STATE))
    # fstab and a removal the same
    os.chmod(d, 0o755)
    os.chmod(node.path('etc'), 0o777)
    before = _tree(node.root)
    for kw, where in (({'fstab_remove': [STOREID]}, '/etc'),
                      ({'removals': ['/etc/pegaprox/ocfs2/domain.conf']}, '/etc/pegaprox/ocfs2')):
        out, res = _install(node, **kw)
        assert out.returncode == 3 and res['error'] == f'refused: {where} or a directory above it can be changed ' \
                                                       f'by another user than root', out.stdout
    assert _tree(node.root) == before


def test_a_marker_in_a_state_directory_another_user_can_change_lifts_nothing(node):
    # every datastore is mounted, and an admin set the maintenance; that user's marker would
    # have the gate lift it
    node.f('etc/pve/ha/manager_status', node.read('etc/pve/ha/manager_status').replace(
        '"node1":"online"', '"node1":"maintenance"'))
    node.f(f'{STATE}/ocfs2-ha-maint', '1764547200\n')
    os.chmod(node.path(STATE), 0o777)
    out = node.run_file('ocfs2-gate', wait=2)
    assert out.returncode == 0 and node.called('ha-manager') == [], out.stdout
    assert '"node1":"maintenance"' in node.read('etc/pve/ha/manager_status')


# --- a whole round on a node that runs the package --------------------------------------------

def test_on_a_node_with_the_package_install_trim_gate_fsck_and_teardown_all_work(node, tmp_path):
    old = package_layout(node)
    v = victim(tmp_path / 'victim')
    stub(node.bin, 'date', 'echo 1764547200\n')
    with Racer(old, v) as racer:
        files = F.bundle_files()
        out, res = _install(node, files=files)
        assert res['ok'], out.stdout + out.stderr
        assert sorted(node.read(f'{STATE}/ocfs2-installed').split()) == sorted(files)
        assert oct(os.stat(node.path(STATE)).st_mode & 0o777) == '0o755'

        out = node.run_file('ocfs2-trim')
        assert out.returncode == 0 and node.read(f'{STATE}/ocfs2-trim/{STOREID}.state').startswith('FORMAT=1\n')
        # the next night reads the state it left
        node.rec('hostname', 'echo node2\n')
        out = node.run_file('ocfs2-trim')
        assert f'{STOREID}: done-elsewhere' in out.stdout and 'LAST_BY=node1' in node.read(
            f'{STATE}/ocfs2-trim/{STOREID}.state'), out.stdout
        node.rec('hostname', 'echo node1\n')

        node.set_mounts([('/etc/pve', 'fuse')])
        out = node.run_file('ocfs2-gate', wait=2)
        assert out.returncode == 1 and os.path.isfile(node.path(f'{STATE}/ocfs2-ha-maint')), out.stdout
        res = _step(node, T.units(['ha-maint-release']))
        assert res['ok'] and res['actions'][0]['detail'] == 'lifted', res
        assert node.called('ha-manager')[-1] == 'crm-command node-maintenance disable node1'

        _offline(node)
        out = node.run_file('ocfs2-fsck', STOREID)
        assert out.returncode == 0, out.stdout
        res = _step(node, T.fsck('status', STOREID, offline_id=OID))
        assert res['ok'] and res['ours'] and res['result']['STATE'] == 'done', res

        res = _step(node, T.units(['state-discard']))
        assert res['ok'] and res['actions'][0]['detail'] == '2 removed', res
        # the drop-ins the node had before are put back, the rest goes
        out, res = _install(node, removals=sorted(files))
        assert res['ok'] and {e['result'] for e in res['entries']} == {'removed', 'restored'}, out.stdout
    assert untouched(v) and racer.swapped == [] and os.listdir(old) == []
    assert os.listdir(node.path(STATE)) == []


# --- the state directory ------------------------------------------------------------------------

def _domain_conf(node):
    return _install(node, files={F.DOMAIN_CONF: F.HEADER + '\nFORMAT=1\n'})


def test_the_state_directory_is_made_0755_and_one_whose_mode_alone_is_off_set_right(node):
    out, res = _domain_conf(node)
    assert res['ok'] and oct(os.stat(node.path(STATE)).st_mode & 0o7777) == '0o755', out.stdout
    os.chmod(node.path(STATE), 0o700)
    out, res = _install(node, files={F.DOMAIN_CONF: F.HEADER + '\nFORMAT=2\n'})
    assert res['ok'] and oct(os.stat(node.path(STATE)).st_mode & 0o7777) == '0o755', out.stdout
    assert node.read(f'{STATE}/ocfs2-installed') == F.DOMAIN_CONF + '\n'


@pytest.mark.parametrize('how', ['link', 'file', 'other-owner', 'group-write'])
def test_a_state_directory_it_cannot_take_stops_the_run_before_anything(node, tmp_path, how):
    d = node.path(STATE)
    if how == 'link':
        (tmp_path / 'elsewhere').mkdir()
        os.symlink(str(tmp_path / 'elsewhere'), d)
        why = '/var/lib/pegaprox-ocfs2 is a symbolic link'
    elif how == 'file':
        node.f(STATE, 'x\n')
        why = '/var/lib/pegaprox-ocfs2 is not a directory'
    elif how == 'other-owner':
        dirs(d)
        os.chmod(d, 0o755)
        owned_by(node, STATE, PACKAGE_UID)
        why = f'/var/lib/pegaprox-ocfs2 belongs to user {PACKAGE_UID} with mode 755'
    else:
        dirs(d)
        os.chmod(d, 0o775)
        why = f'/var/lib/pegaprox-ocfs2 belongs to user {os.getuid()} with mode 775'
    before = _tree(node.root)
    out, res = _domain_conf(node)
    assert out.returncode == 3 and res['status'] == 'refused' and res['error'].startswith(f'refused: {why}'), out.stdout
    assert _tree(node.root) == before
    if how == 'link':
        assert os.listdir(tmp_path / 'elsewhere') == []


# --- what an older bundle left in /var/lib/pegaprox -------------------------------------------

OLD_FILES = {'ocfs2-installed': '/etc/pegaprox/ocfs2/domain.conf\n', 'ocfs2-units-before':
             'o2cb.service=enabled\nocfs2.service=unmasked\n', 'ocfs2-sysctl-before': 'panic_on_oops=0\npanic=0\n',
             'ocfs2-ha-maint': '1764547200\n', 'ocfs2-san-added': 'wwid 36001405aa\n',
             f'ocfs2-fsck-{STOREID}.result': 'FORMAT=1\nSTATE=done\n', f'ocfs2-trim/{STOREID}.state': 'FORMAT=1\n'}


def _older_bundle(node):
    for rel, text in OLD_FILES.items():
        node.f(f'{OLD}/{rel}', text)
        os.chmod(node.path(f'{OLD}/{rel}'), 0o600)
    # a domain.conf only the old list says PegaProx wrote: no header
    node.f('etc/pegaprox/ocfs2/domain.conf', 'FORMAT=1\n')


def test_the_first_install_moves_what_an_older_bundle_kept_once(node):
    _older_bundle(node)
    out, res = _install(node, files={'/etc/pegaprox/ocfs2/reclaim': F.HEADER + '\n'})
    assert res['ok'], out.stdout + out.stderr
    for rel, text in OLD_FILES.items():
        want = text + '/etc/pegaprox/ocfs2/reclaim\n' if rel == 'ocfs2-installed' else text
        assert node.read(f'{STATE}/{rel}') == want, rel
        assert f'moved /{OLD}/{rel} to /{STATE}/{rel}' in out.stderr
    assert os.listdir(node.path(OLD)) == []
    # the list came along: the file only it names is PegaProx's to take back
    out, res = _install(node, removals=['/etc/pegaprox/ocfs2/domain.conf'])
    assert res['ok'] and res['entries'][0]['result'] == 'removed', out.stdout
    # once: a second run finds nothing to move
    out, res = _install(node, files={'/etc/pegaprox/ocfs2/reclaim': F.HEADER + '\n'})
    assert res['ok'] and 'moved' not in out.stderr


LEFT_NOTE = (f'/{OLD} can be changed by another user than root, who can rename the files in it: what an older '
             'node bundle kept there stays and is not read, and an HA maintenance, unit states or panic settings '
             'noted in it are not set back. Look at it, then remove it: ')


def test_on_a_node_with_the_package_only_the_list_moves_over(node):
    _older_bundle(node)
    package_layout(node)
    out, res = _install(node, files={'/etc/pegaprox/ocfs2/reclaim': F.HEADER + '\n'})
    assert res['ok'], out.stdout + out.stderr
    assert os.listdir(node.path(STATE)) == ['ocfs2-installed']
    assert node.read(f'{STATE}/ocfs2-installed') == '/etc/pegaprox/ocfs2/domain.conf\n/etc/pegaprox/ocfs2/reclaim\n'
    assert f'moved /{OLD}/ocfs2-installed to /{STATE}/ocfs2-installed' in out.stderr
    left = sorted(r for r in OLD_FILES if r != 'ocfs2-installed')
    for rel in left:
        assert node.read(f'{OLD}/{rel}') == OLD_FILES[rel], rel
    note = LEFT_NOTE + f'ocfs2-units-before ocfs2-sysctl-before ocfs2-ha-maint ocfs2-san-added ' \
                       f'ocfs2-fsck-{STOREID}.result ocfs2-trim'
    assert f'pegaprox-ocfs2-install: {note}\n' in out.stderr
    assert res['notes'] == [f'moved /{OLD}/ocfs2-installed to /{STATE}/ocfs2-installed', note]
    # every later install says it again, and moves nothing
    out, res = _install(node, files={'/etc/pegaprox/ocfs2/reclaim': F.HEADER + '\nX=1\n'})
    assert res['ok'] and res['notes'] == [note], out.stderr
    assert os.listdir(node.path(STATE)) == ['ocfs2-installed']


def _admin_maintenance(node):
    """an HA maintenance an admin set, with every datastore mounted: the gate would lift it
    for a marker it takes as its own"""
    node.f('etc/pve/ha/manager_status', node.read('etc/pve/ha/manager_status').replace(
        '"node1":"online"', '"node1":"maintenance"'))
    node.set_mounts([('/etc/pve', 'fuse'), (MP, 'ocfs2', node.devnum(DATA))])


def _nothing_lifted(node):
    out = node.run_file('ocfs2-gate', wait=2)
    res = _step(node, T.units(['ha-maint-release']))
    assert node.called('ha-manager') == [], 'the maintenance an admin set was lifted: ' + out.stdout[-400:]
    assert res['ok'] and res['actions'][0]['detail'] == 'no marker', res
    assert '"node1":"maintenance"' in node.read('etc/pve/ha/manager_status')


def test_a_file_the_service_user_renamed_into_the_marker_never_counts_as_one(node):
    # bundle 12 on a node with the package: the service user renames root's note of the
    # iSCSI records, which nothing reads, to the name of the HA marker
    node.f(f'{OLD}/ocfs2-installed', '/etc/pegaprox/ocfs2/reclaim\n')
    node.f(f'{OLD}/ocfs2-san-added', 'record iqn.2005-10.org.example:t@10.0.0.1:3260\n')
    for name in ('ocfs2-installed', 'ocfs2-san-added'):
        os.chmod(node.path(f'{OLD}/{name}'), 0o644)
    package_layout(node)
    os.rename(node.path(f'{OLD}/ocfs2-san-added'), node.path(f'{OLD}/ocfs2-ha-maint'))
    out, res = _install(node, files={'/etc/pegaprox/ocfs2/reclaim': F.HEADER + '\n'})
    assert res['ok'], out.stdout + out.stderr
    assert not os.path.lexists(node.path(f'{STATE}/ocfs2-ha-maint')), out.stderr
    assert res['notes'][-1] == LEFT_NOTE + 'ocfs2-ha-maint'
    _admin_maintenance(node)
    _nothing_lifted(node)


def test_a_file_left_for_a_name_taken_is_never_moved_by_a_later_install(node):
    # the old note stayed as the new place had one; weeks later the service user renames it,
    # and the next job that writes a node file runs the installer again
    node.f(f'{STATE}/ocfs2-san-added', 'record new\n')
    node.f(f'{OLD}/ocfs2-san-added', 'record old\n')
    for rel in (f'{STATE}/ocfs2-san-added', f'{OLD}/ocfs2-san-added'):
        os.chmod(node.path(rel), 0o644)
    package_layout(node)
    out, res = _install(node, files={'/etc/pegaprox/ocfs2/reclaim': F.HEADER + '\n'})
    assert res['ok'], out.stdout + out.stderr
    os.rename(node.path(f'{OLD}/ocfs2-san-added'), node.path(f'{OLD}/ocfs2-ha-maint'))
    out, res = _install(node, files={'/etc/pegaprox/ocfs2/reclaim': F.HEADER + '\nX=1\n'})
    assert res['ok'], out.stdout + out.stderr
    assert not os.path.lexists(node.path(f'{STATE}/ocfs2-ha-maint')) and res['notes'] == [LEFT_NOTE + 'ocfs2-ha-maint']
    _admin_maintenance(node)
    _nothing_lifted(node)


@pytest.mark.parametrize('text', ['record iqn.2005-10.org.example:t@10.0.0.1:3260\n',
                                  '/etc/pegaprox/ocfs2/domain.conf\n/etc/passwd\n',
                                  '/etc/pegaprox/ocfs2/../../shadow.conf\n', ''],
                         ids=['a-note-renamed', 'a-path-it-never-writes', 'a-path-out-of-its-directory', 'empty'])
def test_a_list_in_a_directory_another_user_can_change_moves_only_with_its_own_paths(node, text):
    node.f(f'{OLD}/ocfs2-installed', text)
    os.chmod(node.path(f'{OLD}/ocfs2-installed'), 0o644)
    package_layout(node)
    out, res = _install(node, files={'/etc/pegaprox/ocfs2/reclaim': F.HEADER + '\n'})
    assert res['ok'], out.stdout + out.stderr
    assert node.read(f'{OLD}/ocfs2-installed') == text
    assert node.read(f'{STATE}/ocfs2-installed') == '/etc/pegaprox/ocfs2/reclaim\n'
    assert res['notes'] == [f'/{OLD}/ocfs2-installed stays where it is: another user than root can change /{OLD}, '
                            'and a line of it is no path this installer writes']


class _Log:
    def __init__(self):
        self.lines = []

    def log(self, step, state, message=''):
        self.lines.append((step, state, message))


def test_the_job_log_shows_each_note_once_with_its_nodes():
    run = _Log()
    note = LEFT_NOTE + 'ocfs2-ha-maint'
    ok = {'ok': True, 'notes': [note]}
    FL._install_said(run, 'files', {'node2': ok, 'node1': ok, 'node3': {'ok': True, 'notes': []}})
    assert run.lines == [('files', 'ok', f'node1, node2: {note}')]
    # also from a node where the install failed; _require, which reads the answer after the
    # install logged it, says it no second time
    run = _Log()
    res = {'node1': ok, 'node2': {'ok': False, 'error': 'refused: x', 'notes': [note]}}
    FL._install_said(run, 'files', res)
    with pytest.raises(nodejobs.StepFailed):
        FL._require(run, 'files', res, 'w')
    assert run.lines == [('files', 'ok', f'node1, node2: {note}')]
    # every path that installs: tests/test_ocfs2_every_install_puts_the_installer_note_in_the_job_log.py
    # what parse_install takes from stderr: the installer's lines only, each once
    err = f'pegaprox-ocfs2-install: {note}\nsomething else\npegaprox-ocfs2-install: {note}\n'
    got = F.parse_install(0, '~~pp-ocfs2-install 1\n~~end pp-ocfs2-install ok 0\n', err, [])
    assert got['ok'] and got['notes'] == [note]


def test_what_is_no_regular_file_of_root_alone_stays_where_it_is(node, tmp_path):
    v = victim(tmp_path / 'victim')
    dirs(node.path(OLD))
    os.symlink(v, node.path(f'{OLD}/ocfs2-units-before'))
    node.f(f'{OLD}/ocfs2-sysctl-before', 'panic_on_oops=0\npanic=0\n')
    os.chmod(node.path(f'{OLD}/ocfs2-sysctl-before'), 0o666)
    node.f(f'{OLD}/ocfs2-ha-maint', '1764547200\n')
    os.link(node.path(f'{OLD}/ocfs2-ha-maint'), node.path('etc/ha-maint-elsewhere'))
    node.f(f'{OLD}/ocfs2-san-added', 'wwid old\n')
    node.f(f'{STATE}/ocfs2-san-added', 'wwid new\n')
    out, res = _install(node, files={'/etc/pegaprox/ocfs2/reclaim': F.HEADER + '\n'})
    assert res['ok'], out.stdout + out.stderr
    assert sorted(os.listdir(node.path(OLD))) == ['ocfs2-ha-maint', 'ocfs2-san-added', 'ocfs2-sysctl-before',
                                                  'ocfs2-units-before']
    assert os.path.islink(node.path(f'{OLD}/ocfs2-units-before')) and untouched(v)
    assert node.read(f'{STATE}/ocfs2-san-added') == 'wwid new\n'
    assert sorted(os.listdir(node.path(STATE))) == ['ocfs2-installed', 'ocfs2-san-added']
    assert f'/{OLD}/ocfs2-san-added stays, /{STATE}/ocfs2-san-added is there already' in out.stderr
    for name in ('ocfs2-units-before', 'ocfs2-sysctl-before', 'ocfs2-ha-maint'):
        assert f"/{OLD}/{name} stays where it is: it is no regular file of root's alone" in out.stderr, name


@pytest.mark.parametrize('layout', ['root', 'package'])
def test_mode_check_reads_the_old_list_only_while_root_alone_can_change_its_directory(node, layout):
    node.f(f'{OLD}/ocfs2-installed', '/etc/pegaprox/ocfs2/domain.conf\n')
    node.f('etc/pegaprox/ocfs2/domain.conf', 'FORMAT=1\n')
    if layout == 'package':
        package_layout(node)
    before = _tree(node.root)
    out, res = _install(node, releases=['/etc/pegaprox/ocfs2/domain.conf'], check=True)
    assert res['ok'], out.stdout
    assert res['entries'][0]['result'] == ('present' if layout == 'root' else 'foreign')
    assert _tree(node.root) == before
