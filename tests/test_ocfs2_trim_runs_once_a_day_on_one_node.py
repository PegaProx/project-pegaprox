"""ocfs2-trim (packaging/ocfs2/ocfs2-trim, from pegaprox-ocfs2-trim.timer on every domain node)
through a real bash with stub commands:

  * fstrim of a shared volume trims it for every node, so one node a night is enough: the one
    holding the cluster-wide flock trims, the others find it busy or find its stamp of the
    last 20 hours and are done
  * the stamp goes onto the volume whole (written next to it, then renamed); the file next to
    it is one mktemp made, so a link someone put on the volume under a name the run would use
    is never written through, and a lock file that is a link stops the datastore's run
  * fstrim goes in parts of 8 GiB (at most 1024 of them); the next part waits as long as the
    last one took, and a part slower than SLOW_PART ends the run as slow. A night begins right
    after the last part the night before trimmed (.pegaprox-trim.next on the volume); without
    that note, or with one of another number of parts, the UTC day picks the first part. The
    journal line and the state name the parts
  * a datastore switched off in /etc/pegaprox/ocfs2/reclaim, one not mounted or not on its
    map, one mounted read-only, one whose map takes no discard and one that hangs are left
    alone, each with its reason; without the reclaim file every datastore is on
  * /var/lib/pegaprox-ocfs2/ocfs2-trim/<storeid>.state says what came of it, in keys of its own;
    a .conf it cannot read fails that datastore only, a reclaim file it cannot read stops
    the run before anything is trimmed

MK Dec 2026
"""
import fcntl
import os
import re
import subprocess
import time

import pytest

from _ocfs2_node import DATA, dirs, dm_of, stub
from _ocfs2_scripts import PKG, STOREID, ScriptNode, store_conf_v2

MP = f'/mnt/pve/{STOREID}'
GIB8 = 8 * 1024 ** 3
# the sandbox volume has 10 GiB: two parts, and on day NOW // 86400 (odd) the second comes first
PARTS = [f'-v -o {GIB8} -l {GIB8} -- {MP}', f'-v -o 0 -l {GIB8} -- {MP}']
TWO = str(2 * 1073741824)
NOW = 1764547200
STAMP = f'mnt/pve/{STOREID}/.pegaprox-trim.last'
NEXT = f'mnt/pve/{STOREID}/.pegaprox-trim.next'
STATE_KEYS = ['FORMAT', 'STOREID', 'AT', 'RESULT', 'LAST_AT', 'LAST_BY', 'LAST_BYTES', 'PARTS', 'FIRST', 'DONE',
              'ERROR']


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    real_mv = os.path.join(n.real, 'mv')
    n.rec('mv', f'exec "{real_mv}" "$@"\n')
    # the run reads the clock once; the stamp ages are counted against this second
    stub(n.bin, 'date', f'echo {NOW}\n')
    return n


def _trim(node, host='node1'):
    node.rec('hostname', f'echo {host}\n')
    return node.run_file('ocfs2-trim')


def _state(node, sid=STOREID):
    with open(node.path(f'var/lib/pegaprox-ocfs2/ocfs2-trim/{sid}.state')) as fh:
        lines = fh.read().splitlines()
    assert [ln.split('=', 1)[0] for ln in lines] == STATE_KEYS, lines
    return dict(ln.split('=', 1) for ln in lines)


def _stamp(node, at, by='node2', nbytes=5):
    node.f(STAMP, f'FORMAT=1\nAT={at}\nNODE={by}\nBYTES={nbytes}\n')


def test_the_first_node_trims_and_leaves_its_stamp(node):
    out = _trim(node)
    assert out.returncode == 0 and f'{STOREID}: trimmed, 2 of 2 part(s) of 8 GiB from part 2' in out.stdout, out.stdout
    assert node.called('fstrim') == PARTS
    s = _state(node)
    assert s['RESULT'] == 'trimmed' and s['LAST_BY'] == 'node1' and s['LAST_BYTES'] == TWO
    assert s['FORMAT'] == '1' and s['STOREID'] == STOREID and s['ERROR'] == '' and s['AT'] == str(NOW)
    assert (s['PARTS'], s['FIRST'], s['DONE']) == ('2', '2', '2')
    assert node.read(STAMP) == f'FORMAT=1\nAT={s["AT"]}\nNODE=node1\nBYTES={TWO}\n'
    # a whole pass: the next night begins where this one did
    assert node.read(NEXT) == 'FORMAT=1\nNEXT=1\nPARTS=2\n'
    # written next to their place, then renamed over it: a node reading one sees all of it or the old one
    moves = [m.split(' ') for m in node.called('mv') if '.pegaprox-trim.' in m]
    assert [m[:3] + m[4:] for m in moves] == [['-f', '-T', '--', node.path(NEXT)], ['-f', '-T', '--', node.path(STAMP)]]
    assert all(re.fullmatch(re.escape(m[4]) + r'\.[A-Za-z0-9]{6}', m[3]) for m in moves), moves
    assert sorted(os.listdir(node.path(f'mnt/pve/{STOREID}'))) == ['.pegaprox-trim.last', '.pegaprox-trim.lock',
                                                                  '.pegaprox-trim.next']


def test_a_link_on_the_volume_is_never_written_through(node):
    # whoever writes the LUN outside the cluster can leave links under the names a run used to
    # write first; the run as root must not write what they point at
    keep = {name: node.path(f'etc/keep-{name}') for name in ('last', 'next')}
    for name, target in keep.items():
        node.f(f'etc/keep-{name}', 'keep\n')
        os.makedirs(node.path(f'mnt/pve/{STOREID}'), exist_ok=True)
        os.symlink(target, node.path(f'mnt/pve/{STOREID}/.pegaprox-trim.{name}.node1'))
    os.symlink(keep['last'], node.path(STAMP))
    out = _trim(node)
    assert out.returncode == 0 and _state(node)['RESULT'] == 'trimmed', out.stdout
    assert all(open(t).read() == 'keep\n' for t in keep.values())
    # the stamp the link stood for is a file of its own now
    assert not os.path.islink(node.path(STAMP)) and node.read(STAMP).startswith('FORMAT=1\nAT=')
    assert node.read(NEXT) == 'FORMAT=1\nNEXT=1\nPARTS=2\n'


def test_a_lock_file_that_is_a_link_stops_that_datastore(node):
    os.makedirs(node.path(f'mnt/pve/{STOREID}'), exist_ok=True)
    os.makedirs(node.path('etc/cron.d'), exist_ok=True)
    os.symlink(node.path('etc/cron.d/planted'), node.path(f'mnt/pve/{STOREID}/.pegaprox-trim.lock'))
    out = _trim(node)
    s = _state(node)
    assert out.returncode == 1 and s['RESULT'] == 'failed' and 'is no regular file' in s['ERROR'], out.stdout
    # nothing was made where the link points, and nothing was trimmed
    assert not os.path.lexists(node.path('etc/cron.d/planted')) and node.called('fstrim') == []


def test_a_node_after_it_finds_the_stamp_and_trims_nothing(node):
    assert _trim(node).returncode == 0
    out = _trim(node, 'node2')
    assert out.returncode == 0 and f'{STOREID}: done-elsewhere\n' in out.stdout
    assert node.called('fstrim') == PARTS
    s = _state(node)
    assert s['RESULT'] == 'done-elsewhere' and s['LAST_BY'] == 'node1' and s['LAST_BYTES'] == TWO
    # this node trimmed nothing
    assert (s['PARTS'], s['FIRST'], s['DONE']) == ('', '', '')


@pytest.mark.parametrize('age, trims', [(3600, False), (71999, False), (72000, True), (86400 * 3, True),
                                        (-3600, False), (-3601, True)])
def test_a_stamp_counts_for_twenty_hours(node, age, trims):
    # a little ahead is another node's clock, a day ahead is no stamp
    _stamp(node, NOW - age)
    out = _trim(node)
    assert out.returncode == 0, out.stdout
    assert (node.called('fstrim') != []) == trims
    assert _state(node)['RESULT'] == ('trimmed' if trims else 'done-elsewhere')


def test_a_stamp_it_cannot_read_is_no_stamp(node):
    node.f(STAMP, 'AT=1\nrm -rf /\n')
    assert _trim(node).returncode == 0 and _state(node)['RESULT'] == 'trimmed'


def test_while_another_node_holds_the_lock_it_is_busy(node):
    os.makedirs(node.path(f'mnt/pve/{STOREID}'), exist_ok=True)
    with open(node.path(f'mnt/pve/{STOREID}/.pegaprox-trim.lock'), 'a') as fh:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        out = _trim(node)
    assert out.returncode == 0 and f'{STOREID}: busy' in out.stdout, out.stdout
    assert node.called('fstrim') == [] and _state(node)['RESULT'] == 'busy'


@pytest.mark.parametrize('setup, result', [
    (lambda n: n.f('etc/pegaprox/ocfs2/reclaim', f'FORMAT=1\nOFF=other,{STOREID}\n'), 'off'),
    (lambda n: n.set_mounts([('/etc/pve', 'fuse')]), 'not-mounted'),
    (lambda n: n.set_mounts([(MP, 'ocfs2', '252:99')]), 'not-mounted'),
    (lambda n: n.set_mounts([(MP, 'ext4', n.devnum(DATA))]), 'not-mounted'),
    (lambda n: n.set_mounts([(MP, 'ocfs2', n.devnum(DATA), 'ro,noatime,heartbeat=global')]), 'read-only'),
    (lambda n: n.f(f'sys/block/{dm_of(1, DATA)}/queue/discard_max_bytes', '0\n'), 'unsupported'),
])
def test_what_is_off_absent_read_only_or_takes_no_discard_is_left_alone(node, setup, result):
    setup(node)
    out = _trim(node)
    assert out.returncode == 0 and f'{STOREID}: {result}' in out.stdout, out.stdout
    assert node.called('fstrim') == [] and _state(node)['RESULT'] == result


def test_an_empty_reclaim_list_or_none_at_all_means_every_datastore(node):
    node.f('etc/pegaprox/ocfs2/reclaim', 'FORMAT=1\nOFF=\n')
    assert _trim(node).returncode == 0 and _state(node)['RESULT'] == 'trimmed'
    os.unlink(node.path('etc/pegaprox/ocfs2/reclaim'))
    os.unlink(node.path(STAMP))
    assert _trim(node).returncode == 0 and _state(node)['RESULT'] == 'trimmed'


@pytest.mark.parametrize('text', ['FORMAT=2\nOFF=\n', f'FORMAT=1\nOFF={STOREID}\nALL=1\n', 'FORMAT=1\nOFF=a b\n', ''])
def test_a_reclaim_list_it_cannot_read_stops_the_run(node, text):
    node.f('etc/pegaprox/ocfs2/reclaim', text)
    out = _trim(node)
    assert out.returncode == 1 and 'nothing is trimmed' in out.stdout
    assert node.called('fstrim') == [] and not os.path.exists(node.path('var/lib/pegaprox-ocfs2/ocfs2-trim'))


def test_a_mount_that_hangs_is_given_up_on(node, tmp_path):
    # statfs of a hung OCFS2 never returns; the fixture's stat answers everything else
    os.rename(os.path.join(node.bin, 'stat'), os.path.join(node.bin, 'stat.inner'))
    stub(node.bin, 'stat', f'case "$*" in *"-f "*) sleep 15 ;; esac\nexec "{node.bin}/stat.inner" "$@"\n')
    node.rec('hostname', 'echo node1\n')
    t = time.time()
    # what hangs keeps the pipes of a captured run open: wait for the script, not for them
    with open(tmp_path / 'out', 'w') as out, open(tmp_path / 'err', 'w') as err:
        rc = subprocess.run([os.path.join(node.real, 'bash'), os.path.join(PKG, 'ocfs2-trim')], stdout=out, stderr=err,
                            env=node.env(), timeout=60).returncode
    assert time.time() - t < 14
    said = (tmp_path / 'out').read_text()
    assert rc == 1 and f'{STOREID}: hanging' in said, said
    s = _state(node)
    assert s['RESULT'] == 'failed' and s['ERROR'] == 'hanging' and node.called('fstrim') == []


def test_a_failing_fstrim_is_named_and_the_last_trim_kept(node):
    assert _trim(node).returncode == 0
    last = _state(node)
    os.unlink(node.path(STAMP))
    node.flag('fstrim-fail')
    out = _trim(node)
    assert out.returncode == 1, out.stdout
    s = _state(node)
    assert s['RESULT'] == 'failed' and s['ERROR'] == f'fstrim: {MP}: the discard operation is not supported'
    assert (s['LAST_AT'], s['LAST_BY'], s['LAST_BYTES']) == (last['LAST_AT'], 'node1', TWO)


def test_a_conf_it_cannot_read_fails_that_datastore_only(node):
    node.f('etc/pegaprox/ocfs2/second.conf', store_conf_v2('second', offline=None, oid=None, since=None, mode=None,
                                                           node=None, remount=None, reenable=None) + 'EVIL=1\n')
    out = _trim(node)
    # one of two failed: the run did not
    assert out.returncode == 0, out.stdout
    assert _state(node, 'second')['RESULT'] == 'failed' and 'has the key EVIL' in _state(node, 'second')['ERROR']
    assert _state(node)['RESULT'] == 'trimmed'


def test_the_state_keeps_the_last_trim_while_the_datastore_is_away(node):
    assert _trim(node).returncode == 0
    node.set_mounts([('/etc/pve', 'fuse')])
    assert _trim(node).returncode == 0
    s = _state(node)
    assert s['RESULT'] == 'not-mounted' and s['LAST_BY'] == 'node1' and s['LAST_BYTES'] == TWO


def test_without_a_note_the_day_picks_the_first_part(node):
    stub(node.bin, 'date', f'echo {NOW + 86400}\n')
    assert _trim(node).returncode == 0
    assert node.called('fstrim') == list(reversed(PARTS))


def test_a_night_begins_where_the_note_says(node):
    # the day would pick part 2; the night before stopped after part 2, so part 1 comes first
    node.f(NEXT, 'FORMAT=1\nNEXT=0\nPARTS=2\n')
    out = _trim(node)
    assert out.returncode == 0 and 'from part 1' in out.stdout, out.stdout
    assert node.called('fstrim') == list(reversed(PARTS))
    assert _state(node)['FIRST'] == '1' and node.read(NEXT) == 'FORMAT=1\nNEXT=0\nPARTS=2\n'


@pytest.mark.parametrize('note', [
    'FORMAT=1\nNEXT=0\nPARTS=3\n',           # the volume had another number of parts (grown since)
    'FORMAT=1\nNEXT=2\nPARTS=2\n',           # no such part
    'FORMAT=1\nNEXT=00\nPARTS=2\n',          # no number this script writes
    'FORMAT=1\nPARTS=2\n',                   # no part at all
    'FORMAT=1\nNEXT=0\nPARTS=2\nX=1\n',      # a key it does not know
    'NEXT=0\n',
])
def test_a_note_that_does_not_fit_the_volume_is_left_to_the_day(node, note):
    node.f(NEXT, note)
    out = _trim(node)
    assert out.returncode == 0 and f'{STOREID}: trimmed' in out.stdout, out.stdout + out.stderr
    assert node.called('fstrim') == PARTS
    # and the run notes where the next night begins in its place
    assert node.read(NEXT) == 'FORMAT=1\nNEXT=1\nPARTS=2\n'


def _patched(node, old, new):
    """ocfs2-trim with one constant changed, written next to the node"""
    with open(os.path.join(PKG, 'ocfs2-trim')) as fh:
        text = fh.read()
    assert old in text
    path = os.path.join(node.base, 'ocfs2-trim')
    with open(path, 'w') as fh:
        fh.write(text.replace(old, new))
    node.rec('hostname', 'echo node1\n')
    return subprocess.run([os.path.join(node.real, 'bash'), path], capture_output=True, text=True, env=node.env(),
                          timeout=120)


def test_a_large_volume_has_at_most_parts_max_parts(node):
    # 100 GiB with at most 4 parts (1024 in the shipped script): 4 parts of 25 GiB, not 13 of 8 GiB
    with open(os.path.join(node.state, 'fs-size'), 'w') as fh:
        fh.write(f'{100 * 1024 ** 3 // 4096} 4096\n')
    res = _patched(node, 'PARTS_MAX=1024\n', 'PARTS_MAX=4\n')
    assert res.returncode == 0, res.stdout + res.stderr
    calls = node.called('fstrim')
    assert len(calls) == 4 and all(f' -l {25 * 1024 ** 3} ' in c for c in calls), calls
    # every part once, whichever comes first
    assert sorted(int(c.split(' -o ')[1].split()[0]) for c in calls) == [k * 25 * 1024 ** 3 for k in range(4)]


def test_a_slow_part_ends_the_run_as_slow_and_stamps_the_night(node):
    # a part slower than SLOW_PART (1 s here instead of 10) means an array that takes discards slowly
    with open(os.path.join(node.state, 'fstrim-sleep'), 'w') as fh:
        fh.write('2\n')
    res = _patched(node, 'SLOW_PART=10\n', 'SLOW_PART=1\n')
    assert res.returncode == 0, res.stdout + res.stderr
    assert node.called('fstrim') == PARTS[:1]
    s = _state(node)
    assert s['RESULT'] == 'slow' and s['LAST_BYTES'] == '1073741824'
    assert (s['PARTS'], s['FIRST'], s['DONE']) == ('2', '2', '1')
    assert s['ERROR'].startswith('part 2 of 2 took ') and \
        s['ERROR'].endswith('after 0 other(s) tonight; the next night goes on after it'), s['ERROR']
    assert f'{STOREID}: slow, 1 of 2 part(s) of 8 GiB from part 2' in res.stdout
    # the night counts as done for the other nodes, and the next one goes on with the part after the slow one
    assert 'BYTES=1073741824' in node.read(STAMP)
    assert node.read(NEXT) == 'FORMAT=1\nNEXT=0\nPARTS=2\n'
    # two days on the day alone would begin at part 2 again; the note makes it part 1
    stub(node.bin, 'date', f'echo {NOW + 2 * 86400}\n')
    os.unlink(os.path.join(node.state, 'fstrim-sleep'))
    assert _trim(node).returncode == 0
    assert node.called('fstrim')[1:] == list(reversed(PARTS))


def test_a_pass_the_time_limit_cut_notes_where_the_next_night_begins(node):
    # MK Dec 2026 - parts under SLOW_PART that still add up past TRIM_FOR (4 s here instead of
    # 7200): the pass failed and noted nothing, so the next night began on the part of its UTC day
    # again and the end of a large volume never came round
    with open(os.path.join(node.state, 'fstrim-sleep'), 'w') as fh:
        fh.write('2\n')
    res = _patched(node, 'TRIM_FOR=7200\n', 'TRIM_FOR=4\n')
    assert res.returncode == 1, res.stdout + res.stderr
    assert node.called('fstrim') == PARTS[:1]
    s = _state(node)
    assert s['RESULT'] == 'failed' and s['ERROR'] == 'fstrim did not end within 4s', s
    assert (s['PARTS'], s['FIRST'], s['DONE']) == ('2', '2', '1')
    # the part it trimmed is behind the next night: it begins with the other one
    assert node.read(NEXT) == 'FORMAT=1\nNEXT=0\nPARTS=2\n'
    stub(node.bin, 'date', f'echo {NOW + 2 * 86400}\n')
    os.unlink(os.path.join(node.state, 'fstrim-sleep'))
    assert _trim(node).returncode == 0
    assert node.called('fstrim')[1:] == list(reversed(PARTS))


# --- a pass a slow part ended holds the others back for the rest of that night only ------------
OPEN = f'mnt/pve/{STOREID}/.pegaprox-trim.open'


def _slow_pass(node):
    with open(os.path.join(node.state, 'fstrim-sleep'), 'w') as fh:
        fh.write('2\n')
    res = _patched(node, 'SLOW_PART=10\n', 'SLOW_PART=1\n')
    assert res.returncode == 0 and _state(node)['RESULT'] == 'slow', res.stdout + res.stderr
    os.unlink(os.path.join(node.state, 'fstrim-sleep'))


def test_a_slow_pass_is_named_on_the_volume_and_a_whole_one_takes_the_note_away(node):
    _slow_pass(node)
    assert node.read(OPEN) == f'FORMAT=1\nAT={NOW}\nNODE=node1\nPARTS=2\nFIRST=2\nDONE=1\n'
    stub(node.bin, 'date', f'echo {NOW + 21600}\n')
    assert _trim(node, 'node2').returncode == 0 and _state(node)['RESULT'] == 'trimmed'
    assert not os.path.exists(node.path(OPEN))


@pytest.mark.parametrize('later, trims', [(3600, False), (21599, False), (21600, True), (7 * 3600, True)])
def test_after_a_slow_pass_the_others_wait_out_that_night_only(node, later, trims):
    # the lab: a pass a slow part stopped at 18:33 kept every node from trimming the next night
    _slow_pass(node)
    stub(node.bin, 'date', f'echo {NOW + later}\n')
    out = _trim(node, 'node2')
    assert out.returncode == 0, out.stdout
    s = _state(node)
    if trims:
        # it goes on where the slow one stopped
        assert s['RESULT'] == 'trimmed' and node.called('fstrim')[1:] == list(reversed(PARTS))
    else:
        assert s['RESULT'] == 'done-elsewhere' and node.called('fstrim') == PARTS[:1]
        # the state says how far that pass got, and the journal says it stopped
        assert (s['PARTS'], s['FIRST'], s['DONE'], s['LAST_AT'], s['LAST_BY']) == ('2', '2', '1', str(NOW), 'node1')
        assert f'{STOREID}: done-elsewhere, its pass stopped after 1 of 2 part(s) from part 2' in out.stdout


def test_a_note_of_another_pass_counts_for_nothing(node):
    # left by a pass before the stamp's: the stamp is of a whole pass, which counts for 20 hours
    _stamp(node, NOW - 7 * 3600)
    node.f(OPEN, f'FORMAT=1\nAT={NOW - 86400}\nNODE=node2\nPARTS=2\nFIRST=1\nDONE=1\n')
    assert _trim(node).returncode == 0 and _state(node)['RESULT'] == 'done-elsewhere'
    assert node.called('fstrim') == [] and _state(node)['DONE'] == ''


def test_a_state_directory_another_user_can_change_takes_no_state_and_no_link_is_followed(node, tmp_path):
    # another user who can change the state directory could swap the temporary file of the
    # state for a link: the stand-in mktemp does that the moment the file is made
    victim = tmp_path / 'victim'
    victim.write_text('secret\n')
    victim.chmod(0o600)
    stub(node.bin, 'mktemp', f'''\
        t=$("{node.real}/mktemp" "$@") || exit 1
        rm -f -- "$t"
        ln -s "{victim}" "$t"
        echo "$t"
    ''')
    state = node.path(f'var/lib/pegaprox-ocfs2/ocfs2-trim/{STOREID}.state')
    if os.path.exists(state):
        os.unlink(state)
    dirs(os.path.dirname(state))
    os.chmod(node.path('var/lib/pegaprox-ocfs2'), 0o777)
    out = _trim(node)
    assert victim.read_text() == 'secret\n' and victim.stat().st_mode & 0o777 == 0o600
    assert not os.path.exists(state)
    assert ('/var/lib/pegaprox-ocfs2/ocfs2-trim or a directory above it can be changed by another user than root; '
            f'the state of {STOREID} is not written there') in out.stdout


def _second(node, sid='ocfsdb'):
    # MK Dec 2026 - a second datastore, not mounted on this node: enough to see where it comes
    node.f(f'etc/pegaprox/ocfs2/{sid}.conf', store_conf_v2(sid, offline=None, oid=None, since=None, mode=None,
                                                           node=None, remount=None, reenable=None))


@pytest.mark.parametrize('day, first', [(NOW, 'ocfsdb'), (NOW + 86400, STOREID)])
def test_the_datastores_take_turns_at_going_first(node, day, first):
    # one after the other in a fixed order, the last ones of a night that slow arrays filled
    # never had their turn
    _second(node)
    stub(node.bin, 'date', f'echo {day}\n')
    out = _trim(node)
    assert out.returncode == 0, out.stdout
    said = [ln.split(': ')[1] for ln in out.stdout.splitlines() if ln.split(': ')[1:2]]
    assert said[0] == first and set(said) == {STOREID, 'ocfsdb'}, out.stdout


def test_a_held_datastore_is_not_trimmed(node):
    # PegaProx writes the hold before it unmounts: a trim begun in between kept the volume busy
    node.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2())
    out = _trim(node)
    assert out.returncode == 0 and f'{STOREID}: offline' in out.stdout, out.stdout
    assert node.called('fstrim') == [] and _state(node)['RESULT'] == 'offline'


def test_a_hold_that_comes_during_a_pass_ends_it_before_the_next_part(node):
    held = os.path.join(node.base, 'held.conf')
    with open(held, 'w') as fh:
        fh.write(store_conf_v2())
    node.rec('fstrim', f'''\
        for a; do mp=$a; done
        cp "{held}" "{node.path(f'etc/pegaprox/ocfs2/{STOREID}.conf')}"
        echo "$mp: 1 GiB (1073741824 bytes) trimmed"
    ''')
    out = _trim(node)
    assert out.returncode == 0, out.stdout
    assert node.called('fstrim') == PARTS[:1]
    s = _state(node)
    assert s['RESULT'] == 'offline' and s['DONE'] == '1' and not os.path.exists(node.path(STAMP))


def test_a_note_that_cannot_be_taken_off_fails_no_other_datastore(node):
    # MK Dec 2026 - with set -e a failed removal ended the whole run before this datastore's
    # state and before every datastore after it
    _second(node, 'ocfszz')
    os.makedirs(node.path(f'mnt/pve/{STOREID}/.pegaprox-trim.open/x'))
    stub(node.bin, 'date', f'echo {NOW + 86400}\n')
    out = _trim(node)
    assert out.returncode == 0 and 'could not be taken off' in out.stdout, out.stdout
    assert _state(node)['RESULT'] == 'trimmed' and 'ocfszz: not-mounted' in out.stdout
