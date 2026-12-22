"""The cetrafs status (core/cetrafs.py) for the cetrafs menu: per mount the nodes its module
sees on the volume, read from /proc/fs/cetrafs/<dev>/cluster with the same 5 s guard as its
info, and per node whether proxmox-default-headers is installed.

The cluster file is read only after an info that answered, inside the budget of the info
reads, and the uuid of a node never leaves the node. A line of another shape is left out; an
id said twice, more node lines than the status takes or a read that did not end with 0 leave
the rows of that mount unknown. A caller without cluster.admin keeps the rows, per storage.

MK Dec 2026
"""
import shlex
import shutil
import subprocess
import time

import pytest

from pegaprox.core import cetrafs
from _cetrafs_fakes import KERNEL, SHIP, SID, STORAGE, UUID, answer, facts

UUID0 = '1b2c3d4e-0000-4000-8000-00000000aaaa'
UUID1 = '7d8e9f00-0000-4000-8000-00000000bbbb'
# the cluster file of a lab node, cetrafs 0.11
LAB = [
    f'node 0: state=REGISTERED uuid={UUID0} hb_seq=2 last_seen=1766300000 label=n1 caps=0x1 stale_secs=120 '
    f'departure=none stale=no incarnation=3 (this node)',
    f'node 1: state=REGISTERED uuid={UUID1} hb_seq=9 last_seen=1766300004 label=n2 caps=0x1 stale_secs=120 '
    f'departure=none stale=no incarnation=1',
    'live_grow_ready: yes',
]
NODE_LINES = [ln for ln in LAB if ln.startswith('node ')]
# what the script makes of them
ROWS = ['dm-3 0 state=REGISTERED last_seen=1766300000 label=n1 departure=none stale=no this',
        'dm-3 1 state=REGISTERED last_seen=1766300004 label=n2 departure=none stale=no']
WANT = [{'id': 0, 'label': 'n1', 'state': 'REGISTERED', 'stale': False, 'departure': 'none',
         'last_seen': 1766300000, 'this': True},
        {'id': 1, 'label': 'n2', 'state': 'REGISTERED', 'stale': False, 'departure': 'none',
         'last_seen': 1766300004, 'this': False}]

needs_bash = pytest.mark.skipif(shutil.which('bash') is None, reason='no bash')


def cluster_of(**over):
    return facts(answer(**over))['mounts'][0]['cluster']


# --- the script ------------------------------------------------------------------------------

def _segment():
    """The lines of the status script that read the cluster file of one mount."""
    lines = cetrafs.STATUS_SCRIPT.splitlines()
    a = next(i for i, ln in enumerate(lines) if ln.strip().startswith('case $INFO_RC in '))
    b = next(i for i in range(a, len(lines)) if lines[i].strip().startswith('for l in "${rows[@]}"; do _p cluster'))
    return '\n'.join(lines[a:b + 1])


def _crow():
    lines = cetrafs.STATUS_SCRIPT.splitlines()
    a = lines.index('_crow() {')
    b = next(i for i in range(a, len(lines)) if lines[i] == '}')
    return '\n'.join(lines[a:b + 1])


def _run(tmp_path, grep_body, info_rc='0', before=''):
    """The cluster read of one mount through a real bash, with a grep of our own in place of the
    proc file and a timeout that never kills it."""
    (tmp_path / 'timeout').write_text('#!/bin/bash\nshift 3\nexec "$@"\n')
    (tmp_path / 'grep').write_text('#!/bin/bash\necho "$*" >> "$CALLS"\n' + grep_body)
    for name in ('timeout', 'grep'):
        (tmp_path / name).chmod(0o755)
    calls = tmp_path / 'calls'
    prog = '\n'.join([cetrafs.INFO_FUNCTION, '_p() { echo "$1=$2"; }', _crow(), 't0=$SECONDS; cn=0', before,
                      f'for d in dm-3; do INFO_RC={info_rc}', _segment(), 'done'])
    t0 = time.monotonic()
    r = subprocess.run(['bash', '-c', prog], capture_output=True, text=True, timeout=30,
                       env={'PATH': f'{tmp_path}:/usr/bin:/bin', 'LC_ALL': 'C', 'CALLS': str(calls)})
    return r, (calls.read_text().splitlines() if calls.exists() else []), time.monotonic() - t0


def _cat(lines):
    return 'printf "%s\\n" ' + ' '.join(shlex.quote(ln) for ln in lines) + '\n'


@needs_bash
def test_the_cluster_file_of_a_mount_is_read_to_the_rows_the_status_keeps(tmp_path):
    r, calls, _took = _run(tmp_path, _cat(NODE_LINES))
    assert r.stdout.splitlines() == ['cluster_rc=dm-3 0'] + [f'cluster={x}' for x in ROWS], r.stderr
    # one read, of the cluster file, that stops one line past what the status takes
    assert calls == [f"-m {cetrafs.CLUSTER_ROWS + 1} -E -- ^node [0-9]{{1,4}}:  /proc/fs/cetrafs/dm-3/cluster"]
    assert facts(answer(cluster=ROWS, cluster_rc=['dm-3 0']))['mounts'][0]['cluster'] == WANT


@needs_bash
def test_the_uuid_of_a_node_never_leaves_it(tmp_path):
    r, _calls, _took = _run(tmp_path, _cat(NODE_LINES))
    assert r.stdout.count('cluster=') == 2
    assert UUID0 not in r.stdout and UUID1 not in r.stdout and 'hb_seq' not in r.stdout


@needs_bash
def test_a_word_that_is_no_key_value_is_said_as_bad_and_the_line_is_left_out(tmp_path):
    # a label with a space in it would otherwise read as a shorter label
    r, _calls, _took = _run(tmp_path, _cat(['node 4: state=REGISTERED label=a b departure=none',
                                            'node 5: state=REGISTERED label=* departure=none']))
    out = r.stdout.splitlines()
    assert out == ['cluster_rc=dm-3 0', 'cluster=dm-3 4 state=REGISTERED label=a bad departure=none',
                   'cluster=dm-3 5 state=REGISTERED label=* departure=none'], r.stderr
    assert facts(answer(cluster=[ln.split('=', 1)[1] for ln in out[1:]], cluster_rc=['dm-3 0'])
                 )['mounts'][0]['cluster'] == []


@needs_bash
def test_no_cluster_file_is_read_after_an_info_that_hung(tmp_path):
    for rc in ('hung', '124', '137'):
        r, calls, _took = _run(tmp_path, _cat(LAB), info_rc=rc)
        assert r.stdout == '' and calls == [], (rc, r.stdout)


@needs_bash
def test_past_the_budget_of_the_info_reads_the_cluster_file_is_not_read(tmp_path):
    r, calls, _took = _run(tmp_path, _cat(LAB), before=f't0=$((SECONDS - {cetrafs.INFO_BUDGET}))')
    assert r.stdout.splitlines() == ['cluster_rc=dm-3 late'] and calls == []


@needs_bash
def test_past_the_rows_of_all_mounts_together_a_mount_says_more_and_no_rows(tmp_path):
    r, _calls, _took = _run(tmp_path, _cat(NODE_LINES), before=f'cn={cetrafs.CLUSTER_MAX - 1}')
    assert r.stdout.splitlines() == ['cluster_rc=dm-3 more']
    r, _calls, _took = _run(tmp_path, _cat(NODE_LINES), before=f'cn={cetrafs.CLUSTER_MAX - 2}')
    assert r.stdout.splitlines()[0] == 'cluster_rc=dm-3 0'
    assert cetrafs.CLUSTER_MAX <= cetrafs._MULTI_MAX['cluster']


@needs_bash
def test_a_cluster_read_no_signal_ends_is_left_behind_as_hung(tmp_path):
    pid = tmp_path / 'pid'
    r, _calls, took = _run(tmp_path, f"echo $$ > {pid}\ntrap '' TERM INT HUP\nsleep 15\n")
    try:
        assert r.stdout.splitlines() == ['cluster_rc=dm-3 hung'], r.stderr
        assert took < 12
    finally:
        if pid.exists():
            subprocess.run(['kill', '-9', pid.read_text().strip()], capture_output=True)
    assert cluster_of(cluster=[], cluster_rc=['dm-3 hung']) is None


def test_the_cluster_reads_stay_inside_the_status_deadline():
    # an info and a cluster read per mount may start before the budget ends
    assert cetrafs.INFO_BUDGET + 2 * (cetrafs.INFO_WAIT + 1) < cetrafs.STATUS_TIMEOUT - 30
    s = cetrafs.STATUS_SCRIPT
    assert s.index('_info "$d" info') < s.index('case $INFO_RC in hung|124|137) continue ;; esac') \
        < s.index('_info "$d" cluster')
    assert f'if [ $((SECONDS - t0)) -ge {cetrafs.INFO_BUDGET} ]; then _p cluster_rc "$d late"; continue; fi' in s


def test_the_answer_with_every_cluster_row_stays_far_below_what_a_node_may_answer():
    # a cut answer would make the whole node unreadable
    widest = 'cluster=dm-127 9999 state=' + 'R' * 32 + ' last_seen=' + '9' * 12 + ' label=' + 'l' * 64 + \
             ' departure=' + 'd' * 32 + ' stale=yes this'
    assert len(widest) * cetrafs.CLUSTER_MAX < cetrafs.STATUS_OUT_MAX // 2


# --- the parser ------------------------------------------------------------------------------

def test_a_mount_whose_cluster_file_was_not_read_has_no_rows_but_unknown():
    assert cluster_of() is None
    for rc in ('1', '2', 'late', 'more', 'hung', '-', ''):
        assert cluster_of(cluster=ROWS, cluster_rc=[f'dm-3 {rc}']) is None, rc
    assert cluster_of(cluster=ROWS, cluster_rc=[]) is None


def test_a_line_of_another_shape_is_left_out_and_the_others_stay():
    odd = ['dm-3 2 state=REGISTERED label=n3',                                  # no departure
           'dm-3 3 label=n4 departure=none',                                    # no state
           'dm-3 4 state=REGISTERED label=n;5 departure=none',                  # label charset
           'dm-3 5 state=REG-1 label=n6 departure=none',                        # state charset
           'dm-3 6 state=REGISTERED label=n7 departure=none bad',               # a word without =
           'dm-3 7 state=REGISTERED state=FREE label=n8 departure=none',        # a key twice
           'dm-3 8 state=REGISTERED label=n9 departure=none uuid=x',            # a key it does not keep
           'dm-3 x state=REGISTERED label=n10 departure=none',                  # no id
           'dm-3 9 state=REGISTERED this label=n11 departure=none']             # this not last
    assert cluster_of(cluster=ROWS + odd, cluster_rc=['dm-3 0']) == WANT


def test_a_stale_flag_or_a_time_out_of_shape_is_unknown_not_fine():
    row = cluster_of(cluster=['dm-3 0 state=DEPARTED label=n1 departure=crash stale=maybe last_seen=soon'],
                     cluster_rc=['dm-3 0'])
    assert row == [{'id': 0, 'label': 'n1', 'state': 'DEPARTED', 'stale': None, 'departure': 'crash',
                    'last_seen': None, 'this': False}]
    assert cluster_of(cluster=['dm-3 0 state=REGISTERED label=n1 departure=none stale=yes'],
                      cluster_rc=['dm-3 0'])[0]['stale'] is True


def test_an_id_said_twice_leaves_the_rows_of_that_mount_unknown():
    assert cluster_of(cluster=ROWS + [ROWS[1]], cluster_rc=['dm-3 0']) is None
    # and so does a device read twice
    assert cluster_of(cluster=ROWS, cluster_rc=['dm-3 0', 'dm-3 0']) is None


def test_more_node_lines_than_the_status_takes_leave_the_rows_unknown():
    many = [f'dm-3 {i} state=REGISTERED label=n{i} departure=none' for i in range(cetrafs.CLUSTER_ROWS)]
    assert len(cluster_of(cluster=many, cluster_rc=['dm-3 0'])) == cetrafs.CLUSTER_ROWS
    many.append(f'dm-3 {cetrafs.CLUSTER_ROWS} state=REGISTERED label=x departure=none')
    assert cluster_of(cluster=many, cluster_rc=['dm-3 0']) is None


def test_a_cluster_list_past_its_cap_leaves_every_mount_unknown():
    over = ['dm-3 0 state=REGISTERED label=n1 departure=none'] * (cetrafs._MULTI_MAX['cluster'] + 1)
    assert cluster_of(cluster=over, cluster_rc=['dm-3 0']) is None


def test_a_bind_mount_of_the_volume_carries_the_same_rows():
    f = facts(answer(mount=['dm-3 /mnt/pve/san1', 'dm-3 /var/lib/lxc/101/rootfs/data'], cluster=ROWS,
                     cluster_rc=['dm-3 0']))
    assert [m['cluster'] for m in f['mounts']] == [WANT, WANT]


def test_a_mount_without_a_device_name_has_no_rows():
    f = facts(answer(mount=['- /mnt/pve/san1'], cluster=ROWS, cluster_rc=['dm-3 0']))
    assert f['mounts'][0]['cluster'] is None


# --- the default headers -----------------------------------------------------------------------

def test_the_status_script_reads_the_default_headers_with_the_packages():
    assert f'for p in {" ".join(cetrafs.READ_PACKAGES)} {cetrafs.DEFAULT_HEADERS}; do' in cetrafs.STATUS_SCRIPT
    # no package of cetrafs: the packages of a node stay the four
    assert cetrafs.DEFAULT_HEADERS not in facts()['packages']


@pytest.mark.parametrize('value,said', [('1.2', 'present'), ('-', 'missing'), (None, None), ('a b', None)])
def test_the_default_headers_are_present_missing_or_not_read(value, said):
    key = 'pkg__proxmox_dash_default_dash_headers'
    out = answer(drop=('pkg.proxmox-default-headers',)) if value is None else answer(**{key: value})
    assert facts(out)['default_headers'] == said


def test_a_node_nobody_read_says_nothing_of_its_headers():
    assert cetrafs.unreadable('n2', 'no answer').get('default_headers') is None


# --- what a caller without cluster.admin sees ----------------------------------------------------

# the rows as n2 reads them: the same volume, n2 the node that reads
ROWS2 = ['dm-3 0 state=REGISTERED last_seen=1766300000 label=n1 departure=none stale=no',
         'dm-3 1 state=REGISTERED last_seen=1766300004 label=n2 departure=none stale=no this']


def _public(n2=None, **over):
    fs = {'n1': facts(answer(**over)),
          'n2': facts(answer(**n2), node='n2') if n2 is not None else cetrafs.unreadable('n2', 'login refused')}
    res = cetrafs.evaluate({'n1': True, 'n2': True}, fs, [STORAGE], SHIP)
    return cetrafs.public_view(dict(res, nodes=fs, bundle=SHIP))


def test_the_public_view_keeps_the_rows_and_the_headers_and_names_no_device_or_version():
    pub = _public(cluster=ROWS, cluster_rc=['dm-3 0'], kernel='6.8.12-4-pve',
                  **{'pkg__proxmox_dash_default_dash_headers': '-'})
    n1 = pub['nodes']['n1']
    assert n1['cluster'] == {SID: WANT} and n1['default_headers'] == 'missing' and n1['mounts'] == 1
    text = repr(pub)
    for secret in ('dm-3', '/mnt/pve', '/dev/', '6.8.12', KERNEL, '0.11.1', UUID, UUID0, 'uuid', 'login refused'):
        assert secret not in text, secret
    assert pub['nodes']['n2'] == {'readable': False}


def test_the_public_view_names_only_the_mounts_of_a_storage():
    pub = _public(mount=['dm-3 /mnt/pve/san1', 'dm-4 /srv/by-hand'], info_rc=['dm-3 0', 'dm-4 0'],
                  cluster=ROWS + ['dm-4 0 state=REGISTERED label=n1 departure=none this'],
                  cluster_rc=['dm-3 0', 'dm-4 0'])
    assert pub['nodes']['n1']['cluster'] == {SID: WANT} and pub['nodes']['n1']['mounts'] == 2
    assert 'by-hand' not in repr(pub)


def test_the_public_view_names_no_node_of_another_cluster_on_the_same_volume():
    # a LUN two clusters mount: the cluster file names the nodes of both, the other cluster's with
    # labels of its own and one that is the name of a node here too
    far = ['dm-3 2 state=REGISTERED last_seen=1766300002 label=far7 departure=none stale=yes',
           'dm-3 3 state=DEPARTED last_seen=1766200003 label=n2 departure=crash stale=yes']
    pub = _public(cluster=ROWS + far, cluster_rc=['dm-3 0'], n2={'cluster': ROWS2 + far, 'cluster_rc': ['dm-3 0']})
    # both nodes here read their own row: those two go out, as each node reads them
    assert pub['nodes']['n1']['cluster'] == {SID: WANT}
    assert [r['id'] for r in pub['nodes']['n2']['cluster'][SID]] == [0, 1]
    assert 'far7' not in repr(pub) and 'DEPARTED' not in repr(pub) and 'crash' not in repr(pub)
    # n2 not read: its name said twice is nobody's here, said once it is the n2 of this cluster
    pub = _public(cluster=ROWS + far, cluster_rc=['dm-3 0'])
    assert pub['nodes']['n1']['cluster'] == {SID: WANT[:1]} and 'crash' not in repr(pub)
    assert _public(cluster=ROWS, cluster_rc=['dm-3 0'])['nodes']['n1']['cluster'] == {SID: WANT}
    # the full answer keeps them for a cluster admin
    rows = facts(answer(cluster=ROWS + far, cluster_rc=['dm-3 0']))['mounts'][0]['cluster']
    assert [r['label'] for r in rows] == ['n1', 'n2', 'far7', 'n2']


def test_the_clock_of_a_node_is_read_after_its_cluster_files():
    # a heartbeat during the reads stays before the clock the rows are read against
    s = cetrafs.STATUS_SCRIPT
    assert s.count('_p now ') == 1
    assert s.index('_p now ') > s.index('for l in "${rows[@]}"; do _p cluster "$d $l"; done')


def test_the_public_view_of_a_node_whose_mounts_were_not_read_has_no_rows():
    pub = _public(mounts_rc='3')
    assert pub['nodes']['n1']['mounts'] is None and pub['nodes']['n1']['cluster'] is None


def test_the_full_status_keeps_the_rows_per_mount():
    f = facts(answer(cluster=ROWS, cluster_rc=['dm-3 0']))
    assert f['mounts'][0]['cluster'] == WANT and f['mounts'][0]['device'] == 'dm-3'


def test_the_items_stay_what_they_were():
    # the rows are something to look at, no item of their own
    res = cetrafs.evaluate({'n1': True}, {'n1': facts(answer(cluster=[
        'dm-3 1 state=REGISTERED label=n2 departure=crash stale=yes'], cluster_rc=['dm-3 0']))}, [STORAGE], SHIP)
    assert [i['code'] for i in res['items']] == ['cetrafs_experimental'] and res['state'] == 'ok'
