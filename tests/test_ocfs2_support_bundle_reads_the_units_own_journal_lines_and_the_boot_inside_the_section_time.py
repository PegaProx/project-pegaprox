"""The journal section of the support bundle (core/ocfs2_bundle.py, _b_journal).

Two lab cases:

  * A node back from a crash, 2.6 GB of journal with 26 files of unclean stops: the bundle
    gave a journal section with nothing but its header, and MANIFEST.txt said "timeout". The
    names of the datastore and check units came from journalctl -F, which lists a field's
    values over the whole journal, every boot of it, and ran past 60 s there; with the
    newest-lines read after it, the parts had 10 s and 35 s inside a section of 40 s, so the
    section was cut before the read could say it hung. Now the names come from the
    datastores the node keeps a .conf of and the units systemd has loaded, each read has a
    time of its own, and together they stay inside the section: a slow read leaves its
    marker and what it got, and MANIFEST.txt calls the section partial.
  * A node up for a day: its newest 3900 lines were 3552 of systemd's start and stop lines of
    the retry timer (every 2 minutes) and the gate, which -u takes along with a unit's own
    lines; no HA, corosync, multipath, iSCSI or o2cb line was left, and the datastore unit's
    lines were gone too. Now the newest lines are the units' own and systemd's failure
    records of them, and the start of the boot, with systemd's lines, is read apart.

MK Dec 2026
"""
import os
import time

import pytest

from _ocfs2_scripts import ScriptNode
from pegaprox.core import ocfs2_bundle as B

RETRY = 'pegaprox-ocfs2-retry.service'
GATE = 'pegaprox-ocfs2-gate.service'
FAILED = 'd9b373ed55a64feb8242e02dbe79a49c'

# a journalctl that answers from a file of entries "time<TAB>_SYSTEMD_UNIT<TAB>UNIT<TAB>
# MESSAGE_ID<TAB>message": -u takes a unit's own lines and what systemd logged about it,
# _SYSTEMD_UNIT= only its own, the group after + the records with one of its MESSAGE_IDs about
# one of its UNITs; -n the newest of them, -F the values of the field over the whole file
JOURNALCTL = r'''
n=; f=; U=; S=; M=; UU=
while [ $# -gt 0 ]; do
  case $1 in
    -n) n=$2; shift ;;
    -u) U="$U $2"; shift ;;
    -F) f=$2; shift ;;
    _SYSTEMD_UNIT=*) S="$S ${1#*=}" ;;
    MESSAGE_ID=*) M="$M ${1#*=}" ;;
    UNIT=*) UU="$UU ${1#*=}" ;;
  esac
  shift
done
J=__STATE__/journal
[ ! -e __STATE__/journal-wait ] || sleep "$(cat __STATE__/journal-wait)"
if [ -n "$f" ]; then
  [ ! -e __STATE__/field-wait ] || sleep "$(cat __STATE__/field-wait)"
  awk -F '\t' '!seen[$2]++ { print $2 }' "$J"
  exit 0
fi
[ -z "$n" ] || [ ! -e __STATE__/newest-wait ] || sleep "$(cat __STATE__/newest-wait)"
awk -F '\t' -v U="$U" -v S="$S" -v M="$M" -v UU="$UU" '
  BEGIN { split(U, a, " "); for (i in a) u[a[i]] = 1; split(S, b, " "); for (i in b) s[b[i]] = 1
          split(M, c, " "); for (i in c) m[c[i]] = 1; split(UU, d, " "); for (i in d) uu[d[i]] = 1 }
  ($2 in u) || ($3 in u) || ($2 in s) || (($4 in m) && ($3 in uu)) {
    print $1 " node1 " ($2 == "init.scope" ? "systemd[1]" : $2) ": " $5 }' "$J" |
  if [ -n "$n" ]; then tail -n "$n"; else cat; fi
'''


def entry(t, own, unit, msgid, text):
    return f'2026-12-06T{t // 3600 % 24:02d}:{t // 60 % 60:02d}:{t % 60:02d}+01:00\t{own}\t{unit}\t{msgid}\t{text}'


def lifecycle(t, unit):
    return [entry(t, 'init.scope', unit, '7d4958e842da4a758f6c1cdc7b36dcc5', f'Starting {unit}...'),
            entry(t, 'init.scope', unit, '7ad2d189f7e94e70a38c781354912448', f'{unit}: Deactivated successfully.'),
            entry(t, 'init.scope', unit, '39f53479d3a045ac8e11786248231fbf', f'Finished {unit}.')]


def day_up():
    """A node up for a day, as in the lab: the boot, an incident early on, then the retry
    timer every 2 minutes and a gate run every 10 for the rest of the day."""
    rows = [entry(0, 'iscsid.service', '', '', 'Connection1:0 to [target: iqn.example:san] through [iface: default] is operational now'),
            entry(1, 'multipathd.service', '', '', '3600a0000000000000000000000000001: load table [0 2097152 multipath]'),
            entry(2, 'init.scope', 'o2cb.service', '39f53479d3a045ac8e11786248231fbf', 'Started o2cb.service - Load o2cb Modules.'),
            entry(3, 'o2cb.service', '', '', 'o2cb: Starting global heartbeat for cluster ppq7w2e9r4t1: OK'),
            entry(4, 'pegaprox-ocfs2@ocfsdata.service', '', '', 'pegaprox-ocfs2@ocfsdata: mounted /mnt/pve/ocfsdata')]
    t = 10
    for k in range(1300):
        if k == 200:
            rows += [entry(t, 'corosync.service', '', '', '[KNET  ] link: host: 2 link: 0 is down'),
                     entry(t, 'pve-ha-lrm.service', '', '', 'status change active => lost_agent_lock'),
                     entry(t, 'multipathd.service', '', '', 'sdd: mark as failed'),
                     entry(t, 'init.scope', GATE, FAILED, f"{GATE}: Failed with result 'exit-code'.")]
        rows += lifecycle(t, RETRY)
        if k % 5 == 0:
            rows += lifecycle(t, GATE)[:1] + [entry(t, GATE, '', '', 'pegaprox-ocfs2-gate: all 1 datastores are mounted')] \
                + lifecycle(t, GATE)[1:]
        t += 120
    return rows


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.rec('journalctl', JOURNALCTL.replace('__STATE__', n.state))
    # the units systemd has loaded: the check unit of another datastore, and a name that is none
    n.rec('systemctl', f'''\
        case "$1" in
          list-units)
            [ ! -e "{n.state}/units-wait" ] || sleep "$(cat "{n.state}/units-wait")"
            echo "pegaprox-ocfs2-fsck@ocfschain.service loaded inactive dead PegaProx OCFS2 filesystem check of ocfschain"
            echo "pegaprox-ocfs2@a*b.service loaded active exited x" ;;
        esac
        exit 0
    ''')
    n.write_journal = lambda rows: n.f('../state/journal', '\n'.join(rows) + '\n')
    n.write_journal(day_up())
    return n


def only_the_journal(monkeypatch, seconds, **limits):
    """The bundle script with the journal section alone, of `seconds`, and the times of its
    reads (raising=False: the counter-check runs this against a module without them)."""
    for k, v in limits.items():
        monkeypatch.setattr(B, k, v, raising=False)
    monkeypatch.setattr(B, 'SECTIONS', tuple((n, seconds, c, f) for n, _s, c, f in B.SECTIONS if n == 'journal'))
    return B._script()


def journal_of(node, script, timeout=120):
    out = node.run(node.rooted(script), timeout=timeout)
    assert out.returncode == 0, out.stderr
    sections, _whole, why = B.split_answer(out.stdout)
    assert why is None
    return sections['journal']


def parts(text):
    """{header: [lines]} of the section."""
    out, cur = {}, None
    for line in text.split('\n'):
        if line.startswith('== '):
            cur = out.setdefault(line[3:], [])
        elif cur is not None and line:
            cur.append(line)
    return out


def test_a_node_up_for_a_day_keeps_its_ha_corosync_multipath_and_datastore_lines(node):
    sec = journal_of(node, B.BUNDLE_SCRIPT)
    assert sec['state'] == 'ok' and sec['rc'] == 0, sec
    text = sec['text']
    for line in ('link: 0 is down', 'lost_agent_lock', 'sdd: mark as failed',
                 f"{GATE}: Failed with result 'exit-code'.", 'pegaprox-ocfs2-gate: all 1 datastores are mounted'):
        assert line in text, line
    newest, boot = parts(text).values()
    # the newest lines are the units' own: none of systemd's start and stop lines of the timer
    assert [ln for ln in newest if 'systemd[1]:' in ln] == [
        f"jn | 2026-12-06T06:40:10+01:00 node1 systemd[1]: {GATE}: Failed with result 'exit-code'."]
    assert newest[-1] == 'jn rc 0'
    # the start of the boot with what systemd said, its first lines only
    assert boot[0].endswith('is operational now') and 'Started o2cb.service - Load o2cb Modules.' in boot[2]
    assert 'o2cb: Starting global heartbeat' in boot[3] and 'mounted /mnt/pve/ocfsdata' in boot[4]
    assert len([ln for ln in boot if ln.startswith('jb | ') and ln != 'jb | ']) == B.JOURNAL_BOOT
    assert boot[-1] == 'jb rc 0'
    assert not B._short_reads(text)


def test_the_template_units_come_from_the_datastores_and_the_loaded_units_never_from_the_whole_journal(node):
    journal_of(node, B.BUNDLE_SCRIPT)
    calls = node.called('journalctl')
    assert not [c for c in calls if ' -F ' in f' {c} ']
    newest = next(c for c in calls if ' -n ' in f' {c} ')
    boot = next(c for c in calls if ' -u ' in f' {c} ')
    assert newest.startswith(f'-b -o short-iso --no-pager -n {B.JOURNAL_NEW} ') and ' -u ' not in f' {newest} '
    for unit in ('o2cb.service', 'multipathd.service', 'iscsid.service', 'pve-ha-lrm.service', 'corosync.service',
                 'pve-cluster.service', 'pegaprox-ocfs2@ocfsdata.service', 'pegaprox-ocfs2-fsck@ocfsdata.service',
                 'pegaprox-ocfs2-fsck@ocfschain.service'):
        assert f'_SYSTEMD_UNIT={unit}' in newest and f'UNIT={unit}' in newest and f'-u {unit}' in boot, unit
    assert ' + MESSAGE_ID=' + ' MESSAGE_ID='.join(B.JOURNAL_FAILED_IDS) + ' UNIT=' in newest
    # a loaded name that would read as a pattern, and the files that are no datastore, stay out
    assert '*' not in newest + boot
    assert 'pegaprox-ocfs2@domain.service' not in newest and 'pegaprox-ocfs2@bundle.service' not in newest


def test_a_node_back_from_a_crash_gets_its_lines_before_the_section_runs_out(node, monkeypatch):
    # listing the unit names and every field value takes a minute there; the section had
    # nothing but its header and the manifest said timeout
    node.f('../state/units-wait', '60')
    node.f('../state/field-wait', '60')
    node.f('../state/newest-wait', '1')
    script = only_the_journal(monkeypatch, 12, JOURNAL_NAMES_S=1, JOURNAL_NEW_S=4, JOURNAL_BOOT_S=2)
    start = time.monotonic()
    sec = journal_of(node, script)
    assert time.monotonic() - start < 10
    assert sec['state'] == 'ok', sec
    assert 'lost_agent_lock' in sec['text'] and 'mounted /mnt/pve/ocfsdata' in sec['text']
    assert not B._short_reads(sec['text'])


def test_a_read_that_runs_out_of_its_time_leaves_its_marker_the_other_read_and_a_partial_manifest(node, monkeypatch):
    node.f('../state/newest-wait', '60')
    script = only_the_journal(monkeypatch, 12, JOURNAL_NAMES_S=1, JOURNAL_NEW_S=3, JOURNAL_BOOT_S=2)
    start = time.monotonic()
    sec = journal_of(node, script)
    assert time.monotonic() - start < 10
    # its read gives up and its time limit ends the journalctl in the same second: either says so
    short = B._short_reads(sec['text'])
    assert sec['state'] == 'ok' and short in ([('jn', 'hanging')], [('jn', 'timeout')]), short
    assert 'Started o2cb.service' in sec['text'] and 'jb rc 0' in sec['text']
    e = {'domain': 'ppq7w2e9r4t1', 'managed': True, 'cid': 'c', 'created_at': 0, 'by': 'root', 'id': 'b1'}
    text = B._manifest(e, {'node1': {'state': 'read', 'bytes': 1, 'sections': {
        'journal': dict(sec, bytes=len(sec['text']))}}}, {}, 0, [])
    assert f'  node1/journal: partial (jn {short[0][1]}), ' in text


def test_a_read_its_own_limit_ended_counts_as_partial_with_what_it_got():
    assert B._short_reads('jn | a line\njn rc 124\njb | b\njb rc 0\n') == [('jn', 'timeout')]
    assert B._short_reads('jb rc 137\n') == [('jb', 'timeout')]
    assert B._short_reads('ll rc 1\n') == []


def test_the_reads_together_stay_inside_the_section():
    secs = dict((n, s) for n, s, _c, _f in B.SECTIONS)['journal']
    # each read is killed a second after its limit at the latest
    assert (B.JOURNAL_NAMES_S + 1) + (B.JOURNAL_NEW_S + 1) + (B.JOURNAL_BOOT_S + 1) < secs
    # and each passes fewer lines than the 4000 a bounded read cuts at
    assert B.JOURNAL_NEW < 4000 and B.JOURNAL_BOOT < 4000
    text = B.BUNDLE_SCRIPT
    assert f'_bnd jn {B.JOURNAL_NEW_S} timeout -k 1 {B.JOURNAL_NEW_S} journalctl ' in text
    assert f'_bnd jb {B.JOURNAL_BOOT_S} _jfirst {B.JOURNAL_BOOT} {B.JOURNAL_BOOT_S} journalctl ' in text
    assert f'timeout -k 1 {B.JOURNAL_NAMES_S} systemctl list-units' in text
