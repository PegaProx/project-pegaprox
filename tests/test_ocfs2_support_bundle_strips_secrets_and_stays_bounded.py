"""The support bundle of a domain (core/ocfs2_bundle.py):

  * no secret leaves: CHAP passwords in iscsiadm -P 3 and iscsid.conf, an API token in a
    journal line, a private key, tickets and CSRF tokens are taken out on the node and once
    more here; a line that still reads like a password goes whole and is counted
  * a key is the run of letters, digits, _ . - right before its = or :, and what follows goes
    when a keyword sits anywhere in it (sharedsecret, apitoken, secretKey as well); a word that
    is no key stays, such as the "(passive)" of corosync's link lines, whose link number went
    with it
  * the node script runs in a real bash, reads none of the paths that hold keys, and only the
    iSCSI attributes that are no secret; it parses with bash -n and passes shellcheck
  * each node's answer is cut at its cap and MANIFEST.txt says so; a node that does not answer
    or that Proxmox VE has offline is listed and the bundle is still made; sha256 of the file
    is the one the view gives, the file is 0600 in a 0700 directory
  * one bundle per cluster at a time, two per instance, six per cluster and hour; a domain
    PegaProx does not know is 404; both outcomes are audited
  * past its hour, or past the counts, a bundle goes with its file, and a file no bundle names
    goes as well

MK Dec 2026
"""
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import tarfile
import time

import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID, Pve, seed_domain
from _ocfs2_scripts import ScriptNode
from pegaprox.core import ocfs2_bundle as B, ocfs2_probe
from pegaprox.core.nodejobs import NodeError
from pegaprox.globals import cluster_managers

SECRETS = ('Sup3rS3cretChap', 'An0therChapIn', 'deadbeef-1234-5678-9abc-def012345678', 'MIIEvQIBADANBgkqhkiG9w0BAQEF',
           'PVE:root@pam:65A1B2C3::sigsig', 'f00ba7c5rf', 'hunter2-in-a-log')
KEY = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\nabcdef\n-----END PRIVATE KEY-----'


# --- redaction --------------------------------------------------------------------------------

def test_the_server_takes_every_kind_of_secret_out():
    text = '\n'.join([
        '\t\tusername: iqn.2005-10.org.example:init', '\t\tpassword: Sup3rS3cretChap',
        '\t\tpassword_in: An0therChapIn', 'node.session.auth.password = Sup3rS3cretChap',
        'Dec 01 10:00:00 node1 pvedaemon[1]: Authorization: PVEAPIToken=root@pam!ci=deadbeef-1234-5678-9abc-def012345678',
        'Cookie: PVEAuthCookie=PVE:root@pam:65A1B2C3::sigsig', 'CSRFPreventionToken: 65A1B2C3:f00ba7c5rf',
        'ticket=PVE:root@pam:65A1B2C3::sigsig', KEY, 'plain line stays', KEPT[0],
    ])
    out, dropped = B.redact(text)
    for s in SECRETS[:6]:
        assert s not in out, s
    assert 'plain line stays' in out and B.REMOVED in out and dropped == 0
    assert out.endswith('\n' + KEPT[0])
    assert 'node.session.auth.password = <removed>' in out


# a keyword in a word that is no key: no = or : right after it
KEPT = ['Dec 08 00:44:39 node2 corosync[1871]:   [KNET  ] host: host: 1 (passive) best link: 0 (pri: 1)',
        'link mode: passive', 'passwd-less login: enabled',
        'Dec 08 00:44:41 node2 corosync[1871]:   [TOTEM ] Token has not been received in 2737 ms',
        'Dec 08 00:44:42 node2 sshd[912]: Failed password for root from 10.0.0.9 port 22 ssh2',
        'Dec 08 00:44:43 node2 iscsid[880]: authmethod = CHAP']
TAKEN = [('\t\tpassword: Sup3rS3cretChap', '\t\tpassword: <removed>'),
         ('\t\tpassword_in: An0therChapIn', '\t\tpassword_in: <removed>'),
         ('node.session.auth.password = Sup3rS3cretChap', 'node.session.auth.password = <removed>'),
         ('node.session.auth.username_in = chapuser', 'node.session.auth.username_in = <removed>'),
         ('auth PVEAPIToken=root@pam!ci=deadbeef-1234-5678-9abc-def012345678', 'auth PVEAPIToken=<removed>'),
         ('CSRFPreventionToken: 65A1B2C3:f00ba7c5rf', 'CSRFPreventionToken: <removed>'),
         ('client_secret=hunter2-in-a-log', 'client_secret=<removed>'),
         ('{"password": "hunter2-in-a-log"}', '{"password": <removed>'),
         ('DB_PASSWORD=hunter2-in-a-log', 'DB_PASSWORD=<removed>'),
         ('api-token: hunter2-in-a-log', 'api-token: <removed>'),
         ('Secret = hunter2-in-a-log', 'Secret = <removed>'),
         ('passwd:hunter2-in-a-log', 'passwd:<removed>'),
         # the keyword inside a key, not only at its end
         ('sharedsecret=hunter2-in-a-log', 'sharedsecret=<removed>'),
         ('adminpassword: hunter2-in-a-log', 'adminpassword: <removed>'),
         ('apitoken=hunter2-in-a-log', 'apitoken=<removed>'),
         ('secretkey=hunter2-in-a-log', 'secretkey=<removed>'),
         ('passwordhash=hunter2-in-a-log', 'passwordhash=<removed>'),
         ('"secretKey": "hunter2-in-a-log"', '"secretKey": <removed>'),
         # a key that only looks like one goes as well: the safe side
         ('bypass: on', 'bypass: <removed>'), ('tokens: 5', 'tokens: <removed>')]


def _node_rule(lines):
    out = subprocess.run(['sed', '-E', B.NODE_REDACTION], input=''.join(ln + '\n' for ln in lines),
                         capture_output=True, text=True, env={'LC_ALL': 'C', 'PATH': os.environ.get('PATH', '')},
                         timeout=10)
    assert out.returncode == 0, out.stderr
    return out.stdout.split('\n')[:-1]


def test_a_word_that_only_holds_a_keyword_stays_on_the_node_and_here():
    assert _node_rule(KEPT) == KEPT
    assert B.redact('\n'.join(KEPT)) == ('\n'.join(KEPT), 0)


def test_every_form_of_a_key_goes_on_the_node_and_here():
    assert _node_rule([ln for ln, _w in TAKEN]) == [w for _ln, w in TAKEN]
    out, dropped = B.redact('\n'.join(ln for ln, _w in TAKEN))
    assert dropped == 0 and len(out.split('\n')) == len(TAKEN)
    for s in ('Sup3rS3cretChap', 'An0therChapIn', 'chapuser', 'deadbeef', 'f00ba7c5rf', 'hunter2'):
        assert s not in out, s


def test_a_key_cut_off_by_a_cap_goes_to_the_end_of_the_text():
    out, _d = B.redact('before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\nmore')
    assert out == 'before\n<removed>'


def test_a_line_that_still_reads_like_a_password_goes_whole_and_is_counted(monkeypatch):
    # with the first rule off, the last pass alone keeps it out
    monkeypatch.setattr(B, '_NODE_RX', re.compile(r'(?!x)x'))
    out, dropped = B.redact('one\nadmin password = hunter2-in-a-log\nsecret: <removed>\ntwo')
    assert out == 'one\nsecret: <removed>\ntwo' and dropped == 1


# --- the node script --------------------------------------------------------------------------

@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.f('etc/iscsi/iscsid.conf', '# defaults\nnode.startup = automatic\nnode.session.auth.authmethod = CHAP\n'
                                 'node.session.auth.password = Sup3rS3cretChap\n'
                                 'discovery.sendtargets.auth.password_in = An0therChapIn\n'
                                 'node.session.timeo.replacement_timeout = 5\n')
    n.f('sys/class/iscsi_session/session1/password', 'Sup3rS3cretChap\n')
    n.f('sys/class/iscsi_session/session1/username', 'sysfsonlyuser\n')
    n.rec('iscsiadm', '''\
        case "$*" in
          *"-P 3"*) printf 'Target: iqn.2005-10.org.example:san-ocfs2\\n\\t\\tusername: chapuser\\n\\t\\tpassword: Sup3rS3cretChap\\n\\t\\tpassword_in: An0therChapIn\\n' ;;
          *) echo "default tcp,<empty>,<empty>,<empty>,<empty>" ;;
        esac
    ''')
    n.rec('journalctl', '''\
        echo "Dec 01 10:00:00 node1 pvedaemon[1]: auth PVEAPIToken=root@pam!ci=deadbeef-1234-5678-9abc-def012345678"
        echo "Dec 01 10:00:01 node1 corosync[1871]:   [KNET  ] host: host: 2 (passive) best link: 0 (pri: 1)"
    ''')
    return n


def test_the_node_script_sends_its_sections_with_every_secret_taken_out(node):
    out = node.run(node.rooted(B.BUNDLE_SCRIPT), timeout=120)
    assert out.returncode == 0, out.stderr
    sections, whole, why = B.split_answer(out.stdout)
    assert why is None and whole, (why, out.stdout[-500:])
    assert [s for s, *_r in B.SECTIONS] == list(sections)
    for s in SECRETS[:3]:
        assert s not in out.stdout, s
    iscsi = sections['iscsi']['text']
    assert 'node.startup = automatic' in iscsi and 'replacement_timeout' in iscsi
    assert 'node.session.auth' not in iscsi and 'authmethod' not in iscsi and 'sendtargets.auth' not in iscsi
    # the session attributes that say how it runs, never the CHAP pair sysfs shows to root
    assert 'session1 targetname' in iscsi and 'sysfsonlyuser' not in out.stdout
    assert 'password: <removed>' in iscsi and 'PVEAPIToken=<removed>' in sections['journal']['text']
    assert 'host: 2 (passive) best link: 0 (pri: 1)' in sections['journal']['text']
    assert f'name = {N.CLUSTER}' in sections['files']['text']
    assert f'{N.CLUSTER}/heartbeat/dead_threshold 61' in sections['configfs']['text']


def test_the_unit_logs_come_from_the_journal_of_this_boot(node):
    # how the section reads the journal: test_ocfs2_support_bundle_reads_the_units_own_journal_
    # lines_and_the_boot_inside_the_section_time.py
    out = node.run(node.rooted(B.BUNDLE_SCRIPT), timeout=120)
    assert out.returncode == 0, out.stderr
    reads = [c for c in node.called('journalctl') if c.startswith('-b -o short-iso --no-pager ')]
    assert len(reads) == 2 and not [c for c in node.called('journalctl') if ' -F ' in f' {c} ']
    sections, _whole, _why = B.split_answer(out.stdout)
    assert 'pvedaemon' in sections['journal']['text']


def test_a_read_that_hung_inside_a_section_makes_it_partial_in_the_manifest():
    assert B._short_reads('j | a line\nj hanging\n') == [('j', 'hanging')]
    assert B._short_reads('ll | x\nll rc 0\npaths noend\nmaps cut\n') == [('paths', 'noend'), ('maps', 'cut')]
    assert B._short_reads('j | 2026-12-06 node1 kernel: something hanging\nj rc 0\n') == []
    e = {'domain': N.CLUSTER, 'managed': True, 'cid': CID, 'created_at': 0, 'by': 'root', 'id': 'b1'}
    nodes = {'node1': {'state': 'read', 'bytes': 9, 'sections': {
        'journal': {'state': 'ok', 'rc': 0, 'bytes': 88, 'text': '== journal\nj hanging'},
        'units': {'state': 'ok', 'rc': 0, 'bytes': 5, 'text': 'u | x\nu rc 0'}}}}
    text = B._manifest(e, nodes, {}, 0, [])
    # the lab: "node1/journal: ok, 88 bytes" for a section that held only "j hanging"
    assert '  node1/journal: partial (j hanging), 88 bytes' in text
    assert '  node1/units: ok, 5 bytes' in text


def test_a_node_whose_stats_stopped_coming_is_read_all_the_same(world):
    # its pvestatd stood still on a datastore that hung everywhere: Proxmox VE listed it as
    # unknown, and the bundle never logged in to it, just when it was needed most
    world.pve.data['/nodes'] = [{'node': 'node1', 'status': 'unknown'}, {'node': 'node2', 'status': 'online'},
                                 {'node': 'node3', 'status': 'offline'}]
    view = B.view(CID, B.start(CID, N.CLUSTER)['id'])
    assert view['nodes']['node1']['state'] == 'read' and view['nodes']['node3']['state'] == 'offline'
    assert sorted(world.opener.logins) == ['node1', 'node2']


def test_the_node_script_reads_no_key_and_no_iscsi_secret():
    text = B.BUNDLE_SCRIPT
    for path in B.NEVER_READ:
        assert path not in text, path
    code = '\n'.join(ln for ln in text.replace(B.NODE_REDACTION, '').splitlines() if not ln.lstrip().startswith('#'))
    assert not re.search(r'\b(username|password)(_in)?\b', code)
    # iscsid.conf only through the grep that drops every line about auth
    reads = [ln.strip() for ln in text.splitlines() if 'iscsid.conf' in ln and not ln.strip().startswith('_h ')]
    assert reads == ['if [ -r /etc/iscsi/iscsid.conf ]; then',
                     "grep -v -E '^[[:space:]]*(#|$)' /etc/iscsi/iscsid.conf | grep -v -i auth"]
    # every section passes the node's rule before its cap
    assert 'bash -c "$4" 2>/dev/null </dev/null | _red | _cap "$3"' in text
    assert text.count('\n_rsec ') == len(B.SECTIONS)


def test_a_section_over_its_cap_is_cut_and_a_broken_answer_is_read_as_far_as_it_came():
    good = '\n'.join([B.BUNDLE_HEADER, '~~s host', '|node1', '~~e host 0', '~~s files', '|a', '~~cut', '~~e files 0',
                      '~~s units', '|x'])
    sections, whole, why = B.split_answer(good + '\n[... output truncated at 2097152 of 9999999+ bytes ...]')
    assert why is None and not whole
    assert {k: v['state'] for k, v in sections.items()} == {'host': 'ok', 'files': 'cut', 'units': 'cut'}
    assert B.split_answer('garbage')[2] == 'the answer has no bundle header'


# --- collecting, packing, keeping -------------------------------------------------------------

class Opener:
    """Logins that answer the bundle script with `answers[node]` (text or an exception), cut at
    the limit the way the SSH read cuts it."""

    def __init__(self, answers):
        self.answers, self.logins = answers, []

    def __call__(self, mgr, node):
        self.logins.append(node)
        got = self.answers[node]
        if isinstance(got, Exception):
            raise got
        outer = self

        class Shell:
            def run(self, script, data=None, timeout=None, limit=None):
                assert script == B.BUNDLE_SCRIPT and timeout == B.NODE_TIMEOUT
                outer.limit = limit
                text = got
                if limit and len(text) > limit:
                    text = text[:limit] + f'\n[... output truncated at {limit} of {len(got)}+ bytes ...]'
                return 0, text, ''

            def close(self):
                pass
        return Shell()


def _answer(node, extra=''):
    parts = [B.BUNDLE_HEADER]
    for name, *_r in B.SECTIONS:
        parts += [f'~~s {name}', f'|{name} of {node}']
        if name == 'iscsi':
            parts += ['|\t\tpassword: <removed>', '|node.session.auth.password = Sup3rS3cretChap']
        if name == 'journal':
            parts += ['|auth PVEAPIToken=root@pam!ci=deadbeef-1234-5678-9abc-def012345678'] + \
                [f'|{line}' for line in KEY.split('\n')] + [f'|{extra}']
        parts.append(f'~~e {name} 0')
    return '\n'.join(parts + [B.BUNDLE_SENTINEL]) + '\n'


@pytest.fixture
def world(db, monkeypatch):
    pve = Pve(offline=('node3',))
    mgr = pve.manager()
    monkeypatch.setitem(cluster_managers, CID, mgr)
    seed_domain()
    monkeypatch.setattr(B, '_bundles', {})
    monkeypatch.setattr(B, '_starts', {})
    clock = [time.time()]
    monkeypatch.setattr(B, '_now', lambda: clock[0])
    audits = []
    import pegaprox.utils.audit as audit
    monkeypatch.setattr(audit, 'log_audit', lambda user, action, text, **kw: audits.append((user, action, text)))
    opener = Opener({'node1': _answer('node1'), 'node2': NodeError('node node2: PegaProx cannot log in over SSH')})
    monkeypatch.setattr(B, '_opener', opener)
    monkeypatch.setattr(B, '_spawn', lambda fn, *args: fn(*args))
    return type('W', (), {'pve': pve, 'mgr': mgr, 'clock': clock, 'audits': audits, 'opener': opener})()


def _members(path):
    with tarfile.open(path, 'r:gz') as tar:
        return {m.name: tar.extractfile(m).read().decode() for m in tar.getmembers()}


def test_a_bundle_holds_every_node_and_pegaprox_without_a_secret(world):
    view = B.start(CID, N.CLUSTER, user='root', ip='192.0.2.9')
    view = B.view(CID, view['id'])
    assert view['state'] == 'done', view
    assert view['nodes'] == {
        'node1': {'state': 'read', 'bytes': len(_answer('node1')), 'cut': False, 'error': None},
        'node2': {'state': 'unreadable', 'bytes': 0, 'cut': False, 'error': 'node node2: PegaProx cannot log in over SSH'},
        'node3': {'state': 'offline', 'bytes': 0, 'cut': False, 'error': 'offline in Proxmox VE: not logged in to'}}
    # Proxmox VE has node3 offline: never logged in to
    assert sorted(world.opener.logins) == ['node1', 'node2']
    path, name, digest = B.file_of(CID, view['id'])
    with open(path, 'rb') as fh:
        assert hashlib.sha256(fh.read()).hexdigest() == digest == view['sha256']
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600 and stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode) == 0o700
    assert name == view['filename'] and name.startswith(f'pegaprox-ocfs2-{N.CLUSTER}-')
    files = _members(path)
    top = name[:-len('.tar.gz')]
    assert list(files)[0] == f'{top}/MANIFEST.txt'
    assert {f'{top}/nodes/node1/{s}.txt' for s, *_r in B.SECTIONS} <= set(files)
    assert {f'{top}/pegaprox/{p}' for p in ('domain.json', 'status.json', 'jobs.json', 'aio.json', 'switches.json',
                                            'versions.json', 'pve.json', 'server-log.txt')} <= set(files)
    every = '\n'.join(files.values())
    for s in SECRETS[:4]:
        assert s not in every, s
    manifest = files[f'{top}/MANIFEST.txt']
    assert 'node2' in manifest and 'unreadable' in manifest and 'node3' in manifest and 'offline' in manifest
    for p, text in files.items():
        if not p.endswith('MANIFEST.txt'):
            assert f'{hashlib.sha256(text.encode()).hexdigest()}  {p[len(top) + 1:]}' in manifest, p
    assert [(a, u) for u, a, _t in world.audits] == [('ocfs2.bundle.create', 'root')]
    assert 'done' in world.audits[0][2] and digest in world.audits[0][2]


def test_a_node_over_its_cap_is_cut_and_manifest_says_so(world):
    world.opener.answers['node1'] = _answer('node1', extra='x' * (9 * B.MIB))
    view = B.start(CID, N.CLUSTER)
    view = B.view(CID, view['id'])
    assert view['state'] == 'done' and world.opener.limit == B.node_cap(3) * B.MIB
    assert view['nodes']['node1']['state'] == 'cut' and view['nodes']['node1']['cut'] is True
    files = _members(B.file_of(CID, view['id'])[0])
    manifest = next(t for p, t in files.items() if p.endswith('MANIFEST.txt'))
    assert 'node1/journal: cut' in manifest and 'node1/locks: missing' in manifest


@pytest.mark.parametrize('count,mib', [(1, 8), (3, 8), (12, 8), (13, 7), (32, 3), (60, 2)])
def test_the_cap_of_a_node_shrinks_with_the_domain(count, mib):
    assert B.node_cap(count) == mib


def test_one_bundle_per_cluster_two_per_instance_six_an_hour(world, monkeypatch):
    monkeypatch.setattr(B, '_spawn', lambda fn, *args: None)
    first = B.start(CID, N.CLUSTER)
    with pytest.raises(B.BundleRefused) as e:
        B.start(CID, N.CLUSTER)
    assert (e.value.status, e.value.code, e.value.bundle_id) == (409, 'bundle_running', first['id'])
    # two of other clusters run: this one waits as well
    running = B._bundles.pop(first['id'])
    for k, cid in enumerate(('cluster_8', 'cluster_9')):
        B._bundles[str(k) * 16] = dict(running, id=str(k) * 16, cid=cid)
    with pytest.raises(B.BundleRefused) as e:
        B.start(CID, N.CLUSTER)
    assert (e.value.status, e.value.code) == (409, 'bundle_busy')
    B._bundles.clear()
    B._starts.clear()
    monkeypatch.setattr(B, '_spawn', lambda fn, *args: fn(*args))
    for _ in range(B.PER_HOUR):
        B.start(CID, N.CLUSTER)
    with pytest.raises(B.BundleRefused) as e:
        B.start(CID, N.CLUSTER)
    assert (e.value.status, e.value.code) == (429, 'bundle_rate')
    world.clock[0] += 3601
    assert B.start(CID, N.CLUSTER)['state'] == 'running'


def test_a_domain_pegaprox_does_not_know_is_404(world):
    with pytest.raises(B.BundleRefused) as e:
        B.start(CID, 'ppzzzzzzzzzz')
    assert (e.value.status, e.value.code) == (404, 'no_domain')


def test_a_bundle_goes_with_its_file_after_its_hour_and_past_the_counts(world):
    views = []
    for _ in range(B.KEEP_PER_CLUSTER + 1):
        views.append(B.start(CID, N.CLUSTER))
        world.clock[0] += 1
    kept = [v['id'] for v in views if B.view(CID, v['id'])]
    assert kept == [v['id'] for v in views[1:]]
    path = B.file_of(CID, kept[-1])[0]
    folder = os.path.dirname(path)
    assert sorted(os.listdir(folder)) == sorted(f'{b}.tar.gz' for b in kept)
    # a file no bundle of this process names (an earlier run of it, a failover) goes too
    with open(os.path.join(folder, 'a' * 16 + '.tar.gz'), 'wb') as fh:
        fh.write(b'old')
    B.sweep()
    assert sorted(os.listdir(folder)) == sorted(f'{b}.tar.gz' for b in kept)
    world.clock[0] += B.TTL + 1
    assert sorted(B.sweep()) == sorted(kept)
    assert os.listdir(folder) == [] and B.view(CID, kept[0]) is None and B.file_of(CID, kept[0]) is None


def test_a_bundle_too_large_fails_and_leaves_no_file(world, monkeypatch):
    monkeypatch.setattr(B, 'GZ_MAX', 100)
    view = B.view(CID, B.start(CID, N.CLUSTER)['id'])
    assert view['state'] == 'failed' and 'too large' in view['error'] and B.file_of(CID, view['id']) is None
    assert os.listdir(os.path.dirname(B._bundles[view['id']]['path'])) == []
    assert 'failed' in world.audits[-1][2]


def test_a_view_of_another_cluster_is_none(world):
    bid = B.start(CID, N.CLUSTER)['id']
    assert B.view('cluster_2', bid) is None and B.file_of('cluster_2', bid) is None


def test_a_discovered_domain_is_bundled_with_the_nodes_the_discovery_named(world, monkeypatch):
    from pegaprox.background import ocfs2_health as H
    monkeypatch.setattr(H, 'status', lambda cid, now=None: {'domains': [
        {'domain': 'ocfsfound', 'managed': False, 'nodes': {'node1': {}}, 'datastores': []}]})
    view = B.view(CID, B.start(CID, 'ocfsfound')['id'])
    assert view['state'] == 'done' and list(view['nodes']) == ['node1'], view


def test_the_bundle_script_comes_from_the_probe_frame_and_its_awk():
    assert B.BUNDLE_SCRIPT.startswith(ocfs2_probe._FRAME) and ocfs2_probe.LOCKSTATE_AWK in B.BUNDLE_SCRIPT
    assert f'PP_STOP={B.NODE_TIMEOUT - ocfs2_probe.BUDGET_MARGIN}' in B.BUNDLE_SCRIPT
    assert io.StringIO(B.BUNDLE_SCRIPT).read().count("'") % 2 == 0


def _shellcheck():
    return os.environ.get('SHELLCHECK') or shutil.which('shellcheck')


def test_the_bundle_script_parses_with_bash(tmp_path):
    p = tmp_path / 'bundle.sh'
    p.write_text('#!/bin/bash\n' + B.BUNDLE_SCRIPT)
    out = subprocess.run(['bash', '-n', str(p)], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr


@pytest.mark.skipif(not _shellcheck(), reason='shellcheck is not installed')
def test_the_bundle_script_passes_shellcheck(tmp_path):
    p = tmp_path / 'bundle.sh'
    p.write_text('#!/bin/bash\n' + B.BUNDLE_SCRIPT)
    out = subprocess.run([_shellcheck(), '-s', 'bash', str(p)], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stdout


# --- the server log ---------------------------------------------------------------------------

def test_the_server_log_holds_the_lines_of_this_cluster_and_none_of_another(db, monkeypatch, tmp_path):
    import logging
    from pegaprox.core import ocfs2_state
    seed_domain()
    monkeypatch.setitem(cluster_managers, CID, object())
    monkeypatch.setitem(cluster_managers, 'cluster_9', object())
    mine = ocfs2_state.start_job(CID, 'fast-clone', 'fastclone:x:1', 'here:1', 300, domain=N.CLUSTER)
    theirs = ocfs2_state.start_job('cluster_9', 'fast-clone', 'fastclone:y:1', 'here:1', 300)
    path = tmp_path / 'pegaprox.log'
    path.write_text('\n'.join([
        f'2026-12-01 10:00:00 WARNING [OCFS2] running jobs of {CID} unreadable: boom',
        f'2026-12-01 10:00:01 ERROR [OCFS2] fast clone {mine} broke off: OSError: node1 at 192.0.2.11',
        f'2026-12-01 10:00:02 INFO [OCFS2] {N.CLUSTER}: the status look took 3 s',
        '2026-12-01 10:00:03 WARNING [OCFS2] running jobs of cluster_9 unreadable: theirs',
        f'2026-12-01 10:00:04 ERROR [OCFS2] fast clone {theirs} broke off: OSError: 198.51.100.7',
        f'2026-12-01 10:00:05 INFO [OCFS2] {CID} and cluster_9 share a storage name',
        '2026-12-01 10:00:06 WARNING [OCFS2] a line that names no cluster',
        f'2026-12-01 10:00:07 INFO not an OCFS2 line of {CID}',
    ]) + '\n')
    handler = logging.FileHandler(str(path))
    root = logging.getLogger()
    monkeypatch.setattr(root, 'handlers', [handler])
    try:
        got = B._server_log(CID).splitlines()
    finally:
        handler.close()
    assert [ln[20:24] for ln in got] == ['WARN', 'ERRO', 'INFO']
    text = '\n'.join(got)
    assert 'theirs' not in text and '198.51.100.7' not in text and 'cluster_9' not in text
    assert 'names no cluster' not in text and 'not an OCFS2 line' not in text
