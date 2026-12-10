"""The san-setup step (core/ocfs2_steps.py) through a real bash: iSCSI and multipath on a node
that joins a domain, within narrow lines.

  * read changes nothing: the initiator, the FC ports, per target its record (present, the
    auth method, startup, replacement timeout) and sessions, per WWID whether multipath lists
    it and its map with active and total paths, the hashes of multipath.conf and conf.d; the
    CHAP user and secret of a record never leave the node
  * apply makes only the records of the domain's targets that are missing, on the default
    interface, with startup manual and the members' replacement timeout, and reads them back;
    it logs in, runs multipath -a only for the domain's WWIDs and only where Proxmox VE does
    not manage multipath, rescans FC hosts on request, and notes what it added on the node
  * never a discovery, never an interface record, never a write of multipath.conf
  * the note of what it added goes to /var/lib/pegaprox-ocfs2 (node bundle 13), whole and 0644,
    with what an older bundle noted in /var/lib/pegaprox taken along; on a node that runs the
    PegaProx package too, whose service user owns /var/lib/pegaprox, a racer there gets nowhere

MK Dec 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import DATA, HB, PORTALS, SIZES, TARGET, package_layout
from _ocfs2_racer import Racer, untouched, victim
from _ocfs2_scripts import ScriptNode

T0, T1 = f'{TARGET}@{PORTALS[0]}:3260', f'{TARGET}@{PORTALS[1]}:3260'
WWIDS = [HB[0], DATA]
PATHS = {HB[0]: 2, DATA: 2}
SECRET = 'not-for-pegaprox-0815'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    st = n.state
    os.makedirs(os.path.join(st, 'rec'), exist_ok=True)
    n.f('etc/iscsi/initiatorname.iscsi', '## DO NOT EDIT\nInitiatorName=iqn.2005-10.org.example:node1\n')
    n.f('sys/class/fc_host/host7/port_name', '0x2100000e1e000001\n')
    n.f('sys/class/scsi_host/host7/scan', '')
    n.f('etc/multipath/wwids', f'# Multipath wwids\n/{HB[0]}/\n')
    # node records as files named <iqn>@<portal>, in the layout iscsiadm -o show prints them
    n.rec('iscsiadm', f'''\
        T=; P=; N=; V=; op=show; mode=
        while [ $# -gt 0 ]; do
          case $1 in -m) mode=$2; shift ;; -T) T=$2; shift ;; -p) P=$2; shift ;; -o) op=$2; shift ;;
            -n) N=$2; shift ;; -v) V=$2; shift ;; --login) op=login ;; esac
          shift
        done
        f="{st}/rec/$T@$P"
        case $mode in
          session) [ -s "{st}/sessions" ] || exit 21; cat "{st}/sessions" ;;
          node)
            case $op in
              show) [ -f "$f" ] || exit 21; cat "$f" ;;
              new) printf '%s\\n' "node.name = $T" "node.startup = automatic" \\
                     "node.session.auth.authmethod = None" "node.session.timeo.replacement_timeout = 120" > "$f" ;;
              update) [ -e "{st}/update-ignored" ] || sed -i "s|^$N = .*|$N = $V|" "$f" ;;
              login) [ ! -e "{st}/login-fail" ] || {{ echo "iscsiadm: initiator reported error (24)" ; exit 24; }}
                     echo "tcp: [9] $P,1 $T (non-flash)" >> "{st}/sessions" ;;
            esac ;;
          *) exit 7 ;;
        esac
    ''')
    n.rec('multipath', f'''\
        if [ "$1" = -a ]; then echo "/$2/" >> "{n.root}/etc/multipath/wwids"; fi
    ''')
    # the wait for paths runs without a pause
    n.rec('sleep')
    return n


def _record(node, target, startup='manual', auth='None', rt=5):
    with open(os.path.join(node.state, 'rec', target), 'w') as fh:
        fh.write(f'node.name = {target.split("@")[0]}\nnode.startup = {startup}\n'
                 f'node.session.auth.authmethod = {auth}\nnode.session.auth.username = node1\n'
                 f'node.session.auth.password = {SECRET}\nnode.session.timeo.replacement_timeout = {rt}\n')


def _run(node, call):
    out = node.run_text(T.script('san-setup'), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr), out.stdout


def test_read_tells_what_is_there_and_never_a_secret(node):
    _record(node, T0, auth='CHAP')
    with open(os.path.join(node.state, 'sessions'), 'w') as fh:
        fh.write(f'tcp: [1] {PORTALS[0]}:3260,1 {TARGET} (non-flash)\n')
    res, out = _run(node, T.san_setup('read', targets=[T0, T1], wwids=WWIDS, paths=PATHS))
    assert res['ok'], res
    assert res['initiator'] == 'iqn.2005-10.org.example:node1' and res['fcports'] == {'host7': '0x2100000e1e000001'}
    assert res['records'][T0] == {'present': True, 'auth': 'chap', 'startup': 'manual', 'rt': 5}
    assert res['records'][T1] == {'present': False, 'auth': 'unknown', 'startup': None, 'rt': None}
    assert res['sessions'] == {T0: 1, T1: 0} and res['listed'] == {HB[0]: True, DATA: False}
    assert res['maps'][DATA]['active'] == 2 and res['maps'][DATA]['size_bytes'] == SIZES[DATA]
    assert res['mpconf'] and len(res['mpconf']) == 64
    assert SECRET not in out and 'username' not in out
    assert not [c for c in node.called('iscsiadm') if ' -o show' not in c and c != '-m session']
    assert node.called('multipath') == []


def test_apply_makes_the_missing_records_logs_in_and_adds_the_wwids(node):
    _record(node, T0)
    res, _out = _run(node, T.san_setup('apply', targets=[T0, T1], rt={T0: 5, T1: 15}, wwids=WWIDS, paths=PATHS,
                                       fc_rescan=True))
    assert res['ok'], res
    assert res['added'] == {'records': [T1], 'wwids': [DATA]}
    assert res['logins'] == {T0: 'ok', T1: 'ok'} and res['rescanned'] == ['host7']
    with open(os.path.join(node.state, 'rec', T1)) as fh:
        rec = fh.read()
    assert 'node.startup = manual' in rec and 'node.session.timeo.replacement_timeout = 15' in rec
    calls = node.called('iscsiadm')
    made = [c for c in calls if '-o new' in c]
    assert made == [f'-m node -o new -T {TARGET} -p {PORTALS[1]}:3260 -I default']
    assert all('-I default' in c for c in calls if c.startswith('-m node'))
    assert not [c for c in calls if 'discovery' in c or '-m iface' in c]
    assert node.called('multipath') == [f'-a {DATA}']
    assert node.read('sys/class/scsi_host/host7/scan') == '- - -\n'
    assert node.read('var/lib/pegaprox-ocfs2/ocfs2-san-added') == f'record {T1}\nwwid {DATA}\n'
    assert node.read('etc/multipath.conf') == 'defaults {\n    find_multipaths strict\n}\n'


def test_the_note_takes_what_an_older_bundle_noted_along(node):
    node.f('var/lib/pegaprox/ocfs2-san-added', f'record {T0}\n')
    _record(node, T0)
    res, _out = _run(node, T.san_setup('apply', targets=[T0, T1], rt={T0: 5, T1: 15}, wwids=WWIDS, paths=PATHS))
    assert res['ok'], res
    note = 'var/lib/pegaprox-ocfs2/ocfs2-san-added'
    assert node.read(note) == f'record {T0}\nrecord {T1}\nwwid {DATA}\n'
    assert oct(os.stat(node.path(note)).st_mode & 0o777) == '0o644'
    assert not os.path.exists(node.path('var/lib/pegaprox/ocfs2-san-added'))


def test_on_a_node_with_the_package_a_racer_gets_nowhere_with_the_note(node, tmp_path):
    old = package_layout(node)
    v = victim(tmp_path / 'victim')
    _record(node, T0)
    with Racer(old, v) as racer:
        res, _out = _run(node, T.san_setup('apply', targets=[T0, T1], rt={T0: 5, T1: 15}, wwids=WWIDS,
                                           paths=PATHS))
    assert untouched(v), 'root wrote through the link the service user put in its directory'
    assert racer.swapped == [] and os.listdir(old) == []
    assert res['ok'] and node.read('var/lib/pegaprox-ocfs2/ocfs2-san-added') == f'record {T1}\nwwid {DATA}\n', res


def test_where_proxmox_ve_manages_multipath_it_adds_no_wwid(node):
    _record(node, T0)
    _record(node, T1)
    res, _out = _run(node, T.san_setup('apply', targets=[T0, T1], rt={T0: 5, T1: 5}, wwids=WWIDS, paths=PATHS,
                                       pve_multipath=True))
    assert res['ok'] and res['added'] == {'records': [], 'wwids': []}, res
    assert node.called('multipath') == []


def test_a_record_that_does_not_read_back_fails(node):
    node.flag('update-ignored')
    res, _out = _run(node, T.san_setup('apply', targets=[T0], rt={T0: 5}, wwids=WWIDS, paths=PATHS))
    assert not res['ok'] and 'does not read back' in res['error'], res


def test_a_login_that_fails_is_said_with_what_iscsiadm_said(node):
    _record(node, T0)
    node.flag('login-fail')
    res, _out = _run(node, T.san_setup('apply', targets=[T0], rt={T0: 5}, wwids=WWIDS, paths=PATHS))
    # the maps are there over the paths it has: the step ends ok and names the failed login
    assert res['logins'] == {T0: 24} and any('error (24)' in ln for ln in res['log']), res


def test_the_call_takes_only_the_domains_values():
    for kw in ({'targets': ['iqn.x@1.2.3.4:3260; reboot']}, {'wwids': []}, {'paths': {HB[0]: 9, DATA: 2}},
               {'paths': {HB[0]: 2}}):
        args = dict(targets=[T0], wwids=WWIDS, paths=PATHS)
        args.update(kw)
        with pytest.raises(T.StepError):
            T.san_setup('read', **args)
    with pytest.raises(T.StepError):
        T.san_setup('apply', targets=[T0], wwids=WWIDS, paths=PATHS)
    with pytest.raises(T.StepError):
        T.san_setup('discover', wwids=WWIDS, paths=PATHS)
    assert 'RT=' not in T.san_setup('read', targets=[T0], wwids=WWIDS, paths=PATHS).data
    assert f'RT={T0}#5' in T.san_setup('apply', targets=[T0], rt={T0: 5}, wwids=WWIDS, paths=PATHS).data


def test_a_short_map_after_apply_is_no_success():
    call = T.san_setup('apply', targets=[T0], rt={T0: 5}, wwids=[DATA], paths={DATA: 2})
    out = '\n'.join(['~~pp-ocfs2-step san-setup 1', f'login {T0} ok', f'map {DATA} dm-7 1 2 {SIZES[DATA]}',
                     '~~end pp-ocfs2-step san-setup ok']) + '\n'
    res = T.parse(call, 0, out)
    assert not res['ok'] and 'does not add up' in res['error']
