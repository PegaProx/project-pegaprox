"""A portal of the domain's targets that has no iSCSI session on a node gets its login again,
and the status names it (packaging/ocfs2/ocfs2-san, ocfs2-retry; ocfs2_eval._path_health).

A node that booted before its array timed out both logins; iscsid gave up the first one and
its retry of the second came through, the region LUNs were there on that one path, the SAN
unit ended with success, and nothing logged in to the first portal again: the node ran on
one path of two for the rest of the day, and the status said "1 of 1 path(s)". Now:

  * the SAN unit, once the regions are checked, logs in each portal without a session again,
    up to three times within what the region wait left over, waits until multipathd holds
    the paths that brings, and logs what still has none without failing: the LUNs are there.
    A login that came through has the regions checked again on what it brought
  * pegaprox-ocfs2-retry does one round of that while o2cb runs and the SAN unit is enabled
  * the end line of a command that outlives its wait goes nowhere instead of into the
    journal as "printf: write error: Broken pipe" (systemd ignores SIGPIPE for its units)
  * the path items name the portal without a session, also where multipath counts every
    path it has as up

MK Dec 2026
"""
import os

import pytest

import _ocfs2_node as N
from _ocfs2_node import PORTALS, TARGET
from _ocfs2_pve import CID, seed_domain
from _ocfs2_scripts import PKG, ScriptNode
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_state

P0, P1 = f'{PORTALS[0]}:3260', f'{PORTALS[1]}:3260'


@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def _fail(node, portal, times):
    with open(os.path.join(node.state, f'loginfail-{portal}'), 'w') as fh:
        fh.write(f'{times}\n')


def _path(node, held=True):
    """The LUN device of session 9, the sid the made-up iscsiadm gives every login."""
    node.f('sys/class/iscsi_session/session9/device/target9:0:0/9:0:0:1/block/sdq/dev', '65:0\n')
    if held:
        node.f('sys/block/sdq/holders/dm-3', '')


def _logins(node):
    return [c.split(' -p ')[1].split(' ')[0] for c in node.called('iscsiadm') if '--login' in c]


def test_a_portal_the_boot_login_missed_is_logged_in_once_the_regions_are_checked(node):
    _fail(node, P1, 1)
    _path(node)
    out = node.run_file('ocfs2-san', wait=4)
    assert out.returncode == 0, out.stdout
    assert _logins(node) == [P0, P1, P1]
    assert f'login to {TARGET} at {P1} failed (exit 8)' in out.stdout
    said = f'logged in to {TARGET} at {P1}, which had no session'
    assert said in out.stdout and out.stdout.index(said) < out.stdout.index('region LUNs of')
    assert 'has no session' not in out.stdout and 'holds no map' not in out.stdout
    # the superblocks are read again once that login came through: it can bring a device
    assert node.called('mounted.ocfs2') == ['-d', '-d']


def test_a_new_path_multipathd_does_not_take_is_waited_for_and_named(node):
    _fail(node, P1, 1)
    _path(node, held=False)
    out = node.run_file('ocfs2-san', wait=4)
    assert out.returncode == 0, out.stdout
    assert 'multipathd holds no map over sdq yet' in out.stdout


def test_a_portal_that_stays_away_is_tried_three_times_and_fails_nothing(node):
    _fail(node, P1, 99)
    out = node.run_file('ocfs2-san', wait=8)
    assert out.returncode == 0, out.stdout
    assert _logins(node) == [P0] + [P1] * 4
    assert out.stdout.count(f'login to {TARGET} at {P1} failed again (exit 8)') == 3
    assert (f'{TARGET} at {P1} has no session: the LUNs run on fewer paths here until pegaprox-ocfs2-retry '
            f'logs it in') in out.stdout
    assert 'all 3 region LUNs' in out.stdout


def test_the_end_line_of_a_login_that_outlives_its_wait_breaks_no_pipe(node):
    st = node.state
    # the second login to the second portal answers after the wait gave up on it
    node.rec('iscsiadm', f'''\
        case "$*" in
          *"-m session"*) [ -f "{st}/sessions" ] && cat "{st}/sessions" || exit 21 ;;
          *"{P1}"*) if [ -e "{st}/once" ]; then sleep 6; else : > "{st}/once"; fi; exit 8 ;;
          *--login*) echo "tcp: [1] {P0},1 {TARGET} (non-flash)" >> "{st}/sessions" ;;
        esac
    ''')
    # what systemd does for a unit: SIGPIPE ignored, so a write to a closed pipe fails with EPIPE
    out = node.run_text(f"trap '' PIPE; exec bash {os.path.join(PKG, 'ocfs2-san')}",
                        env={'PEGAPROX_OCFS2_WAIT': '3'})
    assert out.returncode == 0, out.stdout + out.stderr
    assert f'login to {TARGET} at {P1} failed again (exit 124)' in out.stdout
    assert 'Broken pipe' not in out.stderr and 'write error' not in out.stderr, out.stderr


def test_the_portals_round_of_the_retry_logs_in_once(node):
    with open(os.path.join(node.state, 'sessions'), 'w') as fh:
        fh.write(f'tcp: [1] {P0},1 {TARGET} (non-flash)\n')
    _path(node)
    out = node.run_file('ocfs2-san', 'portals', wait=3)
    assert out.returncode == 0 and _logins(node) == [P1], out.stdout
    assert f'logged in to {TARGET} at {P1}, which had no session' in out.stdout
    # nothing missing: a list and no login
    out = node.run_file('ocfs2-san', 'portals', wait=3)
    assert out.returncode == 0 and _logins(node) == [P1] and out.stdout == ''
    os.unlink(os.path.join(node.state, 'sessions'))
    _fail(node, P0, 99)
    _fail(node, P1, 99)
    out = node.run_file('ocfs2-san', 'portals', wait=3)
    assert out.returncode == 0 and _logins(node) == [P1, P0, P1], out.stdout
    assert out.stdout.count('has no session') == 2


def _installed_san(node):
    node.f('usr/lib/pegaprox/ocfs2-san', f'#!/bin/sh\necho "$*" >> "{node.calls}/installed-san"\n')
    os.chmod(node.path('usr/lib/pegaprox/ocfs2-san'), 0o755)


def _san_calls(node):
    p = os.path.join(node.calls, 'installed-san')
    return open(p).read().splitlines() if os.path.exists(p) else []


@pytest.mark.parametrize('how,want', [('running', ['portals']), ('san disabled', []), ('o2cb down', [])])
def test_the_retry_logs_in_portals_only_while_the_domain_runs_here(node, how, want):
    _installed_san(node)
    if how == 'san disabled':
        node.set_unit('pegaprox-ocfs2-san.service', 'disabled', 'active')
    elif how == 'o2cb down':
        node.set_unit('o2cb.service', 'enabled', 'failed')
        node.flag('fail-o2cb.service')
    node.run_file('ocfs2-retry')
    assert [c for c in _san_calls(node) if not c.startswith('rescan')] == want


# --- the status ---------------------------------------------------------------------------------

GOOD = {'pve': '9.3.1', 'fw': N.cluster_fw()}


def _dom(*portals):
    return dict(N.DOMAIN, targets=[f'{TARGET}@{p}' for p in portals])


def _check(probes, dom):
    return E.health(dom, probes, storages=N.STORAGES, cluster_nodes=N.CLUSTER_NODES)


def test_a_node_left_on_one_path_names_the_portal_without_a_session():
    # node2 as pve2 was: the session to the second portal never came, one path per LUN
    sessions = [(TARGET, PORTALS[0], 'default', 1), (N.LVM_TARGET, PORTALS[0], 'default', 2)]
    probes = N.domain(per_node={2: {'paths': 1, 'override': {'iscsi': N.iscsiadm_text(2, sessions)}}}, **GOOD)
    res = _check(probes, _dom(P0, P1))
    items = [i for i in res['items'] if i['code'] in ('heartbeat_lun_degraded', 'paths_degraded')]
    assert {i['node'] for i in items} == {'node2'} and len(items) == len(N.HB) + 1
    for i in items:
        assert i['portals'] == [f'{TARGET}@{P1}'] and i['severity'] == 'warning'
        assert f"{i['wwid']} runs on 1 of 1 path(s) on node2; it has no iSCSI session to {TARGET} at {P1}" in i['message']
        assert f'iscsiadm -m node -T {TARGET} -p {P1} --login' in i['message']
    # without targets (a domain PegaProx found) the item is what it was
    res = _check(probes, N.DOMAIN)
    items = [i for i in res['items'] if i['code'] in ('heartbeat_lun_degraded', 'paths_degraded')]
    assert len(items) == len(N.HB) + 1 and all('portals' not in i and 'iSCSI session' not in i['message']
                                               for i in items)


def test_a_lun_on_fewer_paths_than_portals_is_degraded_even_on_two():
    res = _check(N.domain(**GOOD), _dom(P0, P1, '192.0.2.52:3260'))
    items = [i for i in res['items'] if i['code'] in ('heartbeat_lun_degraded', 'paths_degraded')]
    assert len(items) == 3 * (len(N.HB) + 1) and {i['severity'] for i in items} == {'warning'}
    assert all('runs on 2 of 2 path(s)' in i['message'] and f'{TARGET} at 192.0.2.52:3260' in i['message']
               for i in items)
    assert not [i for i in _check(N.domain(**GOOD), _dom(P0, P1))['items']
                if i['code'] in ('heartbeat_lun_degraded', 'paths_degraded')]


def test_sessions_that_cannot_be_read_are_unknown_where_the_domain_has_targets():
    probes = N.domain(per_node={3: {'override': {'iscsi': ['Target: not-an-iqn (non-flash)']}}}, **GOOD)
    res = _check(probes, _dom(P0, P1))
    assert ('node3', 'iSCSI sessions') in {(u['node'], u['what']) for u in res['unknown']}
    assert not [u for u in _check(probes, N.DOMAIN)['unknown'] if u['what'] == 'iSCSI sessions']


def test_the_status_loop_hands_the_domains_targets_to_the_path_items(db):
    seed_domain()
    ocfs2_state.update_domain(N.CLUSTER, CID, targets=[f'{TARGET}@{P0}', f'{TARGET}@{P1}'])
    (d,) = ocfs2_state.list_domains(CID)
    assert H._managed_target(d)['domain']['targets'] == [f'{TARGET}@{P0}', f'{TARGET}@{P1}']


def test_a_copy_of_a_region_lun_a_late_login_brings_stops_the_node(node):
    # MK Dec 2026 - the region checks read the superblocks before the logins of the portals the
    # boot missed; a device carrying a region that only such a login brought went to o2cb unseen
    _fail(node, P1, 1)
    _path(node)
    real = os.path.join(node.bin, 'iscsiadm.stub')
    os.rename(os.path.join(node.bin, 'iscsiadm'), real)
    with open(os.path.join(node.bin, 'iscsiadm'), 'w') as fh:
        fh.write(f'''#!/bin/sh
"{real}" "$@"; rc=$?
case "$*" in
  *"{P1}"*--login*) [ "$rc" != 0 ] || echo "/dev/sdz  o2cb   {N.CLUSTER}  G  {N.REGIONS[1]}  {N.CLUSTER}-hb2" > "{node.state}/sb-extra" ;;
esac
exit "$rc"
''')
    os.chmod(os.path.join(node.bin, 'iscsiadm'), 0o755)
    out = node.run_file('ocfs2-san', wait=4)
    assert out.returncode == 1, out.stdout
    assert f'logged in to {TARGET} at {P1}, which had no session' in out.stdout
    assert 'also sits on /dev/sdz, which is no path of' in out.stdout and 'all 3 region LUNs' not in out.stdout
