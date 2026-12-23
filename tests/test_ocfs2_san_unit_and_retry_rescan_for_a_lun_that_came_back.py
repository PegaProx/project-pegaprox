"""A LUN the array maps again after the node logged in shows up only after a rescan of the
sessions: the SAN unit and the retry run it, through a real bash on a made-up node.

  * while a region LUN is missing the SAN unit rescans each session to a target of the
    domain, never one to another target, and finds the LUN that the rescan brought
  * the rescan stays inside the region wait and leaves time for the map; a node without a
    session says so instead of failing on it
  * "ocfs2-san rescan <wwid>..." rescans only when one of them, or a region LUN, has no map
  * the retry runs it for a datastore whose LUN has no map, before it starts the unit, and
    not for one whose map is there

MK Dec 2026
"""
import os

import pytest

from _ocfs2_node import DATA, HB, LVM_TARGET, PORTALS, TARGET, dm_of
from _ocfs2_scripts import STOREID, ScriptNode

SESSIONS = (f'tcp: [1] {PORTALS[0]}:3260,1 {TARGET} (non-flash)\n'
            f'tcp: [2] 192.0.2.60:3260,1 {LVM_TARGET} (non-flash)\n'
            f'tcp: [3] {PORTALS[1]}:3260,1 {TARGET} (non-flash)\n')


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    with open(os.path.join(n.state, 'sessions'), 'w') as fh:
        fh.write(SESSIONS)
    return n


def _gone(node, wwid):
    """The LUN is unmapped; a rescan of session 1 or 3 brings its map back."""
    link = node.path(f'dev/disk/by-id/dm-uuid-mpath-{wwid}')
    os.unlink(link)
    st = node.state
    node.rec('iscsiadm', f'''\
        case "$*" in
          *--rescan*)
            case "$*" in
              *"-r 1 "*|*"-r 3 "*) [ -e "{st}/stay-gone" ] || ln -sfn ../../{dm_of(1, wwid)} "{link}" ;;
            esac ;;
          *"-m session"*) [ -f "{st}/sessions" ] && cat "{st}/sessions" || exit 21 ;;
          *--login*) exit 0 ;;
        esac
    ''')


def _rescans(node):
    return [c for c in node.called('iscsiadm') if '--rescan' in c]


def test_the_san_unit_rescans_the_domains_sessions_and_finds_the_lun_that_came_back(node):
    _gone(node, HB[1])
    out = node.run_file('ocfs2-san', wait=6)
    assert out.returncode == 0, out.stdout
    assert 'all 3 region LUNs' in out.stdout
    assert _rescans(node) == ['-m session -r 1 --rescan', '-m session -r 3 --rescan']
    assert f"rescanned 2 iSCSI session(s) of the domain's targets for {HB[1]}" in out.stdout


def test_a_lun_that_a_rescan_does_not_bring_still_fails_the_unit(node):
    _gone(node, HB[1])
    node.flag('stay-gone')
    out = node.run_file('ocfs2-san', wait=6)
    assert out.returncode == 1 and f'region LUNs still missing after 6s: {HB[1]}' in out.stdout
    # one rescan at the first miss, none in the part of the wait that is left for the map
    assert len(_rescans(node)) == 2


def test_without_a_session_it_says_so_and_waits_on(node):
    _gone(node, HB[1])
    os.unlink(os.path.join(node.state, 'sessions'))
    out = node.run_file('ocfs2-san', wait=6)
    assert out.returncode == 1 and f'no iSCSI session to rescan for {HB[1]}' in out.stdout
    assert _rescans(node) == []


def test_the_rescan_for_the_retry_runs_only_for_a_lun_without_its_map(node):
    out = node.run_file('ocfs2-san', 'rescan', DATA)
    assert out.returncode == 0, out.stdout
    assert _rescans(node) == []
    _gone(node, DATA)
    out = node.run_file('ocfs2-san', 'rescan', DATA, 'not a wwid!')
    assert out.returncode == 0, out.stdout
    assert _rescans(node) == ['-m session -r 1 --rescan', '-m session -r 3 --rescan']
    assert 'is no WWID, it is not looked for' in out.stdout
    assert os.path.islink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{DATA}'))


def _san_stub(node):
    """The installed SAN script as the retry calls it: it notes its arguments, and whether
    the datastore was mounted by then."""
    node.f('usr/lib/pegaprox/ocfs2-san', f'''#!/bin/sh
grep -q "^/mnt/pve/{STOREID} " "{node.state}/mounts" && m=mounted || m=unmounted
printf '%s %s\\n' "$*" "$m" >> "{node.calls}/installed-san"
''')
    os.chmod(node.path('usr/lib/pegaprox/ocfs2-san'), 0o755)


def _san_calls(node):
    p = os.path.join(node.calls, 'installed-san')
    return open(p).read().splitlines() if os.path.exists(p) else []


def test_the_retry_rescans_for_a_datastore_whose_lun_has_no_map_before_it_starts_it(node):
    _san_stub(node)
    node.set_mounts([('/etc/pve', 'fuse')])
    os.unlink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{DATA}'))
    out = node.run_file('ocfs2-retry')
    # the portals without a session once the mounts are done
    assert _san_calls(node) == [f'rescan {DATA} unmounted', 'portals mounted'], out.stdout
    assert f'restart pegaprox-ocfs2@{STOREID}.service' in node.called('systemctl')


def test_the_retry_leaves_the_sessions_alone_where_the_map_is_there(node):
    _san_stub(node)
    node.set_mounts([('/etc/pve', 'fuse')])
    out = node.run_file('ocfs2-retry')
    assert out.returncode == 0, out.stdout
    assert _san_calls(node) == ['portals mounted']
    assert f'restart pegaprox-ocfs2@{STOREID}.service' in node.called('systemctl')


def test_a_datastore_disabled_during_the_rescan_is_not_started(node):
    # MK Dec 2026 - a removal or an offline hold disables the unit while the rescan runs; a
    # disabled unit still takes an explicit restart
    node.f('usr/lib/pegaprox/ocfs2-san', f'''#!/bin/sh
printf '%s\\n' "$*" >> "{node.calls}/installed-san"
[ "$1" != rescan ] || echo "disabled inactive" > "{node.state}/units/pegaprox-ocfs2@{STOREID}.service"
''')
    os.chmod(node.path('usr/lib/pegaprox/ocfs2-san'), 0o755)
    node.set_mounts([('/etc/pve', 'fuse')])
    os.unlink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{DATA}'))
    out = node.run_file('ocfs2-retry')
    assert f'{STOREID} was disabled during the rescan, it is not started' in out.stdout, out.stdout
    assert [c for c in node.called('systemctl') if c.startswith('restart pegaprox-ocfs2@')] == []


def test_o2cb_disabled_while_the_san_unit_ran_again_is_not_started(node):
    # MK Dec 2026 - the new run of the SAN unit blocks for up to its whole wait; a teardown that
    # disabled o2cb meanwhile is seen before the start
    node.set_unit('o2cb.service', 'enabled', 'failed')
    real = os.path.join(node.bin, 'systemctl.stub')
    os.rename(os.path.join(node.bin, 'systemctl'), real)
    with open(os.path.join(node.bin, 'systemctl'), 'w') as fh:
        fh.write(f'''#!/bin/sh
if [ "$*" = "restart pegaprox-ocfs2-san.service" ]; then
    echo "disabled failed" > "{node.state}/units/o2cb.service"
fi
exec "{real}" "$@"
''')
    os.chmod(os.path.join(node.bin, 'systemctl'), 0o755)
    out = node.run_file('ocfs2-retry')
    assert out.returncode == 1 and 'disabled while the SAN unit ran' in out.stdout, out.stdout
    calls = node.called('systemctl')
    assert 'restart pegaprox-ocfs2-san.service' in calls
    assert [c for c in calls if c.startswith('start ')] == []
