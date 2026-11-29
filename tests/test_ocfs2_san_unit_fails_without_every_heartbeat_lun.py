"""pegaprox-ocfs2-san (packaging/ocfs2/ocfs2-san) on a made-up node, through a real bash:

  * with every heartbeat LUN there it logs in the targets that have no session yet and ends 0;
    the session list is read once for all targets
  * a heartbeat LUN that is missing after the wait fails the unit, visibly, naming it
  * a by-id link that leads to a path device, to a map of another WWID or to something that
    is no block device counts as missing; so does a map of no size
  * a heartbeat LUN of another o2cb cluster, one without global heartbeat or one not
    formatted yet stops it
  * a domain.conf it cannot read whole is a failure, never "nothing to do"

MK Nov 2026
"""
import os

import pytest

from _ocfs2_node import CLUSTER, HB, PORTALS, TARGET, dm_of
from _ocfs2_scripts import ScriptNode


@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def test_with_every_heartbeat_lun_there_it_logs_in_and_ends_0(node):
    # one portal has its session already
    with open(os.path.join(node.state, 'sessions'), 'w') as fh:
        fh.write(f'tcp: [1] {PORTALS[0]}:3260,1 {TARGET} (non-flash)\n')
    out = node.run_file('ocfs2-san', wait=2)
    assert out.returncode == 0, out.stdout
    assert 'all 3 heartbeat LUNs' in out.stdout
    logins = [c for c in node.called('iscsiadm') if '--login' in c]
    assert logins == [f'-m node -T {TARGET} -p {PORTALS[1]}:3260 --login']
    assert node.called('mounted.ocfs2') == [f'-d /dev/disk/by-id/dm-uuid-mpath-{w}' for w in HB]


def test_the_session_list_is_read_once_for_all_targets(node):
    # a hanging iscsid costs the wait of one read, not one per target and past the login budget
    out = node.run_file('ocfs2-san', wait=2)
    assert out.returncode == 0, out.stdout
    calls = node.called('iscsiadm')
    assert [c for c in calls if '-m session' in c] == ['-m session']
    assert [c for c in calls if '--login' in c] == [f'-m node -T {TARGET} -p {p}:3260 --login' for p in PORTALS]


def test_a_missing_heartbeat_lun_fails_the_unit_after_the_wait(node):
    os.unlink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{HB[1]}'))
    out = node.run_file('ocfs2-san', wait=2)
    assert out.returncode == 1
    assert f'heartbeat LUNs still missing after 2s: {HB[1]}' in out.stdout


@pytest.mark.parametrize('how', ['path device', 'other map', 'no block device', 'no size'])
def test_a_link_that_does_not_lead_to_the_map_of_that_wwid_counts_as_missing(node, how):
    link = node.path(f'dev/disk/by-id/dm-uuid-mpath-{HB[0]}')
    dm = dm_of(1, HB[0])
    if how == 'path device':
        os.unlink(link)
        node.f('dev/sde', '')
        os.symlink('../../sde', link)
    elif how == 'other map':
        node.f(f'sys/block/{dm}/dm/uuid', f'mpath-{HB[2]}\n')
    elif how == 'no block device':
        node.flag(f'notblock-{dm}')
    else:
        node.f(f'sys/block/{dm}/size', '0\n')
    out = node.run_file('ocfs2-san', wait=2)
    assert out.returncode == 1 and f'still missing after 2s: {HB[0]}' in out.stdout


def test_a_heartbeat_lun_without_its_region_yet_stops_it(node):
    # an empty LUN before its mkfs: the domain job starts this unit only after the regions
    node.set_sb(HB[0])
    out = node.run_file('ocfs2-san', wait=2)
    assert out.returncode == 1 and f'heartbeat LUN {HB[0]} is no global heartbeat region of {CLUSTER}' in out.stdout


@pytest.mark.parametrize('row', [('o2cb', 'ppzzzzzzzzzz', 'G'), ('o2cb', CLUSTER, ''), ('pcmk', CLUSTER, 'G')])
def test_a_heartbeat_lun_of_another_cluster_or_mode_stops_it(node, row):
    node.set_sb(HB[2], row[0], row[1], row[2], 'A0000000000000000000000000000003', f'{CLUSTER}-hb3')
    out = node.run_file('ocfs2-san', wait=2)
    assert out.returncode == 1 and f'heartbeat LUN {HB[2]} is no global heartbeat region of {CLUSTER}' in out.stdout


@pytest.mark.parametrize('mutate, why', [
    (lambda t: t + 'EVIL=$(reboot)\n', 'which this version does not know'),
    (lambda t: t.replace('HA_MAINTENANCE=1', 'HA_MAINTENANCE=1; reboot'), 'not one'),
    (lambda t: t + f'CLUSTER={CLUSTER}\n', 'twice'),
    (lambda t: t.replace('FORMAT=1', 'FORMAT=2'), 'value for FORMAT that is not one'),
    (lambda t: t.replace('HB_WWIDS=', 'HB_WWIDS=,'), 'not one'),
    (lambda t: t.replace(f'TARGETS={TARGET}', f'TARGETS={TARGET} -p x'), 'not one'),
    (lambda t: t + 'just words\n', 'no KEY=value'),
    (lambda t: '', 'not in a format'),
])
def test_a_domain_conf_it_cannot_read_whole_is_a_failure(node, mutate, why):
    p = node.path('etc/pegaprox/ocfs2/domain.conf')
    with open(p) as fh:
        text = fh.read()
    with open(p, 'w') as fh:
        fh.write(mutate(text))
    out = node.run_file('ocfs2-san', wait=2)
    assert out.returncode == 1 and why in out.stdout, out.stdout
    assert node.called('iscsiadm') == []
    os.unlink(p)
    out = node.run_file('ocfs2-san', wait=2)
    assert out.returncode == 1 and 'is missing' in out.stdout
