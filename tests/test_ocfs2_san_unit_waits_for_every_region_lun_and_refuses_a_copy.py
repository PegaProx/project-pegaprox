"""pegaprox-ocfs2-san (packaging/ocfs2/ocfs2-san) on a made-up node, through a real bash:

  * with every region LUN there it logs in the targets that have no session yet and ends 0;
    the session list is read once for all targets, the superblocks once for all devices
  * a region LUN that is missing after the wait fails the unit, visibly, naming it, a data
    LUN that is a region as much as a small heartbeat LUN
  * a by-id link that leads to a path device, to a map of another WWID or to something that
    is no block device counts as missing; so does a map of no size
  * a region LUN of another o2cb cluster, one without global heartbeat or one not formatted
    yet stops it; with domain.conf in format 2 so does one carrying another UUID
  * the same region on a device that is neither its map nor a path of it is a copy of the
    LUN, and o2cb finds regions by UUID: it stops the node; so does a superblock list too
    long to read whole
  * a region in cluster.conf that no LUN of domain.conf carries stops it
  * with format 2 only the LUNs whose region cluster.conf names are waited for: the
    domain.conf of a region change still names a region it drops because its LUN died,
    and that must not keep a node out that already has the cluster.conf without it
  * format 1 is still read; a domain.conf it cannot read whole is a failure, never "nothing
    to do"
  * "live", o2cb's ExecStartPost, ends 0 only once every region of cluster.conf has its
    device and its heartbeat thread in configfs

MK Dec 2026
"""
import os

import pytest

from _ocfs2_node import CLUSTER, DATA, DATA_UUID, HB, NODES, PORTALS, REGIONS, TARGET, THICK, dm_of
from _ocfs2_scripts import DOMAIN_ROW, ScriptNode, domain_conf_v2
from pegaprox.core import ocfs2_files as F

NODE_ROWS = [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in NODES.items()]
HEX = '0' * 64


@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def _data_regions(node, uuids=None, conf_regions=None):
    """The datastore LUN as the first of three regions, in format 2"""
    wwids = [DATA, HB[0], HB[1]]
    uuids = uuids or [DATA_UUID, REGIONS[0], REGIONS[1]]
    node.f('etc/pegaprox/ocfs2/domain.conf', domain_conf_v2(wwids, uuids, HEX, HEX,
                                                            targets=[f'{TARGET}@{PORTALS[0]}:3260']))
    node.f('etc/ocfs2/cluster.conf', F.cluster_conf(CLUSTER, NODE_ROWS, conf_regions or [DATA_UUID, REGIONS[0],
                                                                                         REGIONS[1]]))


def _san(node, *args):
    return node.run_file('ocfs2-san', *args, wait=2)


def test_with_every_region_lun_there_it_logs_in_and_ends_0(node):
    # one portal has its session already
    with open(os.path.join(node.state, 'sessions'), 'w') as fh:
        fh.write(f'tcp: [1] {PORTALS[0]}:3260,1 {TARGET} (non-flash)\n')
    out = _san(node)
    assert out.returncode == 0, out.stdout
    assert 'all 3 region LUNs' in out.stdout
    logins = [c for c in node.called('iscsiadm') if '--login' in c]
    assert logins == [f'-m node -T {TARGET} -p {PORTALS[1]}:3260 --login']
    # one read of every superblock, not one per LUN
    assert node.called('mounted.ocfs2') == ['-d']


def test_the_session_list_is_read_once_for_all_targets(node):
    # a hanging iscsid costs the wait of one read, not one per target and past the login budget
    out = _san(node)
    assert out.returncode == 0, out.stdout
    calls = node.called('iscsiadm')
    first = next(i for i, c in enumerate(calls) if '--login' in c)
    assert [c for c in calls[:first] if '-m session' in c] == ['-m session']
    assert [c for c in calls if '--login' in c] == [f'-m node -T {TARGET} -p {p}:3260 --login' for p in PORTALS]
    # one more list at the end finds both sessions: no login again
    assert [c for c in calls[first:] if '-m session' in c] == ['-m session']


def test_a_missing_region_lun_fails_the_unit_after_the_wait(node):
    os.unlink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{HB[1]}'))
    out = _san(node)
    assert out.returncode == 1
    assert f'region LUNs still missing after 2s: {HB[1]}' in out.stdout


def test_a_data_lun_is_a_region_like_any_other(node):
    _data_regions(node)
    out = _san(node)
    assert out.returncode == 0 and 'all 3 region LUNs' in out.stdout, out.stdout
    os.unlink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{DATA}'))
    out = _san(node)
    assert out.returncode == 1 and f'region LUNs still missing after 2s: {DATA}' in out.stdout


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
    out = _san(node)
    assert out.returncode == 1 and f'still missing after 2s: {HB[0]}' in out.stdout


def test_a_region_lun_without_its_region_yet_stops_it(node):
    # an empty LUN before its mkfs: the domain job starts this unit only after the regions
    node.set_sb(HB[0])
    out = _san(node)
    assert out.returncode == 1 and f'region LUN {HB[0]} is no global heartbeat region of {CLUSTER}' in out.stdout


@pytest.mark.parametrize('row', [('o2cb', 'ppzzzzzzzzzz', 'G'), ('o2cb', CLUSTER, ''), ('pcmk', CLUSTER, 'G')])
def test_a_region_lun_of_another_cluster_or_mode_stops_it(node, row):
    node.set_sb(HB[2], row[0], row[1], row[2], REGIONS[2], f'{CLUSTER}-hb3')
    out = _san(node)
    assert out.returncode == 1 and f'region LUN {HB[2]} is no global heartbeat region of {CLUSTER}' in out.stdout


def test_a_region_lun_with_another_uuid_than_domain_conf_names_stops_it(node):
    _data_regions(node, uuids=[DATA_UUID, REGIONS[1], REGIONS[0]],
                  conf_regions=[DATA_UUID, REGIONS[1], REGIONS[0]])
    out = _san(node)
    assert out.returncode == 1, out.stdout
    assert f'region LUN {HB[0]} carries {REGIONS[0]}, expected {REGIONS[1]}' in out.stdout
    # format 1 has no UUIDs to hold the LUNs against: the same LUNs pass there
    node.f('etc/pegaprox/ocfs2/domain.conf', '\n'.join([
        F.HEADER, 'FORMAT=1', f'CLUSTER={CLUSTER}', f'HB_WWIDS={DATA},{HB[0]},{HB[1]}', 'TARGETS=',
        'HA_MAINTENANCE=1', f'CONF_SHA256={HEX}', f'CONFIGFS_SHA256={HEX}', 'HELD=']) + '\n')
    assert _san(node).returncode == 0


@pytest.mark.parametrize('extra, dev', [
    # a snapshot of the LUN presented to the node as a LUN of its own
    (lambda n: f'/dev/sdz  o2cb   {CLUSTER}  G  {REGIONS[1]}  {CLUSTER}-hb2\n', '/dev/sdz'),
    # the same region on the map of another LUN
    (lambda n: f'/dev/mapper/{THICK}  o2cb   {CLUSTER}  G  {REGIONS[0]}  {CLUSTER}-hb1\n', f'/dev/mapper/{THICK}'),
])
def test_a_copy_of_a_region_lun_on_another_device_stops_the_node(node, extra, dev):
    with open(os.path.join(node.state, 'sb-extra'), 'w') as fh:
        fh.write(extra(node))
    out = _san(node)
    assert out.returncode == 1, out.stdout
    assert f'also sits on {dev}, which is no path of' in out.stdout and 'a copy of the LUN' in out.stdout
    # the map itself and every path of it are the LUN, not a copy
    os.unlink(os.path.join(node.state, 'sb-extra'))
    assert _san(node).returncode == 0


def test_a_superblock_list_longer_than_it_reads_stops_the_node(node):
    # MK Dec 2026 - a list cut at what the unit keeps passed as whole: a copy of a region LUN
    # past the cut was never looked at. Here 16000 other OCFS2 devices come before the copy
    rows = ''.join(f'/dev/sdx{i}  o2cb   ppzzzzzzzzzz  G  {i:032X}  other{i}\n' for i in range(16000))
    with open(os.path.join(node.state, 'sb-extra'), 'w') as fh:
        fh.write(rows + f'/dev/sdz  o2cb   {CLUSTER}  G  {REGIONS[1]}  {CLUSTER}-hb2\n')
    out = _san(node)
    assert out.returncode == 1 and 'fill more than 1 MiB of lines' in out.stdout, out.stdout[-400:]


def test_a_copy_of_a_data_region_stops_it_as_well(node):
    _data_regions(node)
    with open(os.path.join(node.state, 'sb-extra'), 'w') as fh:
        fh.write(f'/dev/sdy  o2cb   {CLUSTER}  G  {DATA_UUID}  ocfsdata\n')
    out = _san(node)
    assert out.returncode == 1 and f'region {DATA_UUID} also sits on /dev/sdy, which is no path of {DATA}' in out.stdout


def test_two_region_luns_with_one_region_stop_it(node):
    # format 1 names no UUIDs: a LUN that was cloned from another region LUN still shows
    node.set_sb(HB[1], 'o2cb', CLUSTER, 'G', REGIONS[0], f'{CLUSTER}-hb1')
    out = _san(node)
    assert out.returncode == 1, out.stdout
    assert f'region LUNs {HB[0]} and {HB[1]} carry the same region {REGIONS[0]}' in out.stdout


def test_a_region_of_cluster_conf_that_no_lun_carries_stops_it(node):
    extra = 'B' * 32
    node.f('etc/ocfs2/cluster.conf', F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS + [extra]))
    out = _san(node)
    assert out.returncode == 1 and f'cluster.conf names region {extra}, which no LUN of domain.conf carries' in out.stdout
    # a region of another cluster in the same file is not this domain's
    text = F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS) + f'heartbeat:\n\tcluster = ppother000000\n\tregion = {extra}\n\n'
    node.f('etc/ocfs2/cluster.conf', text)
    assert _san(node).returncode == 0
    # a domain.conf with more LUNs than cluster.conf, as during a change, is fine
    node.f('etc/ocfs2/cluster.conf', F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS[:2]))
    assert _san(node).returncode == 0


def test_a_superblock_scan_that_does_not_end_is_a_failure(node):
    node.flag('sbscan-fail')
    out = _san(node)
    assert out.returncode == 1 and 'the OCFS2 superblocks of this node could not be read (exit 1)' in out.stdout


@pytest.mark.parametrize('mutate, why', [
    (lambda t: t + 'EVIL=$(reboot)\n', 'which this version does not know'),
    (lambda t: t.replace('HA_MAINTENANCE=1', 'HA_MAINTENANCE=1; reboot'), 'not one'),
    (lambda t: t + f'CLUSTER={CLUSTER}\n', 'twice'),
    (lambda t: t.replace('FORMAT=1', 'FORMAT=3'), 'value for FORMAT that is not one'),
    (lambda t: t.replace('HB_WWIDS=', 'HB_WWIDS=,'), 'not one'),
    (lambda t: t.replace(f'TARGETS={TARGET}', f'TARGETS={TARGET} -p x'), 'not one'),
    (lambda t: t + 'just words\n', 'no KEY=value'),
    (lambda t: '', 'not in a format'),
    # the keys of format 2 in a file of format 1, and a format 2 file without its UUIDs
    (lambda t: t + f'REGION_UUIDS={",".join(REGIONS)}\n', 'is in format 1 and has keys of format 2'),
    (lambda t: t.replace('CONF_SHA256=', 'CONF_SHA256=' + HEX + ','), 'is in format 1 and has keys of format 2'),
    (lambda t: t.replace('FORMAT=1', 'FORMAT=2'), 'names no region UUIDs'),
    (lambda t: t.replace('FORMAT=1', 'FORMAT=2') + f'REGION_UUIDS={REGIONS[0]}\n',
     'names 3 region LUNs and 1 region UUIDs'),
    (lambda t: t.replace('FORMAT=1', 'FORMAT=2') + 'REGION_UUIDS=a0000000000000000000000000000001\n', 'not one'),
    (lambda t: t.replace('FORMAT=1', 'FORMAT=2').replace('CONF_SHA256=', f'CONF_SHA256={HEX},{HEX},')
     + f'REGION_UUIDS={",".join(REGIONS)}\n', 'not one'),
])
def test_a_domain_conf_it_cannot_read_whole_is_a_failure(node, mutate, why):
    p = node.path('etc/pegaprox/ocfs2/domain.conf')
    with open(p) as fh:
        text = fh.read()
    with open(p, 'w') as fh:
        fh.write(mutate(text))
    out = _san(node)
    assert out.returncode == 1 and why in out.stdout, out.stdout
    assert node.called('iscsiadm') == []
    os.unlink(p)
    out = _san(node)
    assert out.returncode == 1 and 'is missing' in out.stdout


def test_a_format_2_domain_conf_with_two_hashes_is_read(node):
    node.f('etc/pegaprox/ocfs2/domain.conf', domain_conf_v2(HB, REGIONS, [HEX, '1' * 64], [HEX, '2' * 64],
                                                            targets=[f'{TARGET}@{PORTALS[0]}:3260']))
    out = _san(node)
    assert out.returncode == 0 and 'all 3 region LUNs' in out.stdout, out.stdout


def test_a_region_dropped_because_its_lun_died_keeps_no_node_out_during_the_change(node):
    # four regions, the third LUN dead: Repair regions drops it. The nodes get the cluster.conf
    # without it and the domain.conf of the way there, which still names its LUN
    four = dict(DOMAIN_ROW, regions=DOMAIN_ROW['regions'] + [{'wwid': DATA, 'uuid': DATA_UUID, 'role': 'data',
                                                              'position': 4}])
    three = dict(four, regions=[r for r in four['regions'] if r['wwid'] != HB[2]])
    files = F.domain_files(four, fmt=2, transition_to=three)
    assert f"HB_WWIDS={','.join(HB + [DATA])}\n" in files[F.DOMAIN_CONF]
    node.f('etc/pegaprox/ocfs2/domain.conf', files[F.DOMAIN_CONF])
    node.f('etc/ocfs2/cluster.conf', files[F.CLUSTER_CONF])
    os.unlink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{HB[2]}'))
    out = _san(node)
    assert out.returncode == 0 and 'all 3 region LUNs' in out.stdout, out.stdout
    assert f'region LUN {HB[2]} carries {REGIONS[2]}, which cluster.conf does not name' in out.stdout
    # a node still on the cluster.conf with that region needs the LUN: o2cb would start it
    node.f('etc/ocfs2/cluster.conf', F.domain_files(four)[F.CLUSTER_CONF])
    out = _san(node)
    assert out.returncode == 1 and f'region LUNs still missing after 2s: {HB[2]}' in out.stdout, out.stdout


@pytest.mark.parametrize('regions', [[], ['C' * 32]])
def test_a_cluster_conf_with_none_of_the_region_luns_stops_it_before_any_login(node, regions):
    node.f('etc/pegaprox/ocfs2/domain.conf', domain_conf_v2(HB, REGIONS, HEX, HEX,
                                                            targets=[f'{TARGET}@{PORTALS[0]}:3260']))
    node.f('etc/ocfs2/cluster.conf', F.cluster_conf(CLUSTER, NODE_ROWS, regions))
    out = _san(node)
    assert out.returncode == 1, out.stdout
    assert f'cluster.conf names no region of {CLUSTER} that a LUN of domain.conf carries' in out.stdout
    assert node.called('iscsiadm') == []


# --- live: o2cb's ExecStartPost ------------------------------------------------------------

def _region(node, r, key, value):
    node.f(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/{r}/{key}', value)


def test_live_ends_0_once_every_region_of_cluster_conf_heartbeats(node):
    out = _san(node, 'live')
    assert out.returncode == 0 and 'runs on all 3 regions' in out.stdout, out.stdout
    # nothing logged in, nothing scanned: o2cb is starting, the LUNs were checked before
    assert node.called('iscsiadm') == [] and node.called('mounted.ocfs2') == []


@pytest.mark.parametrize('setup', [
    lambda n: _region(n, REGIONS[1], 'pid', '\n'),
    lambda n: _region(n, REGIONS[1], 'dev', '\n'),
    lambda n: os.unlink(n.path(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/{REGIONS[1]}/pid')),
    lambda n: os.rename(n.path(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/{REGIONS[1]}'),
                        n.path(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/gone')),
])
def test_live_fails_o2cb_while_a_region_does_not_heartbeat(node, setup):
    # o2cb.init online exits 0 with a region device missing and no region up
    setup(node)
    out = _san(node, 'live')
    assert out.returncode == 1, out.stdout
    assert f'after 2s the heartbeat of {CLUSTER} does not run on {REGIONS[1]}' in out.stdout


def test_live_waits_for_a_region_that_comes_up_late(node):
    _region(node, REGIONS[2], 'pid', '\n')
    # the region's thread starts while the check waits
    node.rec('sleep', f'echo 4223 > "{node.path(f"sys/kernel/config/cluster/{CLUSTER}/heartbeat/{REGIONS[2]}/pid")}"\n')
    out = _san(node, 'live')
    assert out.returncode == 0 and 'runs on all 3 regions' in out.stdout, out.stdout
    assert node.called('sleep') == ['2']


def test_live_takes_the_regions_of_cluster_conf_not_of_domain_conf(node):
    # a region cluster.conf does not name is not waited for; one it names is
    node.f('etc/ocfs2/cluster.conf', F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS[:2]))
    _region(node, REGIONS[2], 'pid', '\n')
    assert _san(node, 'live').returncode == 0
    node.f('etc/ocfs2/cluster.conf', F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS + ['C' * 32]))
    out = _san(node, 'live')
    assert out.returncode == 1 and f'does not run on {REGIONS[2]} {"C" * 32}' in out.stdout, out.stdout


def test_live_without_a_region_in_cluster_conf_is_no_running_heartbeat(node):
    node.f('etc/ocfs2/cluster.conf', F.cluster_conf(CLUSTER, NODE_ROWS, []))
    out = _san(node, 'live')
    assert out.returncode == 1 and 'cluster.conf names no region' in out.stdout
    os.unlink(node.path('etc/ocfs2/cluster.conf'))
    out = _san(node, 'live')
    assert out.returncode == 1 and 'cluster.conf cannot be read' in out.stdout


def test_an_argument_it_does_not_know_is_refused(node):
    out = _san(node, 'start')
    assert out.returncode == 2 and node.called('iscsiadm') == []
