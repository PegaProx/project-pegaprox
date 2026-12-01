"""The region step (ocfs2_steps.region_add, region_remove) through a real bash on a made-up
node whose o2cb and o2cb.init are stubs that keep cluster.conf and configfs.

Neither o2cb remove-heartbeat nor o2cb.init online says by its exit code what happened. So
the step refuses a removal of a region the kernel pins (a mount and 3 or fewer regions)
before it changes anything; refuses an online while a region cluster.conf keeps has no map
on the node (o2cb.init online would stop every heartbeat there and still exit 0); compares
what runs before and after the online - a region it should keep and lost fails the step, an
added one that does not start fails it, one the kernel kept after the removal goes back into
cluster.conf by its UUID and fails it. The answer's facts stay readable when it fails.

MK Dec 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import CLUSTER, HB, REGIONS
from _ocfs2_scripts import ScriptNode

CONF = 'etc/ocfs2/cluster.conf'
CFG = f'sys/kernel/config/cluster/{CLUSTER}/heartbeat'
DBG = 'sys/kernel/debug/o2hb'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    st, root = n.state, n.root
    # o2cb: add-heartbeat by device (its UUID from the superblock) or by UUID appends a
    # stanza, remove-heartbeat drops one in place
    n.rec('o2cb', f'''\
        conf="{root}/{CONF}"
        case $1 in
          add-heartbeat)
            u=$3
            case $u in /dev/*) w=${{u##*-mpath-}}; u=$(sed -n 2p "{st}/sb/$w" | awk '{{print $5}}') ;; esac
            [ ! -e "{st}/noadd-$u" ] || exit 1
            printf 'heartbeat:\\n\\tcluster = %s\\n\\tregion = %s\\n\\n' "$2" "$u" >> "$conf" ;;
          remove-heartbeat)
            perl -0pi -e "s/heartbeat:\\n\\tcluster = $2\\n\\tregion = $3\\n\\n//" "$conf" ;;
        esac
    ''')
    # o2cb.init online: configfs follows cluster.conf, but for what the test has the kernel
    # keep (keep-U), lose (lose-U) or not start (nostart-U)
    n.rec('o2cb.init', f'''\
        c="{root}/{CFG}"
        want=$(sed -n 's/^\\tregion = //p' "{root}/{CONF}")
        for d in "$c"/*/; do
          [ -d "$d" ] || continue
          u=${{d%/}}; u=${{u##*/}}
          if ! printf '%s\\n' $want | grep -qx "$u" && [ ! -e "{st}/keep-$u" ]; then rm -rf "$d"; fi
          [ ! -e "{st}/lose-$u" ] || rm -rf "$d"
        done
        for u in $want; do
          [ -d "$c/$u" ] || [ -e "{st}/nostart-$u" ] || [ -e "{st}/lose-$u" ] || {{
            mkdir -p "$c/$u"; echo dm-9 > "$c/$u/dev"; echo 99 > "$c/$u/pid"; }}
        done
        echo "Starting global heartbeat for cluster: OK"
    ''')
    n.rec('sleep')
    return n


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def _drop(node, u):
    """Region u off cluster.conf and out of configfs, as if it had never been added."""
    conf = node.read(CONF)
    node.f(CONF, conf.replace(f'heartbeat:\n\tcluster = {CLUSTER}\n\tregion = {u}\n\n', ''))
    import shutil
    shutil.rmtree(node.path(f'{CFG}/{u}'), ignore_errors=True)


def test_an_added_region_runs_after_the_online(node):
    _drop(node, REGIONS[2])
    res = _run(node, T.region_add(CLUSTER, [HB[2]], online=True))
    assert res['ok'], res
    assert res['regions'] == [{'wwid': HB[2], 'uuid': REGIONS[2], 'added': True}]
    assert res['online'] == 'done' and REGIONS[2] in res['running'] and res['lost'] == []
    assert res['confregions'] == [REGIONS[0], REGIONS[1], REGIONS[2]]
    assert res['conf_sha256'] == F.sha256(node.read(CONF))
    assert node.called('o2cb') == [f'add-heartbeat {CLUSTER} /dev/disk/by-id/dm-uuid-mpath-{HB[2]}']
    assert node.called('o2cb.init') == [f'online {CLUSTER}']


def test_a_region_that_does_not_start_fails_the_step_whatever_online_said(node):
    _drop(node, REGIONS[2])
    node.flag(f'nostart-{REGIONS[2]}')
    res = _run(node, T.region_add(CLUSTER, [HB[2]], online=True))
    assert not res['ok'] and 'did not start' in res['error']
    # the facts stay: the undo needs to know it was added
    assert res['regions'] == [{'wwid': HB[2], 'uuid': REGIONS[2], 'added': True}]


def test_a_pinned_region_is_refused_before_anything_changes(node):
    node.f(f'{DBG}/{REGIONS[1]}/pinned', '1\n')
    before = node.read(CONF)
    res = _run(node, T.region_remove(CLUSTER, [REGIONS[1]]))
    assert res['status'] == 'refused' and res['pinned'] == [REGIONS[1]]
    assert node.read(CONF) == before and node.called('o2cb') == [] and node.called('o2cb.init') == []


def test_an_unread_pin_refuses_too(node):
    os.unlink(node.path(f'{DBG}/{REGIONS[1]}/pinned'))
    res = _run(node, T.region_remove(CLUSTER, [REGIONS[1]]))
    assert res['status'] == 'refused' and 'cannot be read' in res['error'] and node.called('o2cb') == []


def test_a_region_the_kernel_kept_goes_back_into_cluster_conf_by_its_uuid(node):
    node.flag(f'keep-{REGIONS[0]}')
    res = _run(node, T.region_remove(CLUSTER, [REGIONS[0]]))
    assert not res['ok'] and res['removed'] == {REGIONS[0]: 'kept'} and 'kept' in res['error']
    assert node.called('o2cb') == [f'remove-heartbeat {CLUSTER} {REGIONS[0]}',
                                   f'add-heartbeat {CLUSTER} {REGIONS[0]}']
    # back, and last: o2cb appends what it adds
    assert res['confregions'] == [REGIONS[1], REGIONS[2], REGIONS[0]]


def test_a_kept_region_that_does_not_come_back_into_cluster_conf_says_so(node):
    node.flag(f'keep-{REGIONS[0]}')
    node.flag(f'noadd-{REGIONS[0]}')
    res = _run(node, T.region_remove(CLUSTER, [REGIONS[0]]))
    assert not res['ok'] and res['removed'] == {REGIONS[0]: 'kept'}
    assert 'did not put them back' in res['error'] and REGIONS[0] not in res['confregions']


def test_a_removed_region_is_gone_from_cluster_conf_and_configfs(node):
    res = _run(node, T.region_remove(CLUSTER, [REGIONS[0]]))
    assert res['ok'], res
    assert res['removed'] == {REGIONS[0]: 'removed'} and res['confregions'] == REGIONS[1:]
    assert REGIONS[0] not in res['cfg']
    res = _run(node, T.region_remove(CLUSTER, [REGIONS[0]]))
    assert res['ok'] and res['removed'] == {REGIONS[0]: 'absent'}


def test_an_online_is_refused_while_a_region_of_cluster_conf_has_no_map_here(node):
    _drop(node, REGIONS[2])
    os.unlink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{HB[1]}'))
    before = node.read(CONF)
    res = _run(node, T.region_add(CLUSTER, [HB[2]], online=True))
    assert res['status'] == 'refused' and REGIONS[1] in res['error'] and 'stop every heartbeat' in res['error']
    assert node.read(CONF) == before and node.called('o2cb') == [] and node.called('o2cb.init') == []
    # the region a removal takes away may be the one without a device: a dead LUN leaves
    res = _run(node, T.region_remove(CLUSTER, [REGIONS[1]]))
    assert res['ok'], res


def test_a_region_lost_on_the_way_fails_the_step(node):
    _drop(node, REGIONS[2])
    node.flag(f'lose-{REGIONS[0]}')
    res = _run(node, T.region_add(CLUSTER, [HB[2]], online=True))
    assert not res['ok'] and res['lost'] == [REGIONS[0]] and 'stopped region' in res['error']


def test_without_online_only_cluster_conf_changes(node):
    _drop(node, REGIONS[2])
    res = _run(node, T.region_add(CLUSTER, [HB[2]], online=False, mode_global=True))
    assert res['ok'] and res['online'] == 'skipped' and res['mode'] == 'global'
    assert node.called('o2cb.init') == [] and REGIONS[2] in res['confregions']


def test_a_region_call_refuses_what_no_node_should_get():
    with pytest.raises(T.StepError):
        T.region_add(CLUSTER, [], online=True)
    with pytest.raises(T.StepError):
        T.region_add(CLUSTER, [HB[0]] * 2, online=True)
    with pytest.raises(T.StepError):
        T.region_remove(CLUSTER, ['X' * 32])
    with pytest.raises(T.StepError):
        T.region_remove(CLUSTER, [f'{k:032X}' for k in range(T.REGION_CALL_MAX + 1)])
    call = T.region_remove(CLUSTER, [REGIONS[0]], online=False)
    assert call.data == f'pegaprox-ocfs2-step region 1\nCLUSTER={CLUSTER}\nACTION=remove\nUUIDS={REGIONS[0]}\n' \
                        f'ONLINE=0\nend\n'
    assert T.region_add(CLUSTER, HB, online=True).timeout <= T.STEP_MAX


def test_a_removal_document_with_wwids_is_refused(node):
    call = T.region_remove(CLUSTER, [REGIONS[0]])
    data = call.data.replace('ONLINE=1\n', f'ONLINE=1\nWWIDS={HB[0]}\n')
    out = node.run_text(T.script('region'), data=data, timeout=60)
    res = T.parse(call, out.returncode, out.stdout, out.stderr)
    assert res['status'] == 'refused' and node.called('o2cb') == []
