"""The member step (core/ocfs2_steps.py) through a real bash on a made-up node: a running member
takes another node set without any region, mount or unit touched.

  * it starts only with the cluster.conf PegaProx wrote for the change, the domain's
    /etc/default/o2cb, global heartbeat at the domain's threshold, the node in the set it is to
    run, and every region LUN mapped, carrying its region and running; with GONE, only once the
    node that leaves is out of every heartbeat and o2net
  * configfs decides: the new set already there is done without a command, configfs on
    neither set is refused, exit 0 with configfs unchanged is a failure, a region gone after
    the command is a failure that names it
  * register mode runs o2cb register-cluster and nothing else of o2cb; online mode runs
    o2cb.init online; never stop-heartbeat, remove-heartbeat, systemctl or umount
  * it hashes configfs as the verify step does

MK Dec 2026
"""
import hashlib
import os

import pytest

from pegaprox.core import ocfs2_files as F, ocfs2_steps as T
from _ocfs2_node import CLUSTER, HB, NODES, REGIONS
from _ocfs2_scripts import ScriptNode

THREE = [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in NODES.items()]
FOUR = THREE + [{'node': 'node4', 'number': 4, 'ip': '192.0.2.14'}]
CL = f'sys/kernel/config/cluster/{CLUSTER}'


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _cfs(rows):
    return _sha(F.configfs_text(CLUSTER, 61, rows, REGIONS))


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.f('etc/ocfs2/cluster.conf', F.cluster_conf(CLUSTER, FOUR, REGIONS))
    # register-cluster as the kernel takes it: the node directory of node4 appears
    n.rec('o2cb', f'''\
        [ "$1" = register-cluster ] || exit 0
        [ ! -e "{n.state}/o2cb-noop" ] || exit 0
        d="{n.root}/{CL}/node/node4"
        mkdir -p "$d"
        echo 4 > "$d/num"; echo 192.0.2.14 > "$d/ipv4_address"; echo 7777 > "$d/ipv4_port"; echo 0 > "$d/local"
    ''')
    n.rec('o2cb.init', f'''\
        d="{n.root}/{CL}/node/node4"
        mkdir -p "$d"
        echo 4 > "$d/num"; echo 192.0.2.14 > "$d/ipv4_address"; echo 7777 > "$d/ipv4_port"; echo 0 > "$d/local"
        [ ! -e "{n.state}/drop-region" ] || rm -rf "{n.root}/{CL}/heartbeat/{REGIONS[2]}"
        echo "Starting global heartbeat for cluster {CLUSTER}: Failed"
    ''')
    return n


def _call(node, before=THREE, after=FOUR, mode='register', gone=None, **over):
    kw = dict(mode=mode, conf_sha=_sha(node.read('etc/ocfs2/cluster.conf')), o2cb_sha=_sha(node.read('etc/default/o2cb')),
              before_sha=_cfs(before), after_sha=_cfs(after), threshold=61, regions=list(zip(HB, REGIONS)),
              nodes=after, gone=gone)
    kw.update(over)
    return T.member(CLUSTER, **kw)


def _run(node, call):
    out = node.run_text(T.script('member'), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def test_register_takes_the_new_node_set_and_touches_nothing_else(node):
    res = _run(node, _call(node))
    assert res['ok'], res
    assert res['regions'] == REGIONS and res['pre'] == {'regions': 3, 'quorum': 3} and res['apply_rc'] == 0
    assert res['configfs'] == _cfs(FOUR) and res['post'] == {'regions': 3, 'quorum': 3} and res['lost'] == []
    assert node.called('o2cb') == [f'register-cluster {CLUSTER}']
    assert node.called('o2cb.init') == [] and node.called('systemctl') == [] and node.called('umount') == []
    text = T.script('member')
    for word in ('stop-heartbeat', 'remove-heartbeat', 'add-heartbeat', 'systemctl', 'umount', 'kill'):
        assert word not in text, word


def test_it_hashes_configfs_as_the_verify_step_does(node):
    v = T.verify(CLUSTER)
    out = node.run_text(T.script('verify'), data=v.data, timeout=60)
    assert T.parse(v, out.returncode, out.stdout)['configfs'] == _cfs(THREE)
    assert _run(node, _call(node))['configfs'] == _cfs(FOUR)
    out = node.run_text(T.script('verify'), data=v.data, timeout=60)
    assert T.parse(v, out.returncode, out.stdout)['configfs'] == _cfs(FOUR)


def test_the_new_set_already_there_is_done_without_a_command(node):
    assert _run(node, _call(node))['ok']
    res = _run(node, _call(node))
    assert res['ok'] and res['already'] and res['configfs'] == _cfs(FOUR), res
    assert node.called('o2cb') == [f'register-cluster {CLUSTER}']


def test_exit_0_with_configfs_unchanged_is_a_failure(node):
    node.flag('o2cb-noop')
    res = _run(node, _call(node))
    assert not res['ok'] and 'does not run the new node set' in res['error'] and 'exit 0' in res['error'], res
    assert res['configfs'] == _cfs(THREE)


def test_a_region_that_stops_during_the_change_is_named(node):
    node.flag('drop-region')
    res = _run(node, _call(node, mode='online'))
    assert not res['ok'] and res['lost'] == [REGIONS[2]] and 'region stopped' in res['error'], res
    assert node.called('o2cb.init') == [f'online {CLUSTER}'] and node.called('o2cb') == []


@pytest.mark.parametrize('what', ['conf', 'o2cb', 'threshold', 'mode', 'neither', 'local', 'device', 'carrier',
                                  'running'])
def test_it_refuses_before_any_command(node, what):
    over = {}
    if what == 'conf':
        over['conf_sha'] = 'e' * 64
    elif what == 'o2cb':
        over['o2cb_sha'] = 'e' * 64
    elif what == 'threshold':
        over['threshold'] = 31
    elif what == 'mode':
        node.f(f'{CL}/heartbeat/mode', 'local\n')
    elif what == 'neither':
        over['before_sha'] = 'e' * 64
    elif what == 'local':
        # node1 runs this, but the set it is handed lacks it
        over['nodes'] = [r for r in FOUR if r['node'] != 'node1']
    elif what == 'device':
        os.unlink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{HB[1]}'))
    elif what == 'carrier':
        node.set_sb(HB[1], 'o2cb', CLUSTER, 'G', REGIONS[0], f'{CLUSTER}-hb1')
    elif what == 'running':
        # configfs runs two of the three regions, the old set as it runs is what BEFORE names
        for f in os.listdir(node.path(f'{CL}/heartbeat/{REGIONS[2]}')):
            os.unlink(node.path(f'{CL}/heartbeat/{REGIONS[2]}/{f}'))
        os.rmdir(node.path(f'{CL}/heartbeat/{REGIONS[2]}'))
        over['before_sha'] = _sha(F.configfs_text(CLUSTER, 61, THREE, REGIONS[:2]))
    res = _run(node, _call(node, **over))
    assert res['status'] == 'refused' and not res['ok'], (what, res)
    if what == 'running':
        assert 'does not run on this node' in res['error'], res
    assert node.called('o2cb') == [], what


def test_gone_waits_for_a_node_out_of_every_heartbeat_and_o2net(node):
    after = [r for r in THREE if r['node'] != 'node3']
    node.f('etc/ocfs2/cluster.conf', F.cluster_conf(CLUSTER, after, REGIONS))
    node.rec('o2cb', f'rm -rf "{node.root}/{CL}/node/node3"\n')
    node.f('sys/kernel/debug/o2net/connected_nodes', '2\n')
    res = _run(node, _call(node, before=THREE, after=after, gone=3))
    assert res['status'] == 'refused' and 'still heartbeats here' in res['error'], res
    node.f('sys/kernel/debug/o2hb/livenodes', '1 2 \n')
    res = _run(node, _call(node, before=THREE, after=after, gone=3))
    assert res['status'] == 'refused' and 'on a region' in res['error'], res
    for r in REGIONS:
        node.f(f'sys/kernel/debug/o2hb/{r}/livenodes', '1 2\n')
    node.f('sys/kernel/debug/o2net/connected_nodes', '2 3\n')
    res = _run(node, _call(node, before=THREE, after=after, gone=3))
    assert res['status'] == 'refused' and 'o2net' in res['error'], res
    node.f('sys/kernel/debug/o2net/connected_nodes', '2\n')
    res = _run(node, _call(node, before=THREE, after=after, gone=3))
    assert res['ok'] and res['gone'] == 3 and res['configfs'] == _cfs(after), res


def test_the_call_refuses_what_the_step_would(node):
    for over in ({'mode': 'restart'}, {'before_sha': _cfs(FOUR)}, {'gone': 2}, {'regions': []},
                 {'nodes': FOUR + [dict(FOUR[0], node='nodex')]}, {'threshold': 99}):
        with pytest.raises(T.StepError):
            _call(node, **over)
