"""What the units, verify and superblock steps (core/ocfs2_steps.py) do on a made-up node,
through a real bash, and how a job reads their answers:

  units       leave-hold writes the maintenance marker with the time, leave-release takes it
              away; ha-maint-release lifts HA maintenance only where the gate noted it asked
              for it, and keeps the note when ha-manager fails; a stop or restart of the SAN
              unit is refused while o2cb runs (o2cb requires it); the heartbeat watch and the
              trim timer are units the step may touch, a unit outside the list is not;
              state-discard takes what the runs kept for the status off a node the domain
              leaves, the files of an install that still runs and the notes and logs aside
  verify     each region's number, pin and age, its device and process in configfs, the
              regions of cluster.conf in their order, the node scripts' stamp, the OCFS2 mounts
              and the o2net peers, each told once; without the stamp, mount or peer line the
              answer is not whole
  superblock  the feature names after the incompat and ro-compat numbers, or unknown
  jobs        a node whose o2net misses a peer, or whose region runs on a path device instead
              of its map, is not in shape

MK Dec 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_files as F, ocfs2_flows as FL, ocfs2_steps as T
from _ocfs2_node import CLUSTER, DATA, REGIONS, dirs
from _ocfs2_scripts import DOMAIN_ROW, ScriptNode

MARKER = 'run/pegaprox/ocfs2-maint'
HA_MARK = 'var/lib/pegaprox-ocfs2/ocfs2-ha-maint'


@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


# --- units --------------------------------------------------------------------------------

def test_a_node_leaves_its_domain_with_a_marker_and_comes_back_without_it(node):
    res = _run(node, T.units(['leave-hold']))
    assert res['ok'], res
    epoch = res['actions'][0]['detail']
    assert epoch.isdigit() and node.read(MARKER) == f'{epoch}\n'
    # a second hold keeps a marker in place
    assert _run(node, T.units(['leave-hold']))['ok'] and os.path.exists(node.path(MARKER))
    res = _run(node, T.units(['leave-release']))
    assert res['ok'] and res['actions'][0]['detail'] == 'released'
    assert not os.path.exists(node.path(MARKER))
    # nothing to release is no failure
    assert _run(node, T.units(['leave-release']))['ok']


def test_a_marker_that_is_a_link_is_not_written_through(node):
    node.f('etc/target', 'x\n')
    os.makedirs(node.path('run/pegaprox'), exist_ok=True)
    os.symlink(node.path('etc/target'), node.path(MARKER))
    res = _run(node, T.units(['leave-hold']))
    assert not res['ok'] and 'symbolic link' in res['error'], res
    assert node.read('etc/target') == 'x\n'


def test_ha_maintenance_is_lifted_only_where_the_gate_asked_for_it(node):
    res = _run(node, T.units(['ha-maint-release']))
    assert res['ok'] and res['actions'][0]['detail'] == 'no marker', res
    assert node.called('ha-manager') == []
    node.f(HA_MARK, '1764590400\n')
    res = _run(node, T.units(['ha-maint-release']))
    assert res['ok'] and res['actions'][0]['detail'] == 'lifted', res
    assert node.called('ha-manager') == ['crm-command node-maintenance disable node1']
    assert not os.path.exists(node.path(HA_MARK))


def test_a_failed_lift_keeps_the_note_for_the_next_try(node):
    node.f(HA_MARK, '1764590400\n')
    node.rec('ha-manager', 'echo "no quorum" >&2\nexit 2\n')
    res = _run(node, T.units(['ha-maint-release']))
    assert not res['ok'] and 'exit 2' in res['error'] and 'marker stays' in res['error'], res
    assert os.path.exists(node.path(HA_MARK))


@pytest.mark.parametrize('verb', ['stop', 'restart'])
def test_the_san_unit_is_never_stopped_under_a_running_o2cb(node, verb):
    node.set_unit('pegaprox-ocfs2-san.service', 'enabled', 'active')
    for state in ('active', 'activating'):
        node.set_unit('o2cb.service', 'enabled', state)
        res = _run(node, T.units([(verb, 'pegaprox-ocfs2-san.service')]))
        assert not res['ok'] and 'take o2cb down' in res['error'], res
        assert f'{verb} -- pegaprox-ocfs2-san.service' not in node.called('systemctl')
    node.set_unit('o2cb.service', 'enabled', 'inactive')
    res = _run(node, T.units([(verb, 'pegaprox-ocfs2-san.service')]))
    assert res['ok'], res
    assert f'{verb} -- pegaprox-ocfs2-san.service' in node.called('systemctl')


def test_the_watch_and_the_trim_timer_are_units_of_the_step(node):
    for u in ('pegaprox-ocfs2-hbwatch.service', 'pegaprox-ocfs2-trim.timer', 'pegaprox-ocfs2-trim.service'):
        node.set_unit(u, 'disabled', 'inactive')
    res = _run(node, T.units([('enable-now', 'pegaprox-ocfs2-trim.timer'), ('enable', 'pegaprox-ocfs2-hbwatch.service'),
                              ('restart', 'pegaprox-ocfs2-hbwatch.service'), ('stop', 'pegaprox-ocfs2-trim.service')]))
    assert res['ok'], res
    with pytest.raises(T.StepError):
        T.units([('start', 'pegaprox-ocfs2-fsck@ocfsdata.service')])
    # the node refuses what PegaProx would never send
    call = T.units(['daemon-reload'])
    doc = call.data.replace('ACTIONS=daemon-reload', 'ACTIONS=start:ssh.service')
    out = node.run_text(T.script('units'), data=doc, timeout=60)
    assert T.parse(call._replace(data=doc, values={'actions': ['start:ssh.service']}), out.returncode,
                   out.stdout)['status'] == 'refused'
    assert T._budget('ha-maint-release') == T.HA_RELEASE_BUDGET


def _rel(path, sid='ocfsdata'):
    return path.lstrip('/').replace('<storeid>', sid)


def test_state_discard_takes_what_the_runs_kept_and_leaves_the_notes_and_logs(node):
    gone = [_rel(p) for p in T.STATE_FILES] + [_rel(T.STATE_FILES[0], 'ocfschain')]
    kept = {_rel(p): f'{p}\n' for p in T.KEPT_RECORDS}
    kept.update({_rel(T.UNITS_KEPT): 'o2cb.service=enabled\nocfs2.service=unmasked\n',
                 'var/lib/pegaprox-ocfs2/ocfs2-sysctl-before': 'panic_on_oops=0\npanic=0\n', HA_MARK: '1764590400\n',
                 'var/lib/pegaprox-ocfs2/ocfs2-installed': '/etc/ocfs2/cluster.conf\n',
                 'run/pegaprox-ocfs2/o2cb-50-pegaprox.conf': '[Unit]\n'})
    for rel in gone:
        node.f(rel, 'x\n')
    for rel, text in kept.items():
        node.f(rel, text)
    res = _run(node, T.units(['state-discard']))
    assert res['ok'] and res['actions'][0]['detail'] == f'{len(gone)} removed', res
    assert [rel for rel in gone if os.path.lexists(node.path(rel))] == []
    assert not os.path.exists(node.path('var/lib/pegaprox-ocfs2/ocfs2-trim'))
    # the notes the later actions read, the records of what stays on the node, and the
    # drop-in o2cb-dropin-discard is for
    assert {rel: node.read(rel) for rel in kept} == kept
    # nothing left to take is no failure
    res = _run(node, T.units(['state-discard']))
    assert res['ok'] and res['actions'][0]['detail'] == '0 removed', res


def test_state_discard_leaves_an_install_that_still_runs_its_pid(node):
    node.f('run/pegaprox-ocfs2-apt.pid', '4242\n')
    res = _run(node, T.units(['state-discard']))
    assert res['ok'] and res['actions'][0]['detail'] == '0 removed', res
    assert node.read('run/pegaprox-ocfs2-apt.pid') == '4242\n'


@pytest.mark.parametrize('state', ['var/lib/pegaprox-ocfs2', 'var/lib/pegaprox'])
def test_state_discard_does_not_go_through_a_link(node, state):
    node.f('etc/elsewhere/keep.state', 'x\n')
    dirs(node.path(state))
    os.symlink(node.path('etc/elsewhere'), node.path(f'{state}/ocfs2-trim'))
    res = _run(node, T.units(['state-discard']))
    assert not res['ok'] and 'symbolic link' in res['error'], res
    assert node.read('etc/elsewhere/keep.state') == 'x\n'


# --- verify ---------------------------------------------------------------------------------

def test_verify_tells_regions_their_devices_the_stamp_the_mounts_and_the_peers(node):
    b = F.bundle()
    node.f('etc/pegaprox/ocfs2/bundle.conf', F.bundle_stamp(b))
    node.f('sys/kernel/debug/o2net/connected_nodes', '2 3 \n')
    node.f(f'sys/kernel/debug/o2hb/{REGIONS[1]}/pinned', '1\n')
    res = _run(node, T.verify(CLUSTER))
    assert res['ok'], res
    assert res['confregions'] == REGIONS
    assert res['hbinfo'][REGIONS[1]] == {'num': 1, 'pinned': 1, 'elapsed_ms': 1004}
    assert set(res['cfg']) == set(REGIONS) and all(v['dev'].startswith('dm-') and v['pid'] for v in res['cfg'].values())
    assert res['hbdevs'] == {r: v['dev'] for r, v in res['cfg'].items()}
    assert res['bundle'] == {'version': b['version'], 'sha256': b['sha256']}
    assert res['mounts'] == 1 and res['connected'] == [2, 3]


def test_verify_without_the_peers_or_the_stamp_says_so_and_stays_whole(node):
    res = _run(node, T.verify(CLUSTER))
    assert res['ok'] and res['connected'] is None and res['bundle'] is None, res
    # a region whose device configfs does not show yet
    os.unlink(node.path(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/{REGIONS[2]}/dev'))
    res = _run(node, T.verify(CLUSTER))
    assert res['ok'] and res['cfg'][REGIONS[2]]['dev'] is None and res['hbdevs'][REGIONS[2]] is None


def test_a_region_line_of_cluster_conf_that_is_no_uuid_fails_verify(node):
    conf = node.read('etc/ocfs2/cluster.conf')
    node.f('etc/ocfs2/cluster.conf', conf.replace(REGIONS[0], 'not-a-uuid'))
    res = _run(node, T.verify(CLUSTER))
    assert not res['ok'] and 'no UUID' in res['error']


SHA = 'a' * 64
U = 'F0000000000000000000000000000001'
BASE = [f'file cluster.conf {SHA}', f'file o2cb {SHA}', f'configfs {SHA}', 'o2cb active',
        'hb livenodes 1 2 3', 'hb live_regions 0', 'hb quorum_regions 0', 'hb failed_regions ', f'hbregion {U} 1 2 3']


def _answer(lines):
    return '\n'.join(['~~pp-ocfs2-step verify 1'] + lines + ['~~end pp-ocfs2-step verify ok']) + '\n'


@pytest.mark.parametrize('lines', [
    BASE + ['mounts 1', 'net 2 3'],
    BASE + ['bundle -', 'net 2 3'],
    BASE + ['bundle -', 'mounts 1'],
    BASE + ['bundle -', 'mounts 1', 'net 2 3', 'net unknown'],
    BASE + ['bundle -', 'mounts 1', 'net 2 3', f'confregion {U}', f'confregion {U}'],
    BASE + ['bundle -', 'mounts 1', 'net 2 3', f'cfg {U} dm-3 11', f'cfg {U} dm-4 12'],
    BASE + ['bundle -', 'mounts 1', 'net 2 3', f'hbinfo {"E" * 32} 0 0 1004'],
])
def test_a_verify_answer_without_a_fact_or_with_one_twice_is_not_whole(lines):
    res = T.parse(T.verify(CLUSTER), 0, _answer(lines))
    assert res['ok'] is False and res['error'], res


# --- superblock -----------------------------------------------------------------------------

def test_superblock_names_the_features_the_filesystem_was_formatted_with(node):
    node.rec('debugfs.ocfs2', '''\
        case "$*" in
          *stats*) printf '\\tBlock Size Bits: 12   Cluster Size Bits: 20\\n\\tMax Node Slots: 8\\n'
                   printf '\\tFeature Compat: 3 backup-super strict-journal-super\\n'
                   printf '\\tFeature Incompat: 16208 sparse extended-slotmap refcount append-dio\\n'
                   printf '\\tTunefs Incomplete: 0\\n\\tFeature RO compat: 1 unwritten\\n' ;;
          *global_bitmap*) printf '\\tBitmap Total: 102400   Used: 2817   Free: 99583\\n' ;;
        esac
    ''')
    res = _run(node, T.superblock(DATA))
    assert res['ok'] and res['features'] == 'sparse extended-slotmap refcount append-dio unwritten', res
    node.rec('debugfs.ocfs2', 'exit 1\n')
    res = _run(node, T.superblock(DATA))
    assert res['ok'] and res['features'] is None


# --- what a job makes of verify ----------------------------------------------------------------

def _good(**over):
    regions = [u for _w, u in F.regions_of(DOMAIN_ROW)]
    gen, o2, cfs = FL._expected(DOMAIN_ROW)
    res = {'ok': True, 'cluster_conf': gen, 'o2cb_defaults': o2, 'o2cb': 'active', 'configfs': cfs,
           'heartbeat': {'failed_regions': [], 'live_regions': [0, 1, 2], 'quorum_regions': [0, 1, 2],
                         'livenodes': [1, 2, 3]},
           'hbregions': {r: [1, 2, 3] for r in regions}, 'connected': [2, 3],
           'hbdevs': {r: f'dm-{k + 3}' for k, r in enumerate(regions)}}
    res.update(over)
    return res, gen, o2, cfs


def test_a_node_whose_o2net_misses_a_peer_is_not_in_shape():
    res, gen, o2, cfs = _good()
    assert FL._verified(res, DOMAIN_ROW, gen, o2, cfs, [1, 2, 3], 1) is None
    res['connected'] = [3]
    assert 'not connected to node(s) 2' in FL._verified(res, DOMAIN_ROW, gen, o2, cfs, [1, 2, 3], 1)
    # a kernel that does not tell its peers is no reason to stop
    res['connected'] = None
    assert FL._verified(res, DOMAIN_ROW, gen, o2, cfs, [1, 2, 3], 1) is None


def test_a_region_on_a_path_device_is_not_in_shape():
    res, gen, o2, cfs = _good()
    res['hbdevs'][REGIONS[0]] = 'sdc'
    assert 'not on a multipath map' in FL._verified(res, DOMAIN_ROW, gen, o2, cfs, [1, 2, 3], 1)
    res['hbdevs'][REGIONS[0]] = None
    assert 'no device' in FL._verified(res, DOMAIN_ROW, gen, o2, cfs, [1, 2, 3], 1)
