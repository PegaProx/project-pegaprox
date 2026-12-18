"""Write barriers as the OCFS2 status reads them (core/ocfs2_probe.py, core/ocfs2_datapath.py).

The probe reads what the block layer makes of each LUN map and of its paths
(/sys/block/<dev>/queue/write_cache and fua) and the options of every OCFS2 mount, where the
kernel shows barrier=1 only when it is set. In the lab (18.12.2026) every
map and path of the lab LUNs reported "write back": a flush there is what makes a write
stable, and barrier=0 sends none.

  * a node that has a datastore mounted without barriers while its map of the LUN reports
    write back is named in one warning per datastore (write_barrier_off), also where the
    fstab line asks for them and the mount predates that
  * a map that reports write through drops the flushes anyway: nothing is said
  * a cache that cannot be read is unknown, never ok; a mount with barriers needs no cache
  * a datastore an admin keeps without them gets a note instead (write_barrier_off_acknowledged)
  * the warning is an alarm, the note is none; both have a title, a row in the guide and a
    headline in every language of the panel

MK Dec 2026
"""
import os
import re

import pytest

import _ocfs2_node as N
from _ocfs2_node import DATA, NodeRoot, dm_of
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_datapath as D, ocfs2_eval as E, ocfs2_probe as P

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WITH = N.DATA_OPTS + ',barrier=1'


def _health(probes, **ds):
    dom = dict(N.DOMAIN, managed=True, datastores=[dict(N.DOMAIN['datastores'][0], **ds)])
    return E.health(dom, probes, storages=N.STORAGES, cluster_nodes=N.CLUSTER_NODES, guests=[])


def _probes(cache='write back', per=None, **kw):
    nodes = {i: dict(per.get(i, {})) for i in (1, 2, 3)} if per else None
    return N.domain(full=False, per_node=nodes, write_cache=cache, pve='9.3.1', fw=N.cluster_fw(), **kw)


def _of(res, code):
    return [i for i in res['items'] if i['code'] == code]


def _bar(res):
    return res['views']['ocfs2_datapath']['datastores']['ocfsdata']['barrier']


# --- what the probe reads -----------------------------------------------------------------

def test_the_mount_options_say_whether_a_mount_runs_with_barriers():
    assert P.mount_options(WITH)['barrier'] is True
    assert P.mount_options(N.DATA_OPTS)['barrier'] is False
    assert P.mount_options(N.DATA_OPTS + ',barrier=0')['barrier'] is False


def _blockdev(lines):
    head = [f'map dm-5 {DATA} 252:5 209715200 268435456', 'slave dm-5 sdb running unmap']
    sec = {'state': 'ok', 'rc': 0, 'lines': head + lines + ['done'], 'error': None}
    return P.parse_blockdev(sec)


def test_the_write_cache_of_a_map_and_of_its_paths_is_read():
    got = _blockdev(['wcache dm-5 1 write back', 'swcache dm-5 sdb 0 write through'])
    m = got['maps'][DATA]
    assert (m['write_cache'], m['fua']) == ('write back', 1)
    assert (m['slaves'][0]['write_cache'], m['slaves'][0]['fua']) == ('write through', 0)


@pytest.mark.parametrize('line', ['wcache dm-5 - -', 'wcache dm-5 1 write sometimes', 'wcache dm-5 x write back'])
def test_what_sysfs_does_not_say_plainly_is_not_known(line):
    m = _blockdev([line])['maps'][DATA]
    assert m['write_cache'] is None or m['fua'] is None
    if 'sometimes' in line or '- -' in line:
        assert m['write_cache'] is None


def test_a_map_named_twice_or_a_path_it_has_not_is_no_answer():
    assert _blockdev(['wcache dm-5 1 write back', 'wcache dm-5 1 write back'])['state'] == 'unknown'
    assert _blockdev(['swcache dm-5 sdq 1 write back'])['state'] == 'unknown'


def test_the_probe_reads_them_from_sysfs_in_a_real_shell(tmp_path):
    node = NodeRoot(tmp_path)
    node.probe_parts()
    dm = dm_of(1, DATA)
    node.f(f'sys/block/{dm}/queue/write_cache', 'write back\n')
    node.f(f'sys/block/{dm}/queue/fua', '1\n')
    pth = N.PATHS[DATA][0]
    node.f(f'sys/block/{pth}/queue/write_cache', 'write through\n')
    out = node.run(node.rooted(P.HEALTH_SCRIPT))
    assert out.returncode == 0, out.stderr
    res = P.parse_probe(out.stdout, node='node1')
    assert res['blockdev']['state'] == 'ok', res['blockdev']
    m = res['blockdev']['maps'][DATA]
    assert (m['write_cache'], m['fua']) == ('write back', 1)
    s = next(x for x in m['slaves'] if x['name'] == pth)
    assert (s['write_cache'], s['fua']) == ('write through', None)
    # a map whose files are not there reads as not known, the section stays readable
    other = next(w for w in res['blockdev']['maps'] if w != DATA)
    assert res['blockdev']['maps'][other]['write_cache'] is None


# --- what the status makes of it ---------------------------------------------------------------

def test_a_datastore_without_barriers_on_a_caching_array_is_one_warning_naming_its_nodes():
    res = _health(_probes())
    (it,) = _of(res, 'write_barrier_off')
    assert it['severity'] == 'warning' and it['storage'] == 'ocfsdata' and it['nodes'] == ['node1', 'node2', 'node3']
    assert 'write back' in it['message'] and 'power loss of the array' in it['message']
    assert 'Write barriers on' in it['message'] and 'acknowledgement' in it['message']
    assert not _of(res, 'write_barrier_off_acknowledged')
    assert _bar(res)['nodes']['node2'] == {'barrier': False, 'write_cache': 'write back', 'fua': 1}


def test_only_the_nodes_that_run_it_without_barriers_are_named():
    res = _health(_probes(per={1: {'mount_opts': WITH}, 3: {'mount_opts': WITH}}), write_barrier=True)
    (it,) = _of(res, 'write_barrier_off')
    assert it['nodes'] == ['node2']
    # the fstab line asks for them: the mount on node2 is from before
    assert 'although its fstab line has barrier=1' in it['message']
    assert _bar(res)['want'] is True and _bar(res)['nodes']['node1']['barrier'] is True


def test_with_barriers_on_every_node_nothing_is_said():
    res = _health(_probes(mount_opts=WITH), write_barrier=True)
    assert not _of(res, 'write_barrier_off') and not _of(res, 'write_barrier_off_acknowledged')
    assert not [u for u in res['unknown'] if 'write cache' in u['what']]


def test_an_array_that_reports_write_through_needs_none():
    res = _health(_probes(cache='write through'))
    assert not _of(res, 'write_barrier_off') and not _of(res, 'write_barrier_off_acknowledged')
    assert not [u for u in res['unknown'] if 'write cache' in u['what']]


def test_a_cache_that_cannot_be_read_is_unknown_and_never_ok():
    res = _health(_probes(per={2: {'write_cache': '-'}}))
    assert _of(res, 'write_barrier_off')[0]['nodes'] == ['node1', 'node3']
    assert {'node': 'node2', 'what': 'write cache of ocfsdata', 'why': 'sysfs gives no write cache for its map'} \
        in res['unknown']
    assert res['state'] != 'ok'
    # with barriers the cache does not matter
    res = _health(_probes(cache='-', mount_opts=WITH), write_barrier=True)
    assert not [u for u in res['unknown'] if 'write cache' in u['what']]


def test_an_acknowledged_datastore_gets_a_note_instead():
    res = _health(_probes(), barrier_ack=True)
    assert not _of(res, 'write_barrier_off')
    (it,) = _of(res, 'write_barrier_off_acknowledged')
    assert it['severity'] == 'info' and it['nodes'] == ['node1', 'node2', 'node3']
    assert 'as an administrator acknowledged' in it['message']
    # nothing to note where the array drops the flushes anyway
    assert not _of(_health(_probes(cache='write through'), barrier_ack=True), 'write_barrier_off_acknowledged')


def test_an_unmanaged_domain_gets_none_of_it():
    dom = dict(N.DOMAIN, managed=False)
    res = E.health(dom, _probes(), storages=N.STORAGES, cluster_nodes=N.CLUSTER_NODES, guests=[])
    assert not _of(res, 'write_barrier_off')


def test_the_warning_alerts_and_the_note_does_not():
    assert 'write_barrier_off' in D.TITLES and 'write_barrier_off' in H.ALERT_CODES
    assert 'write_barrier_off_acknowledged' in D.INFO_TITLES
    assert 'write_barrier_off_acknowledged' not in H.ALERT_CODES
    # what a caller without cluster.admin reads: the title, no node list of the item
    pub = H.public_item(_of(_health(_probes()), 'write_barrier_off')[0])
    assert pub['message'].startswith('A datastore runs without write barriers') and 'nodes' not in pub


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def test_the_guide_and_every_language_of_the_panel_name_both():
    guide = _read('docs', 'ocfs2.md')
    for code, sev in (('write_barrier_off', 'warning'), ('write_barrier_off_acknowledged', 'info')):
        assert re.search(rf'^\| `{code}` \| {sev} \|', guide, re.M), code
    ui = _read('web', 'src', 'cr_ocfs2.js')
    tr = _read('web', 'src', 'translations.js')
    for code, key in (('write_barrier_off', 'ocfs2CodeBarrierOff'), ('write_barrier_off_acknowledged',
                                                                     'ocfs2CodeBarrierOffAck'),
                      ('write_barrier_off_needs_ack', 'ocfs2CodeBarrierNeedsAck')):
        assert f"{code}: '{key}'" in ui, code
        assert len(re.findall(rf'^\s+{key}: \'', tr, re.M)) == 10, key
