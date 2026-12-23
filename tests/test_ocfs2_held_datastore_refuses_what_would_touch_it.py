"""A datastore an fsck or slot job holds offline (core/ocfs2_eval.py offline_of and its users):

  * offline_of reads the hold from every node's <storeid>.conf, the fsck unit where it runs
    and the result the fsck node keeps of this hold's run; a result of another run says
    nothing, a check ends clean only at exit 0, a repair at 0 or 1, and a run its unit was
    stopped under never
  * datastore_held refuses a plan that touches it while it is held or fsck runs, and also
    while a node does not tell; node_busy keeps the fsck node where it is
  * the status: no datastore_not_mounted on a node that holds it offline on purpose, one item
    for the datastore instead (fsck running, offline, errors left), and its offline view
  * a change no plan reads the nodes for refuses on the last look's hold, on a look that
    did not happen yet, and on a running job that works on the domain under its own claim

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, db_domain
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_flows as FL, ocfs2_state

SID = 'ocfsdata'
HOLD = {'OFFLINE': 'fsck', 'OFFLINE_ID': '0123456789abcdef', 'OFFLINE_SINCE': '1764500000', 'FSCK_MODE': 'check',
        'FSCK_NODE': 'node2', 'REMOUNT': '1', 'REENABLE': 'ocfsdata'}
DOMAIN = {'name': N.CLUSTER, 'datastores': [{'storeid': SID}]}


def _probe(conf=None, result=None, unit=None, pp='ok', units='ok'):
    files = {f'{SID}.conf': dict({'STOREID': SID, 'WWID': N.DATA}, **(conf or {}))}
    return {'readable': True,
            'pp_conf': {'state': pp, 'files': files, 'results': {SID: result} if result else {}},
            'units': {'state': units, 'fsck_known': True,
                      'fsck_units': {SID: {'active': unit}} if unit else {}},
            'mounts': {'state': 'ok', 'mounts': [], 'more': False}, 'fs_state': {'state': 'ok', 'volumes': {}}}


def _held(result=None, unit=None, **conf):
    hold = dict(HOLD, **conf)
    return {'node1': _probe(hold), 'node2': _probe(hold, result=result, unit=unit), 'node3': _probe(hold)}


def _result(rc, mode='check', oid=HOLD['OFFLINE_ID'], state='done'):
    return {'FORMAT': '1', 'STATE': state, 'OFFLINE_ID': oid, 'MODE': mode, 'NODE': 'node2', 'START': '1764500100',
            'END': '1764500700', 'RC': str(rc), 'REASON': ''}


def test_nothing_held_and_every_node_told_is_none():
    assert E.offline_of({'storeid': SID}, {n: _probe() for n in ('node1', 'node2')}) is None
    assert E.datastore_held(DOMAIN, {n: _probe() for n in ('node1', 'node2')}, SID) == []


@pytest.mark.parametrize('mode,rc,clean', [('check', 0, True), ('check', 4, False), ('repair', 1, True),
                                           ('repair', 0, True), ('repair', 4, False), ('repair', 8, False)])
def test_a_check_is_clean_at_zero_and_a_repair_also_at_one(mode, rc, clean):
    off = E.offline_of({'storeid': SID}, _held(_result(rc, mode), FSCK_MODE=mode))
    assert off['held'] and off['clean'] is clean and off['rc'] == rc and not off['differs']
    assert (off['reason'], off['node'], off['remount'], off['reenable']) == ('fsck', 'node2', True, ['ocfsdata'])


@pytest.mark.parametrize('mode,rc', [('repair', 1), ('repair', 0), ('check', 1), ('repair', 4)])
def test_a_run_its_unit_was_stopped_under_is_never_clean(mode, rc):
    # fsck.ocfs2 exits 1 when interrupted, so a stopped repair at 1 is no repair that worked
    off = E.offline_of({'storeid': SID}, _held(_result(rc, mode, state='stopped'), FSCK_MODE=mode))
    assert off['clean'] is False and off['rc'] == rc


@pytest.mark.parametrize('mode,code,severity,said', [
    ('repair', 'fsck_errors_left', 'critical', 'may be half repaired'),
    ('check', 'datastore_offline', 'warning', 'run it again'),
])
def test_a_stopped_run_says_so_in_the_status(mode, code, severity, said):
    items = E._datastore_health(_look(_held(_result(1, mode, state='stopped'), FSCK_MODE=mode)))
    assert [(i['code'], i['severity']) for i in items] == [(code, severity)], items
    assert 'stopped before it ended' in items[0]['message'] and said in items[0]['message']


def test_the_result_of_another_run_says_nothing_about_this_hold():
    off = E.offline_of({'storeid': SID}, _held(_result(0, oid='fedcba9876543210')))
    assert off['held'] and off['result'] is None and off['clean'] is None
    off = E.offline_of({'storeid': SID}, _held(_result(0, state='refused')))
    assert off['clean'] is False


def test_holds_that_differ_between_nodes_are_said():
    probes = _held()
    probes['node3'] = _probe()
    off = E.offline_of({'storeid': SID}, probes)
    assert off['differs'] and off['without'] == ['node3'] and off['on'] == ['node1', 'node2']


def test_a_held_datastore_or_one_under_fsck_refuses_whatever_would_touch_it():
    got = E.datastore_held(DOMAIN, _held(), SID)
    assert [(i['code'], i['severity']) for i in got] == [('datastore_offline', 'refusal')]
    got = E.datastore_held(DOMAIN, _held(unit='active'), SID)
    assert [i['code'] for i in got] == ['fsck_running'] and got[0]['nodes'] == ['node2']
    # an fsck someone started by hand, without a hold
    probes = {'node1': _probe(), 'node2': _probe(unit='activating')}
    assert [i['code'] for i in E.datastore_held(DOMAIN, probes, SID)] == ['fsck_running']


@pytest.mark.parametrize('blind', [{'pp': 'unknown'}, {'units': 'unknown'}])
def test_a_node_that_does_not_tell_refuses_too(blind):
    probes = {'node1': _probe(), 'node2': _probe(**blind)}
    got = E.datastore_held(DOMAIN, probes, SID)
    assert [i['code'] for i in got] == ['offline_state_unknown'] and got[0]['nodes'] == ['node2']


def test_the_fsck_node_stays_where_it_is():
    probes = _held(unit='active')
    got = E.node_busy(DOMAIN, probes, 'node2')
    assert [i['code'] for i in got] == ['ocfs2_fsck_running'] and got[0]['storages'] == [SID]
    assert E.node_busy(DOMAIN, probes, 'node1') == []
    assert [i['code'] for i in E.node_busy(DOMAIN, probes, 'node9')] == ['offline_state_unknown']
    probes['node1']['units']['fsck_known'] = False
    assert [i['code'] for i in E.node_busy(DOMAIN, probes, 'node1')] == ['offline_state_unknown']


def _look(probes):
    domain = {'cluster_name': N.CLUSTER, 'nodes': {n: {} for n in probes},
              'datastores': [{'storeid': SID, 'wwid': N.DATA, 'uuid': N.DATA_UUID}]}
    return E.Look(domain, probes)


@pytest.mark.parametrize('result,unit,code,severity', [
    (None, 'active', 'fsck_running', 'info'),
    (_result(0), None, 'datastore_offline', 'info'),
    (_result(4), None, 'fsck_errors_left', 'critical'),
    (None, None, 'datastore_offline', 'warning'),
])
def test_a_datastore_held_offline_is_one_item_and_no_missing_mount(result, unit, code, severity):
    items = E._datastore_health(_look(_held(result, unit)))
    assert [(i['code'], i['severity']) for i in items] == [(code, severity)], items
    assert not [i for i in items if i['code'] == 'datastore_not_mounted']


def test_a_clean_check_that_is_not_mounted_again_waits_for_the_admin():
    items = E._datastore_health(_look(_held(_result(0), REMOUNT='0')))
    assert [(i['code'], i['severity']) for i in items] == [('datastore_offline', 'warning')]
    assert 'mount it again' in items[0]['message']


def test_a_node_without_the_hold_still_misses_its_mount():
    probes = _held(_result(0))
    probes['node3'] = _probe()
    items = E._datastore_health(_look(probes))
    assert ('datastore_not_mounted', 'node3') in {(i['code'], i['node']) for i in items}
    assert 'datastore_offline' in {i['code'] for i in items}


def test_health_hands_out_the_offline_view_of_each_datastore():
    domain = {'cluster_name': N.CLUSTER, 'nodes': {n: {} for n in ('node1', 'node2', 'node3')},
              'datastores': [{'storeid': SID, 'wwid': N.DATA, 'uuid': N.DATA_UUID}]}
    # no node read, nothing known to hold it
    res = E.health(domain, {n: dict(p, readable=False) for n, p in _held(_result(4)).items()})
    assert res['offline'] == {SID: None} and res['state'] == 'unknown'
    view = E.offline_view(E.offline_of({'storeid': SID}, _held(_result(4))))
    assert (view['reason'], view['running'], view['rc'], view['clean'], view['node']) == ('fsck', False, 4, False, 'node2')
    assert H._public_offline(view) == {'reason': 'fsck', 'running': False, 'rc': 4}
    assert E.offline_view(None) is None


# --- a change without a plan ----------------------------------------------------------------

@pytest.fixture
def domain(db, monkeypatch):
    db_domain()
    monkeypatch.setattr(H, '_cache', {})
    return ocfs2_state.list_domains(CID)[0]


def _cache(offline):
    H._cache[(CID, N.CLUSTER)] = {'managed': True, 'datastores': [{'storeid': SID, 'offline': offline}]}


def test_a_change_without_a_plan_refuses_on_the_last_looks_hold(domain):
    ds = domain['datastores'][0]
    got = FL._busy_datastore_items(CID, domain, ds)
    assert [i['code'] for i in got] == ['offline_state_unknown']
    _cache(None)
    assert FL._busy_datastore_items(CID, domain, ds) == []
    _cache({'reason': 'fsck', 'running': True})
    assert [i['code'] for i in FL._busy_datastore_items(CID, domain, ds)] == ['fsck_running']
    _cache({'reason': 'slots', 'running': False})
    assert [i['code'] for i in FL._busy_datastore_items(CID, domain, ds)] == ['datastore_offline']


def test_a_job_on_the_domain_under_its_own_claim_refuses_it_too(domain):
    _cache(None)
    ds = domain['datastores'][0]
    ocfs2_state.start_job(CID, 'fast-clone', 'clone:ppx-4711', 'test:1', 300, domain=N.CLUSTER)
    got = FL._busy_datastore_items(CID, domain, ds)
    assert [i['code'] for i in got] == ['domain_job_running'] and 'fast-clone' in got[0]['message']


def test_the_domains_own_claim_is_left_to_the_caller(domain):
    # whoever starts the change takes that claim itself and is refused there
    _cache(None)
    ocfs2_state.start_job(CID, 'domain-options', f'domain:{N.CLUSTER}', 'test:1', 300, domain=N.CLUSTER)
    assert FL._busy_datastore_items(CID, domain, domain['datastores'][0]) == []
