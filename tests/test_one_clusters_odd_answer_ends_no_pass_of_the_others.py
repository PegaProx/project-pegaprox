"""What one cluster answers ends no background pass of the others.

The guest index refresher, the metric alerts, the node-down watch, the event alerts and the
weekly restore tests each go over every cluster in one loop. Each put the read of a cluster in
a try of its own, and then used what the cluster sent outside it: a VMID of a superscript digit
passed str.isdigit() and raised in int(), Infinity raised OverflowError, a type or a node that
is a list could not be hashed, a CPU load sent as text repeated itself and raised at the
comparison, a node state that is a number had no lower(), and a backup time past the year 9999
or a free space of -Infinity raised while the run was formatted. The pass ended there, for the
clusters after that one too, every time it ran.

Now the guest list drops a row that names no guest, each of the loops takes only what it can
use of a row, and the index judges each list inside the cluster's own try.
MK Jan 2027
"""
import json
import types
from unittest.mock import patch

import pytest

import pegaprox.background.alerts as al
import pegaprox.core.manager as mgrmod
from pegaprox.background import alert_events
from pegaprox.background import restore_tests as RT
from pegaprox.core import backup_verify as bv
from pegaprox.core import recovery
from pegaprox.models.tasks import PegaProxConfig

from test_guest_search_index import _Pve, _cfgs, _guests, index  # noqa: F401
from test_restore_tests_schedule import (GIB, NOW, POLICY, SUNDAY, _VOL, _bk, _g, _Mgr, _Resp,  # noqa: F401
                                         clusters)

ODD_ROWS = {
    'superscript': {'vmid': '\u00b2'},
    'infinity': {'vmid': float('inf')},
    'thousands of digits': {'vmid': '9' * 5000},
    'a list as type': {'vmid': 500, 'type': ['qemu']},
    'an object as VMID': {'vmid': {'n': 500}},
}


def _odd(over):
    return dict({'name': 'own-vm', 'node': 'n1', 'type': 'qemu', 'status': 'running'}, **over)


# --- the guest index ------------------------------------------------------------------------

@pytest.mark.parametrize('over', list(ODD_ROWS.values()), ids=list(ODD_ROWS))
def test_an_odd_row_costs_the_index_no_other_cluster(index, over):  # noqa: F811
    import pegaprox.globals as ppglobals
    bad = _Pve([_odd(over)], {})
    good_guests = _guests(1, start=100)
    good = _Pve(good_guests, _cfgs(good_guests))
    # the odd cluster first: the pass used to end at it before any config was read
    ppglobals.cluster_managers['mallory'] = bad
    ppglobals.cluster_managers['globex'] = good
    assert index.refresh_pass() == 1
    assert sorted(index.snapshot('globex')) == [('qemu', 100)]
    assert index.snapshot('globex')[('qemu', 100)]['notes'] == 'guest 100'


def test_a_row_the_index_cannot_key_is_left_out_and_the_rest_of_the_list_is_read(index):  # noqa: F811
    import pegaprox.globals as ppglobals
    guests = _guests(2, start=100)
    pve = _Pve([_odd(o) for o in ODD_ROWS.values()] + guests, _cfgs(guests))
    ppglobals.cluster_managers['c1'] = pve
    assert index.refresh_pass() == 2
    assert sorted(index.snapshot('c1')) == [('qemu', 100), ('qemu', 101)]
    # and the ones it can key go by their number, whether the list sends it as text or not
    assert index.states_of([{'vmid': '102', 'type': 'lxc', 'status': 'stopped'},
                            {'vmid': 103, 'type': 'qemu', 'status': 'running'}] + [_odd(o) for o in ODD_ROWS.values()]) \
        == {('lxc', 102): 'stopped', ('qemu', 103): 'running'}


# --- the guest list itself ------------------------------------------------------------------

def test_the_guest_list_drops_a_row_that_names_no_guest():
    rows = [{'vmid': 101, 'type': 'qemu', 'node': 'pve1', 'name': 'db01', 'status': 'running'},
            {'vmid': '\u00b2', 'type': 'qemu', 'node': 'pve1'}, {'vmid': 1e300, 'type': 'qemu', 'node': 'pve1'},
            {'vmid': True, 'type': 'qemu', 'node': 'pve1'}, {'vmid': 102, 'type': ['qemu'], 'node': 'pve1'},
            {'vmid': 103, 'type': 'lxc', 'node': ['pve1']}, {'vmid': 104, 'type': 'lxc', 'node': 7}, 'not a row',
            {'vmid': 100, 'type': 'lxc', 'node': 'pve2', 'name': 'ct', 'status': 'stopped'}]

    class _Answer:
        status_code = 200

        @staticmethod
        def json():
            return {'data': json.loads(json.dumps(rows))}

    m = mgrmod.PegaProxManager('c1', PegaProxConfig({
        'name': 'lab', 'host': '127.0.0.1', 'api_port': 8006, 'user': 'root@pam', 'pass': 'x'}))
    m.is_connected, m.session = True, True
    m._create_session = lambda: types.SimpleNamespace(get=lambda url, **kw: _Answer())
    got = m.get_vm_resources()
    assert [(r['vmid'], r['type'], r['node']) for r in got] == [(100, 'lxc', 'pve2'), (101, 'qemu', 'pve1')]


# --- the event alerts -----------------------------------------------------------------------

def test_the_tags_of_a_cluster_take_only_the_rows_with_a_number(db):
    # the tags go by the VMID alone
    rows = [dict(_odd(o), tags='web') for k, o in ODD_ROWS.items() if k != 'a list as type']
    rows += [{'vmid': 101, 'type': 'qemu', 'tags': 'DB;no-backup'}, {'vmid': '102', 'type': 'lxc', 'tags': ['ct']}]
    assert alert_events.guest_tags('c1', rows) == {101: {'db', 'no-backup'}, 102: {'ct'}}


# --- the metric alerts ----------------------------------------------------------------------

RULE = {'name': 'r', 'metric': 'cpu', 'operator': '>', 'channels': [], 'target_type': 'node',
        'target_id': 'pve1', 'threshold': 80, 'enabled': True, 'severity': 'auto'}


@pytest.mark.parametrize('cpu', ['0.1', [1], 10 ** 400, float('nan')], ids=['text', 'list', 'huge', 'nan'])
def test_a_load_that_is_no_number_ends_no_rule_of_another_cluster(api, db, cpu):
    for cid, load in (('acme', cpu), ('globex', 0.95)):
        m = api.make_fake_manager(cluster_id=cid, get_node_summary={'cpu': load})
        m.config = types.SimpleNamespace(name=cid, host='h', enabled=True)
        api.set_manager(cid, m)
    rules = {'enabled': True, 'alerts': [dict(RULE, id='r-acme', cluster_id='acme'),
                                         dict(RULE, id='r-globex', cluster_id='globex')]}
    seen = {}
    with patch.object(al, 'load_alerts_config', return_value=rules), \
            patch.dict(al._alert_last_sent, clear=True), \
            patch.object(al, 'dispatch_alert', return_value=(False, False, [], [])), \
            patch.object(al, '_upsert_active_alert'), \
            patch.object(al, '_record_eval', side_effect=lambda alert_id, **kw: seen.setdefault(alert_id, kw)):
        al.check_and_send_alerts()
    assert seen['r-acme'].get('reason', '').startswith("metric 'cpu' returned no number"), seen['r-acme']
    assert seen['r-globex'].get('triggered') is True, seen['r-globex']


# --- the node-down watch --------------------------------------------------------------------

@pytest.mark.parametrize('answer', [{'status': 1}, {'status': ['online']}, 'online'], ids=['number', 'list', 'no dict'])
def test_a_node_state_that_is_no_text_ends_no_watch_of_another_cluster(api, db, answer):
    for cid, statuses in (('acme', {'pve1': {'status': 'online'}, 'pve2': answer}),
                          ('globex', {'n1': {'status': 'offline'}})):
        api.set_manager(cid, api.make_fake_manager(cluster_id=cid, get_node_status=statuses))
    with patch.dict(al._node_offline_streak, clear=True), patch.dict(al._node_last_status, clear=True), \
            patch.object(al, 'load_server_settings', return_value={'alert_node_status': True}):
        al.check_node_status_transitions()
        assert al._node_offline_streak.get(('globex', 'n1')) == 1
        assert ('acme', 'pve2') not in al._node_offline_streak


# --- the weekly restore tests ---------------------------------------------------------------

def _shared(guests, content):
    return _Mgr(guests, content, storages=[{'storage': 'pbs', 'type': 'pbs', 'content': 'backup', 'shared': 1}])


def test_a_node_that_is_no_text_ends_no_pick_of_another_cluster(clusters):
    # a backup on shared storage is restored on the node of the guest's row
    clusters['acme'] = _shared([_g(100, node=['pve1'], status='stopped')], {'pbs': [_bk(100, 2)]})
    clusters['globex'] = _shared([_g(200)], {'pbs': [_bk(200, 2)]})
    picks = recovery.pick(POLICY, clusters, now=NOW)
    assert [(p['cluster_id'], p['vmid'], p['node']) for p in picks] == [('globex', 200, 'pve1')]


def test_a_backup_time_past_the_year_9999_ends_no_run(clusters, monkeypatch, db):
    late = dict(_bk(100, 2), ctime=10 ** 12)
    clusters['acme'] = _Mgr([_g(100)], {'pbs': [late]})
    clusters['globex'] = _Mgr([_g(200)], {'pbs': [_bk(200, 2)]})
    calls = []
    monkeypatch.setattr(bv, 'run_verification',
                        lambda m, p: calls.append((p['cluster_id'], p['vmid'])) or {'id': 'x', 'status': 'passed'})
    RT._run_slot(SUNDAY, POLICY)
    assert calls == [('globex', 200)]
    last = recovery.load_state()['last_run']
    assert last['state'] == 'done', last
    odd = next(r for r in last['results'] if r['vmid'] == 100)
    assert odd['status'] == 'skipped' and 'time' in odd['cause'], odd


@pytest.mark.parametrize('avail', [float('-inf'), float('nan'), 10 ** 400], ids=['-inf', 'nan', 'huge'])
def test_a_free_space_that_is_no_byte_count_is_no_room(monkeypatch, avail):
    mgr = _Mgr([], {}, backup_config='scsi0: local-lvm:vm-100-disk-0,size=8G\n')
    real = mgr._api_get

    def get(url, timeout=None, params=None):
        if url.endswith('/status'):
            return _Resp(200, {'active': 1, 'total': GIB, 'avail': avail})
        return real(url, timeout, params)
    monkeypatch.setattr(mgr, '_api_get', get)
    short = bv.room_for(mgr, 'pve1', _VOL, 'qemu', {}, 2 * GIB)
    assert short and short['reason'] == 'space_unknown', short
