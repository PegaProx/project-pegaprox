"""Parts of the health check another module brings (ocfs2_eval._ITEM_MODULES): items(look)
gets the Look of each domain and answers (items, unknown, view, carry).

  * its items and unknowns join the domain's, its view lands in the status under its key and
    reaches a caller without cluster.admin only through its own public(); what it carries
    comes back to it with the next look of the same domain, together with the time of that look
  * its TITLES count for the alert rule and the fixed texts; a code it names twice is not taken
  * a module that breaks, or answers in another shape, makes its part unknown and nothing more
  * the Look reads each list of the cluster API once per cycle, and rates a kernel unknown when
    the admin's list was not read

MK Dec 2026
"""
import sys
import types

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_state

KEY = 'pp_fake_watch'


def _watch(record):
    mod = types.ModuleType(KEY)
    mod.TITLES = {'watch_slow': 'something is slow'}
    mod.INFO_TITLES = {'watch_note': 'a note of the watch'}

    def items(look):
        record.append({'carry': look.carry.get(KEY), 'since': look.since, 'managed': look.managed,
                       'nodes': sorted(look.readable), 'storages': look.cluster_list('/storage')})
        n = (look.carry.get(KEY) or {}).get('n', 0) + 1
        return ([E.item('watch_slow', 'warning', 'slow, see /dev/dm-7', node='node1'),
                 E.item('watch_note', 'info', 'noted')],
                [{'node': 'node2', 'what': 'watch', 'why': 'no file'}],
                {'n': n, 'secret': '/dev/dm-7'}, {'n': n})
    mod.items = items
    mod.public = lambda view: {'n': view['n']}
    return mod


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    monkeypatch.setattr(H, '_opener', e.c.opener)
    monkeypatch.setattr(H, '_cache', {})
    return e


@pytest.fixture
def record(monkeypatch):
    seen = []
    mod = _watch(seen)
    monkeypatch.setitem(sys.modules, KEY, mod)
    monkeypatch.setattr(E, '_ITEM_MODULES', (KEY,))
    return seen


def _look_once(env):
    d = ocfs2_state.list_domains(CID)[0]
    seen = H._Seen(CID, env.mgr)
    H._look(H._managed_target(d), seen)
    return H._cache[(CID, N.CLUSTER)], seen


def test_its_items_view_and_carry_go_through_the_look_and_the_cache(env, record):
    entry, _seen = _look_once(env)
    assert {'watch_slow', 'watch_note'} <= {i['code'] for i in entry['items']}
    assert {'node': 'node2', 'what': 'watch', 'why': 'no file'} in entry['unknown']
    assert entry['views'] == {KEY: {'n': 1, 'secret': '/dev/dm-7'}} and entry['carry'] == {KEY: {'n': 1}}
    assert record[0]['carry'] is None and record[0]['since'] is None and record[0]['managed'] is True
    assert record[0]['nodes'] == ['node1', 'node2', 'node3'] and record[0]['storages'] is not None
    first = entry['checked_at']
    entry, _seen = _look_once(env)
    assert record[1]['carry'] == {'n': 1} and record[1]['since'] == first
    assert entry['carry'] == {KEY: {'n': 2}}


def test_a_caller_without_cluster_admin_gets_only_what_public_lets_through(env, record):
    _look_once(env)
    full = H.status(CID)['domains'][0]
    assert 'carry' not in full and full['views'][KEY]['secret'] == '/dev/dm-7'
    pub = H.public_view(full)
    assert pub['views'] == {KEY: {'n': 1}}
    slow = next(i for i in pub['items'] if i['code'] == 'watch_slow')
    assert slow['message'] == 'Something is slow: node node1.'


def test_its_titles_count_for_the_alerts_and_a_code_named_twice_is_not_taken(record, monkeypatch):
    assert 'watch_slow' in H.ALERT_CODES and 'watch_note' not in H.ALERT_CODES
    assert H.title('watch_note') == 'a note of the watch'
    sys.modules[KEY].TITLES = dict(sys.modules[KEY].TITLES, datastore_hanging='taken over')
    assert H.title('datastore_hanging') == H.TITLES['datastore_hanging']
    monkeypatch.setattr(E, '_ITEM_MODULES', ())
    assert 'watch_slow' not in H.ALERT_CODES and H.ALERT_CODES == tuple(sorted(H.TITLES))


@pytest.mark.parametrize('answer', [RuntimeError('broken'), ([], []), ('not a list', [], {}, {}),
                                    ([{'code': 'x', 'severity': 'loud'}], [], {}, {})])
def test_a_module_that_breaks_makes_its_part_unknown_and_nothing_more(env, record, answer):
    def items(look):
        if isinstance(answer, Exception):
            raise answer
        return answer
    sys.modules[KEY].items = items
    entry, _seen = _look_once(env)
    assert {'node': None, 'what': KEY} in [{'node': u['node'], 'what': u['what']} for u in entry['unknown']]
    assert KEY not in entry['views'] and entry['state'] != 'ok'
    assert {'datastore_not_mounted', 'cluster_conf_differs'}.isdisjoint({i['code'] for i in entry['items']})


def test_the_look_reads_each_cluster_list_once_and_rates_kernels_with_the_admins_list(env):
    asked = []

    def lists(path):
        asked.append(path)
        return [{'sid': 'vm:100'}]
    look = E.Look(N.DOMAIN, N.domain(full=False), lists=lists, kernels=None)
    assert look.cluster_list('/cluster/ha/resources') == look.cluster_list('/cluster/ha/resources')
    assert asked == ['/cluster/ha/resources']
    assert E.Look(N.DOMAIN, {}).cluster_list('/storage') is None
    broken = E.Look(N.DOMAIN, {}, lists=lambda path: 1 / 0)
    assert broken.cluster_list('/storage') is None
    assert look.kernels_tested('7.0.14-26-pve')['state'] == 'unknown'
    known = E.Look(N.DOMAIN, {}, kernels=[{'kernel': '7.0', 'note': '', 'added_by': 'root', 'added_at': None}])
    assert known.kernels_tested('7.0.14-26-pve')['state'] == 'patch'
    assert known.kernels_tested('6.17.13-21-pve')['state'] == 'untested'
    assert E.Look(dict(N.DOMAIN, managed=True), {}, maintenance=['node2']).maintenance_nodes == frozenset({'node2'})
    assert E.Look(N.DOMAIN, {}).managed is False
