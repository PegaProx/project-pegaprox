"""Known OCFS2 issues of the kernels (core/ocfs2_kernels.py ISSUES), what the status and a kernel
check say of them.

An issue counts for every release until a release that carries its fix is marked, by series:
that release and the later ones of its series are clear, every other release is not. Only a
release PegaProx's own tests ran (SHIPPED) can be marked, so nobody marks a kernel from
reading a changelog. No kernel carries a fix of any of them yet: every one has them all (the
direct write issue, a node back inside the dead time, the failed mark of a removed region).

  * the status names each issue once, with the nodes whose running kernel has it, as a note:
    what protects the guests is the image layout, which has its own items
  * the plan of a kernel check says the check does not test for it
  * GET /api/ocfs2/kernels lists the issues with the releases they were seen on

MK Dec 2026
"""
import pytest

from _ocfs2_fake_watch import MANAGED, look, of, watch
from pegaprox.core import ocfs2_kernels as K

ID = 'dio_growth_stale'
ALL = [i['id'] for i in K.ISSUES]
RUN = {'release': '7.0.20-1-pve', 'result': 'ok', 'checked': '2026-12-01', 'checks': ('mount', 'reboot', 'crash'),
       'note': ''}


@pytest.fixture
def lists(monkeypatch):
    def set_(shipped=(), fixed=None):
        monkeypatch.setattr(K, 'SHIPPED', tuple(shipped))
        issues = tuple(dict(i, fixed=dict(fixed)) if fixed is not None and i['id'] == ID else i for i in K.ISSUES)
        monkeypatch.setattr(K, 'ISSUES', issues)
        K._check_lists()
    return set_


def test_the_direct_write_issue_is_listed_with_the_kernels_it_was_seen_on():
    (it,) = [i for i in K.ISSUES if i['id'] == ID]
    assert it['seen'] == ('7.0.2-6-pve', '7.0.14-26-pve', '7.0.14-30-pve')
    # no kernel carries a fix yet; whoever marks one changes this line in the same commit
    assert it['fixed'] == {}
    assert 'lost' in it['why'] and 'deleted file' in it['why'] and 'metadata' in it['why']
    K._check_lists()


@pytest.mark.parametrize('release', ['7.0.2-6-pve', '7.0.14-26-pve', '7.0.14-30-pve', '7.0.30-1-pve', '6.17.13-21-pve',
                                     '7.1.0-1-pve', None, 'not a kernel'])
def test_every_kernel_has_it_until_a_fixed_one_is_marked(release):
    assert [i['id'] for i in K.issues(release)] == ALL


def _has(release):
    return ID in [i['id'] for i in K.issues(release)]


def test_a_marked_release_clears_itself_and_the_later_ones_of_its_series(lists):
    lists(shipped=(RUN,), fixed={'7.0': '7.0.20-1-pve'})
    assert not _has('7.0.20-1-pve') and not _has('7.0.21-3-pve')
    # the others stay, their fix is not marked
    assert [i['id'] for i in K.issues('7.0.20-1-pve')] == [x for x in ALL if x != ID]
    assert _has('7.0.19-9-pve')
    # compared by numbers: 7.0.3 comes before 7.0.20
    assert _has('7.0.3-1-pve')
    # another series is not cleared by it
    assert _has('7.1.0-1-pve')


@pytest.mark.parametrize('fixed', [
    {'7.0': '7.0.20-1-pve'},                 # a release no test run of PegaProx saw
    {'7.1': '7.0.20-1-pve'},                 # filed under another series
    {'7.0': '7.0.20'},                       # not what uname -r prints
])
def test_a_fix_nobody_ran_is_refused(lists, fixed):
    with pytest.raises(ValueError):
        lists(shipped=() if fixed == {'7.0': '7.0.20-1-pve'} else (RUN,), fixed=fixed)


def test_an_issue_without_its_reason_or_with_a_guessed_release_does_not_load(monkeypatch):
    good = dict(K.ISSUES[0])
    for bad in (dict(good, why=''), dict(good, seen=('7.0.14',)), dict(good, id='Not An Id'),
                dict(good, fixed=['7.0.20-1-pve'])):
        monkeypatch.setattr(K, 'ISSUES', (bad,))
        with pytest.raises(ValueError):
            K._check_lists()
    monkeypatch.setattr(K, 'ISSUES', (good, dict(good)))
    with pytest.raises(ValueError):
        K._check_lists()


def _of_issue(its):
    return [i for i in of(its, 'kernel_known_issue') if i['issue'] == ID]


def test_the_status_names_the_issue_once_with_its_nodes():
    its, _u, view, _c = watch(look(None, MANAGED, kernels=[]))
    (it,) = _of_issue(its)
    assert it['severity'] == 'info' and it['issue'] == ID
    assert it['nodes'] == ['node1', 'node2', 'node3']
    assert 'node1, node2, node3' in it['message'] and 'No kernel is known to carry a fix yet' in it['message']
    assert view['kernels']['issues'] == dict.fromkeys(ALL, ['node1', 'node2', 'node3'])
    assert sorted(i['issue'] for i in of(its, 'kernel_known_issue')) == sorted(ALL)


def test_a_node_on_a_fixed_kernel_is_left_out(lists):
    lists(shipped=(dict(RUN, release='7.0.6-2-pve'),), fixed={'7.0': '7.0.6-2-pve'})
    its, _u, view, _c = watch(look(None, MANAGED, kernels=[]))
    # node1 runs 7.0.14-26, node2 7.0.6-2 and node3 7.0.2-6
    (it,) = _of_issue(its)
    assert it['nodes'] == ['node3'] and 'carry its fix from 7.0.6-2-pve' in it['message']
    lists(shipped=(dict(RUN, release='7.0.2-6-pve'),), fixed={'7.0': '7.0.2-6-pve'})
    its, _u, view, _c = watch(look(None, MANAGED, kernels=[]))
    assert not _of_issue(its) and ID not in view['kernels']['issues']


def test_the_code_is_a_note_never_an_alarm():
    from pegaprox.background import ocfs2_health as H
    assert 'kernel_known_issue' in H.info_titles() and 'kernel_known_issue' not in H.ALERT_CODES


def test_the_heartbeat_issues_of_the_lab_are_listed_with_their_kernels():
    by = {i['id']: i for i in K.ISSUES}
    # a node back inside the dead time (seen on the survivors' kernels) and the failed mark
    # of a removed region (seen on pve1 and pve2 in the region stage)
    assert by['dead_time_rejoin']['seen'] == ('7.0.14-26-pve', '7.0.14-30-pve')
    assert 'bundle 6' in by['dead_time_rejoin']['why']
    assert by['region_drop_failed_mark']['seen'] == ('7.0.6-2-pve', '7.0.14-26-pve')
    assert 'fence' in by['region_drop_failed_mark']['why']
    assert all(by[x]['fixed'] == {} for x in by)


def test_the_allocator_deadlock_of_the_lab_is_listed_with_its_kernels():
    # reproduced on the two nodes that deleted at once; the third (7.0.14-26) only waited behind them
    by = {i['id']: i for i in K.ISSUES}
    it = by['suballoc_reclaim_deadlock']
    assert it['seen'] == ('7.0.2-6-pve', '7.0.14-30-pve') and it['fixed'] == {}
    assert '107451a4d732' in it['why'] and 'localalloc does not help' in it['why']
    # a kernel of the list has it until a tested release of its series is marked fixed
    assert 'suballoc_reclaim_deadlock' in [i['id'] for i in K.issues('7.0.14-26-pve')]


def test_the_kernel_list_carries_the_issues():
    rows = K.issue_list()
    (it,) = [r for r in rows if r['id'] == ID]
    assert it['seen'] == ['7.0.2-6-pve', '7.0.14-26-pve', '7.0.14-30-pve'] and it['fixed'] == {}
    assert set(it) == {'id', 'title', 'why', 'seen', 'fixed'}


@pytest.fixture
def env(db, monkeypatch):
    import _ocfs2_kq as KQ
    from _ocfs2_flows import WITH_DATASTORE, Cluster, db_domain, make_env
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    return KQ.make(monkeypatch, e)


def test_a_kernel_check_says_it_does_not_test_for_the_issue(env):
    from _ocfs2_flows import plan
    p = plan(env, 'kernel-qualify', {'node': 'node2', 'kernel': '7.0.14-26-pve', 'soak_minutes': 15,
                                     'return_guests': True})
    assert p.ok, p.public()['refusals']
    infos = {i['code']: i['message'] for i in p.public()['infos']}
    assert 'does not test for' in infos['kq_known_issue'] and '7.0.14-26-pve' in infos['kq_known_issue']
