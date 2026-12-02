"""The list of kernels OCFS2 ran on rates every kernel a node runs or boots next: tested
(that exact release), patch (another release of a listed series), untested, bad, unknown.
A series is compared by its numbers, never as text, and a known bad kernel beats every
entry that would let it pass.

The shipped list holds only what a test run really saw, as uname -r printed it. Until those
runs it is empty, and the checks refuse anything that looks written from memory.

MK Dec 2026
"""
import copy

import pytest

from pegaprox.core import ocfs2_kernels as K

RUN = {'release': '7.0.14-26-pve', 'result': 'ok', 'checked': '2026-11-30',
       'checks': ('mount', 'reboot', 'crash', 'path_loss'), 'note': 'io_uring on dm-multipath fails; aio=native'}


@pytest.fixture
def lists(monkeypatch):
    """SHIPPED and BAD as a test sets them, checked the way the module checks its own"""
    def set_(shipped=(), bad=()):
        monkeypatch.setattr(K, 'SHIPPED', tuple(shipped))
        monkeypatch.setattr(K, 'BAD', tuple(bad))
        K._check_lists()
    return set_


def test_the_shipped_list_waits_for_the_test_runs():
    # Filled from `uname -r` of the nodes the runs used, entry by entry, never from memory.
    # Whoever fills it changes this line in the same commit.
    assert K.SHIPPED == ()
    assert K.BAD == ()
    K._check_lists()


@pytest.mark.parametrize('field,value', [
    ('release', '7.0.14'),             # no ABI number and no flavour: not what uname -r prints
    ('release', '7.0'),                # a series is no tested release
    ('release', '7.0.*-pve'),
    ('release', '7.0.14-26'),
    ('release', ' 7.0.14-26-pve'),
    ('result', 'good'),
    ('result', 'bad'),                 # a failed run goes into BAD with its reason
    ('checked', 'Nov 2026'),
    ('checked', '2099-01-01'),         # a run after the list was written
    ('checks', ('mount',)),            # mounted once is not a test of a kernel
    ('checks', ('mount', 'reboot', 'crash', 'benchmark')),
    ('checks', ['mount', 'reboot', 'crash']),
    ('note', 'x' * 201),
])
def test_an_entry_that_looks_guessed_is_refused(field, value):
    e = dict(RUN)
    e[field] = value
    with pytest.raises(ValueError):
        K._check_entry(e)
    assert K._check_entry(dict(RUN)) == RUN


def test_an_entry_without_its_date_or_with_a_key_of_its_own_is_refused():
    for drop in ('release', 'result', 'checked', 'checks'):
        e = dict(RUN)
        del e[drop]
        with pytest.raises(ValueError):
            K._check_entry(e)
    with pytest.raises(ValueError):
        K._check_entry(dict(RUN, source='forum post'))


def test_a_list_with_a_release_twice_or_a_bad_entry_without_reason_does_not_load(lists):
    with pytest.raises(ValueError):
        lists(shipped=(RUN, dict(RUN)))
    with pytest.raises(ValueError):
        lists(bad=({'series': '7.1'},))
    with pytest.raises(ValueError):
        lists(bad=({'series': '7.1', 'release': '7.1.2-1-pve', 'why': 'both'},))
    with pytest.raises(ValueError):
        lists(bad=({'release': '7.1.2', 'why': 'not a release'},))


@pytest.mark.parametrize('release,want', [
    ('7.0.14-26-pve', '7.0'), ('7.0.1-1-pve', '7.0'), ('7.10.2-1-pve', '7.10'), ('7.1', '7.1'),
    ('07.01.3-1-pve', '7.1'), ('6.17.13-21-pve', '6.17'), ('7', None), ('pve-7.0', None), (None, None),
    ('7.0x.1', None),
])
def test_a_series_is_read_by_its_numbers(release, want):
    assert K.series(release) == want


def test_exact_patch_untested_and_unknown(lists):
    lists(shipped=(RUN,))
    st = K.status('7.0.14-26-pve')
    assert st['state'] == 'tested' and st['source'] == 'shipped' and st['entry'] == RUN
    assert 'aio=native' in st['note'] and st['list_version'] == K.LIST_VERSION
    assert K.status('7.0.6-2-pve')['state'] == 'patch'
    # 7.0.1 is no prefix of 7.0.14 here, and 7.1 none of 7.10
    assert K.status('7.0.1-1-pve')['state'] == 'patch'
    assert K.status('7.1.0-1-pve')['state'] == 'untested'
    assert K.status('70.1.0-1-pve')['state'] == 'untested'
    for nothing in (None, '', 'linux', '7.0.14-26-pve; reboot', 'x' * 70):
        assert K.status(nothing)['state'] == 'unknown'


def test_a_series_is_never_matched_as_text(lists):
    lists(shipped=(dict(RUN, release='7.1.4-2-pve'),))
    assert K.status('7.10.2-1-pve')['state'] == 'untested'
    assert K.status('7.1.9-1-pve')['state'] == 'patch'
    lists(bad=({'release': '7.0.1-1-pve', 'why': 'loses the journal'},))
    assert K.status('7.0.14-1-pve')['state'] == 'untested'
    assert K.status('7.0.1-1-pve')['state'] == 'bad'


def test_what_an_admin_added_rates_its_release_and_a_series_entry_its_series(lists):
    lists()
    admin = [{'kernel': '7.0.14-26-pve', 'note': 'ran a week on our nodes', 'added_by': 'root@pam',
              'added_at': '2026-12-01T10:00:00Z'}]
    st = K.status('7.0.14-26-pve', admin)
    assert st['state'] == 'tested' and st['source'] == 'admin' and st['note'] == 'ran a week on our nodes'
    # an exact release lets no other release of its series in, not even as a canary: the admin
    # picked the release, not the series
    assert K.status('7.0.20-1-pve', admin)['state'] == 'untested'
    assert K.status('7.0.20-1-pve')['state'] == 'untested'
    # a series an admin lets in: its releases pass as patches, never as tested
    assert K.status('7.1.3-1-pve', ['7.1'])['state'] == 'patch'
    assert K.status('7.1.3-1-pve', [{'kernel': '7.01'}])['state'] == 'patch'
    assert K.status('7.10.3-1-pve', ['7.1'])['state'] == 'untested'
    # what is neither a release nor a series lets nothing in
    assert K.status('7.1.3-1-pve', ['7.*', {'kernel': None}, {'note': 'x'}, 42])['state'] == 'untested'


def test_a_known_bad_kernel_beats_every_entry_that_lets_it_pass(lists):
    lists(shipped=(RUN,), bad=({'series': '7.0', 'why': 'o2hb stalls on dm-multipath'},))
    st = K.status('7.0.14-26-pve', ['7.0.14-26-pve', '7.0'])
    assert st['state'] == 'bad' and st['source'] == 'bad' and 'stalls' in st['note']
    lists(shipped=(RUN,), bad=({'release': '7.0.14-26-pve', 'why': 'loses writes after a fence'},))
    assert K.status('7.0.14-26-pve')['state'] == 'bad'
    assert K.status('7.0.15-1-pve')['state'] == 'patch'


def test_the_status_keys_are_the_contract():
    assert set(K.status('7.0.14-26-pve')) == {'state', 'series', 'source', 'entry', 'note', 'list_version'}
    assert set(K.status(None)) == {'state', 'series', 'source', 'entry', 'note', 'list_version'}
    assert set(K.STATES) == {'tested', 'patch', 'untested', 'bad', 'unknown'}
    assert set(K.HOLDS) == {'bad', 'untested', 'unknown', 'not_ready'}
    assert K.MODULES == ('ocfs2', 'ocfs2_stack_o2cb', 'ocfs2_stackglue', 'ocfs2_nodemanager', 'ocfs2_dlm',
                         'ocfs2_dlmfs')


def test_the_listing_has_every_entry_by_version_with_where_it_came_from(lists):
    lists(shipped=(RUN, dict(RUN, release='7.0.2-6-pve')), bad=({'series': '6.17', 'why': 'no OCFS2 fixes'},))
    rows = K.listing([{'kernel': '7.10.1-1-pve', 'note': '', 'added_by': 'root@pam', 'added_at': 't'}, '7.1',
                      'not a kernel'])
    assert [r['kernel'] for r in rows] == ['6.17', '7.0.2-6-pve', '7.0.14-26-pve', '7.1', '7.10.1-1-pve']
    by = {r['kernel']: r for r in rows}
    assert by['6.17']['result'] == 'bad' and by['6.17']['kind'] == 'series' and by['6.17']['note'] == 'no OCFS2 fixes'
    assert by['7.0.14-26-pve']['source'] == 'shipped' and by['7.0.14-26-pve']['checks'] == list(RUN['checks'])
    assert by['7.10.1-1-pve']['source'] == 'admin' and by['7.10.1-1-pve']['added_by'] == 'root@pam'
    assert by['7.1']['kind'] == 'series' and by['7.1']['result'] == 'ok'
    assert all(set(r) == {'kernel', 'kind', 'source', 'result', 'note', 'checked', 'checks', 'added_by', 'added_at',
                          'cluster_id', 'node', 'soak_minutes'} for r in rows)
    # those three are a kernel check's alone
    assert all(r['cluster_id'] is None and r['node'] is None and r['soak_minutes'] is None for r in rows)


def test_the_functions_change_nothing_they_are_given(lists):
    lists(shipped=(RUN,))
    admin = [{'kernel': '7.1.0-1-pve', 'note': 'n', 'added_by': 'a', 'added_at': 't'}]
    before = copy.deepcopy(admin)
    K.status('7.1.0-1-pve', admin)
    K.listing(admin)
    assert admin == before and K.SHIPPED == (RUN,)


def test_the_rows_an_admin_keeps_rate_and_list_as_they_read_back(db, lists):
    # what ocfs2_state hands over is what the rating and the listing take, unchanged
    from pegaprox.core import ocfs2_state as S
    lists()
    assert S.add_kernel('7.0.14-26-pve', 'ran a week on our nodes', 'root@pam')
    assert S.add_kernel('7.1', 'the whole series', 'alice')
    admin = S.list_kernels()
    st = K.status('7.0.14-26-pve', admin)
    assert st['state'] == 'tested' and st['source'] == 'admin' and st['note'] == 'ran a week on our nodes'
    assert K.status('7.0.20-1-pve', admin)['state'] == 'untested'
    assert K.status('7.1.3-1-pve', admin)['state'] == 'patch'
    assert K.status('7.10.3-1-pve', admin)['state'] == 'untested'
    by = {r['kernel']: r for r in K.listing(admin)}
    assert set(by) == {'7.0.14-26-pve', '7.1'}
    assert by['7.1']['kind'] == 'series' and by['7.1']['added_by'] == 'alice'
    assert by['7.0.14-26-pve']['kind'] == 'release' and by['7.0.14-26-pve']['source'] == 'admin'
    assert [by[a['kernel']]['added_at'] for a in admin] == [a['added_at'] for a in admin]
