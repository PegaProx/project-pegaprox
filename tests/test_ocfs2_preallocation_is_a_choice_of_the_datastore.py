"""How new disks of a datastore take their space (preallocation metadata, falloc, full or off),
whether its guests discard, and whether it gets the daily trim (core/ocfs2_flows.py, the
datastore create and import plans and jobs; api/ocfs2.py reads them):

  * the plans carry the three choices into their digest and facts and say what each mode
    trades; falloc and full are refused with volume chains, falloc on a filesystem without
    unwritten extents; discard on a datastore written in full is a warning
  * metadata is the default: each image has its full length from the start, which keeps the
    guests clear of the kernel issue of growing images. A plan that sets thin is refused
    without the admin's word for it (thin_ack) and carries the risk as a warning with it; an
    import that keeps a thin storage says so
  * a new storage is created with the mode and read back: one that reads back otherwise fails
    the step and is taken back
  * an import keeps the mode of the storage it takes over unless the plan names another,
    which a PUT sets with its way back (the key deleted again where the storage had none)
  * the features mkfs gave the filesystem go into the row; falloc on one without unwritten
    extents stops at the superblock step
  * the reclaim file is written only when the new datastore changes it, and goes back as it
    was when a later step fails

MK Dec 2026
"""
import pytest
from flask import Flask

import _ocfs2_flows as FF
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.api import ocfs2 as R
from pegaprox.core import ocfs2_files as F, ocfs2_state

NEW = {'wwid': N.FREE, 'storeid': 'ocfsnew', 'slots': 0, 'snapshot_mode': 'internal'}
IMPORT = {'wwid': N.DATA, 'storeid': 'ocfsdata', 'snapshot_mode': 'internal'}


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    # the datastore job alone: with online region changes on, a create also moves the regions,
    # which the region tests cover
    ocfs2_state.save_switch('ocfs2_online_regions', False)
    return e


@pytest.fixture
def lost(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain(datastore=False)
    ocfs2_state.save_switch('ocfs2_online_regions', False)
    return e


def _storage(env, sid):
    return next((e for e in env.pve.data['/storage'] if e.get('storage') == sid), None)


def _row(sid):
    return next(s for s in ocfs2_state.list_domains(CID)[0]['datastores'] if s['storeid'] == sid)


def _codes(p, kind='refusals'):
    return [i['code'] for i in p[kind]]


# --- the plans ------------------------------------------------------------------------------

def test_the_mode_goes_into_the_digest_and_the_facts(env):
    meta = plan(env, 'datastore-create', dict(NEW, preallocation='metadata'))
    full = plan(env, 'datastore-create', dict(NEW, preallocation='full'))
    assert meta.ok and full.ok
    assert meta.digest() != full.digest()
    f = full.public()['facts']
    assert (f['preallocation'], f['guest_trim'], f['space_reclaim']) == ('full', False, 'daily')
    assert 'preallocation_mode' in _codes(full.public(), 'infos')
    assert 'preallocation full' in next(s['text'] for s in full.steps if s['id'] == 'storage')


@pytest.mark.parametrize('mode', ['falloc', 'full'])
def test_preallocation_never_goes_with_volume_chains(env, mode):
    env.c.pve.update({n: '9.3.1' for n in ('node1', 'node2', 'node3')})
    p = plan(env, 'datastore-create', dict(NEW, snapshot_mode='volume-chain', preallocation=mode)).public()
    assert _codes(p) == ['falloc_with_chain'], p['refusals']
    assert plan(env, 'datastore-create', dict(NEW, snapshot_mode='volume-chain', preallocation='metadata')).ok


def test_discard_on_a_datastore_written_in_full_is_a_warning(env):
    p = plan(env, 'datastore-create', dict(NEW, preallocation='full', guest_trim=True)).public()
    assert p['ok'] and 'guest_trim_full' in _codes(p, 'warnings')
    p = plan(env, 'datastore-create', dict(NEW, preallocation='falloc', guest_trim=True)).public()
    assert 'guest_trim_full' not in _codes(p, 'warnings')


def test_no_daily_trim_is_a_step_of_its_own(env):
    p = plan(env, 'datastore-create', dict(NEW, space_reclaim='off'))
    assert 'reclaim' in [s['id'] for s in p.steps] and 'space_reclaim_off' in _codes(p.public(), 'infos')
    assert 'reclaim' not in [s['id'] for s in plan(env, 'datastore-create', NEW).steps]


def test_an_import_keeps_the_mode_of_the_storage_it_takes_over(lost):
    p = plan(lost, 'datastore-import', dict(IMPORT, preallocation=None))
    assert p.ok and p.facts['preallocation'] == 'metadata' and 'preallocation' not in [s['id'] for s in p.steps]
    p = plan(lost, 'datastore-import', dict(IMPORT, preallocation='full'))
    assert p.ok and p.facts['preallocation'] == 'full' and 'preallocation' in [s['id'] for s in p.steps]


def test_falloc_on_a_filesystem_without_unwritten_extents_is_refused(lost):
    lost.c.formatted[N.DATA]['features'] = 'sparse refcount'
    p = plan(lost, 'datastore-import', dict(IMPORT, preallocation='falloc')).public()
    # such a volume is no import at all now, whatever its preallocation
    assert sorted(_codes(p)) == ['falloc_needs_unwritten', 'import_needs_unwritten']
    lost.c.formatted[N.DATA]['features'] = None
    p = plan(lost, 'datastore-import', dict(IMPORT, preallocation='falloc')).public()
    assert _codes(p) == ['falloc_needs_unwritten']
    lost.c.formatted[N.DATA]['features'] = FF.MKFS_FEATURES
    assert plan(lost, 'datastore-import', dict(IMPORT, preallocation='falloc')).ok


# --- the jobs -------------------------------------------------------------------------------

def test_a_new_storage_gets_the_mode_and_the_row_the_options_and_features(env):
    row = run_job(env, 'datastore-create', dict(NEW, preallocation='falloc', guest_trim=True))
    assert row['state'] == 'done', row
    assert _storage(env, 'ocfsnew')['preallocation'] == 'falloc'
    ds = _row('ocfsnew')
    assert (ds['preallocation'], ds['guest_trim'], ds['space_reclaim']) == ('falloc', True, 'daily')
    assert ds['fs_features'] == FF.MKFS_FEATURES
    # daily trim like the others: the reclaim file has nothing to say
    assert not [c for c in env.c.called('install') if F.RECLAIM_CONF in c[2]]


def test_a_storage_that_reads_back_another_mode_is_taken_back(env):
    real = env.pve._write

    def lossy(method, url, data=None, **kw):
        if method == 'POST' and url.endswith('/storage'):
            data = {k: v for k, v in data.items() if k != 'preallocation'}
        return real(method, url, data=data, **kw)
    env.pve._write = lossy
    row = run_job(env, 'datastore-create', dict(NEW, preallocation='full'))
    assert row['state'] == 'failed' and 'preallocation' in row['error'], row
    assert _storage(env, 'ocfsnew') is None
    assert 'ocfsnew' not in {s['storeid'] for s in ocfs2_state.list_domains(CID)[0]['datastores']}


def test_falloc_stops_at_a_filesystem_mkfs_left_without_unwritten_extents(env, monkeypatch):
    monkeypatch.setattr(FF, 'MKFS_FEATURES', 'sparse refcount')
    row = run_job(env, 'datastore-create', dict(NEW, preallocation='falloc'))
    assert row['state'] == 'failed' and 'unwritten' in row['error'], row
    assert [s for s in row['steps'] if s['state'] == 'failed'][0]['step'] == 'superblock'
    assert _storage(env, 'ocfsnew') is None


def test_the_reclaim_file_is_written_when_the_datastore_trims_no_more_and_goes_back_on_failure(env):
    row = run_job(env, 'datastore-create', dict(NEW, space_reclaim='off'))
    assert row['state'] == 'done', row
    for node in env.c.nodes.values():
        assert 'OFF=ocfsnew\n' in node.files[F.RECLAIM_CONF]
    assert _row('ocfsnew')['space_reclaim'] == 'off'


def test_a_failure_after_the_reclaim_file_writes_the_old_one_back(env):
    env.pve.fail_writes.add(('POST', '/storage'))
    row = run_job(env, 'datastore-create', dict(NEW, space_reclaim='off'))
    assert row['state'] == 'failed', row
    for node in env.c.nodes.values():
        assert node.files[F.RECLAIM_CONF] == F.reclaim_conf([])
    assert [s for s in row['steps'] if s['step'] == 'rollback' and 'reclaim file' in s['message']]


def test_an_import_sets_another_mode_and_puts_the_old_one_back_on_failure(lost, monkeypatch):
    def broken(*a, **kw):
        raise ocfs2_state.Ocfs2StateError('the database is gone', 'x')
    monkeypatch.setattr(ocfs2_state, 'insert_datastore', broken)
    row = run_job(lost, 'datastore-import', dict(IMPORT, preallocation='full'))
    assert row['state'] == 'failed', row
    puts = [w for w in lost.pve.writes if w[:2] == ('PUT', '/storage/ocfsdata')]
    assert [w[2] for w in puts] == [{'preallocation': 'full'}, {'preallocation': 'metadata'}]
    assert _storage(lost, 'ocfsdata')['preallocation'] == 'metadata'


def test_an_import_of_a_storage_without_a_mode_deletes_the_key_again(lost, monkeypatch):
    entry = _storage(lost, 'ocfsdata')
    entry.pop('preallocation')
    monkeypatch.setattr(ocfs2_state, 'insert_datastore', lambda *a, **kw: (_ for _ in ()).throw(
        ocfs2_state.Ocfs2StateError('the database is gone', 'x')))
    row = run_job(lost, 'datastore-import', dict(IMPORT, preallocation='off', thin_ack=True))
    assert row['state'] == 'failed', row
    assert 'preallocation' not in _storage(lost, 'ocfsdata')
    puts = [w[2] for w in lost.pve.writes if w[:2] == ('PUT', '/storage/ocfsdata')]
    assert puts == [{'preallocation': 'off'}, {'delete': 'preallocation'}]


def test_an_import_with_its_own_mode_keeps_it_in_the_row(lost):
    row = run_job(lost, 'datastore-import', dict(IMPORT, preallocation=None, space_reclaim='off'))
    assert row['state'] == 'done', row
    ds = _row('ocfsdata')
    assert (ds['preallocation'], ds['space_reclaim'], ds['fs_features']) == ('metadata', 'off', FF.MKFS_FEATURES)


# --- what the routes read -------------------------------------------------------------------

@pytest.mark.parametrize('kw,said', [({'preallocation': 'thick'}, 'preallocation'), ({'guest_trim': 'yes'}, 'guest_trim'),
                                     ({'space_reclaim': 'weekly'}, 'space_reclaim')])
def test_a_value_outside_the_choices_is_refused_before_any_plan(kw, said):
    params, why = R._store_params(N.FREE, 'ocfsnew', 0, 'internal', **kw)
    assert params is None and why.startswith(said)


def test_the_query_and_the_body_give_the_same_params():
    body, _ = R._store_params(N.FREE, 'ocfsnew', 0, 'internal', preallocation='full', guest_trim=True,
                              space_reclaim='off')
    with Flask(__name__).test_request_context(f'/?wwid={N.FREE}&storeid=ocfsnew&preallocation=full&guest_trim=1'
                                              f'&space_reclaim=off'):
        query, why = R._query_params('datastore-create')
    assert why is None and query == body
    with Flask(__name__).test_request_context(f'/?wwid={N.FREE}&storeid=ocfsnew&guest_trim=2'):
        assert R._query_params('datastore-create')[1].startswith('guest_trim')
    # an import leaves the mode to the storage it takes over unless it names one
    with Flask(__name__).test_request_context(f'/?wwid={N.DATA}&storeid=ocfsdata'):
        query, _ = R._query_params('datastore-import')
    assert query['preallocation'] is None and query == R._store_params(
        N.DATA, 'ocfsdata', None, 'internal', with_slots=False, keep_unset=True)[0]
    defaults, _ = R._store_params(N.FREE, 'ocfsnew', 0, 'internal')
    assert (defaults['preallocation'], defaults['guest_trim'], defaults['space_reclaim']) == ('metadata', False, 'daily')
    assert 'thin_ack' not in defaults


def test_the_word_for_thin_goes_into_the_params_only_when_given():
    body, _ = R._store_params(N.FREE, 'ocfsnew', 0, 'internal', preallocation='off', thin_ack=True)
    assert body['thin_ack'] is True
    with Flask(__name__).test_request_context(f'/?wwid={N.FREE}&storeid=ocfsnew&preallocation=off&thin_ack=1'):
        assert R._query_params('datastore-create') == (body, None)
    with Flask(__name__).test_request_context(f'/?wwid={N.FREE}&storeid=ocfsnew&preallocation=off&thin_ack=yes'):
        assert R._query_params('datastore-create')[1].startswith('thin_ack')
    assert R._store_params(N.FREE, 'ocfsnew', 0, 'internal', thin_ack='yes') == (None, 'thin_ack: true or false')


# --- thin and the admin's word --------------------------------------------------------------

def test_a_new_datastore_preallocates_metadata_unless_told(env):
    p = plan(env, 'datastore-create', R._store_params(N.FREE, 'ocfsnew', 0, 'internal')[0])
    assert p.ok and p.facts['preallocation'] == 'metadata'
    assert 'preallocation metadata' in next(s['text'] for s in p.steps if s['id'] == 'storage')
    row = run_job(env, 'datastore-create', dict(NEW, preallocation='metadata'))
    assert row['state'] == 'done', row
    assert _storage(env, 'ocfsnew')['preallocation'] == 'metadata' and _row('ocfsnew')['preallocation'] == 'metadata'


def test_thin_is_planned_only_with_the_admins_word(env):
    p = plan(env, 'datastore-create', dict(NEW, preallocation='off')).public()
    assert _codes(p) == ['preallocation_off_needs_ack']
    (r,) = p['refusals']
    assert 'lose writes' in r['message'] and 'old data of deleted files' in r['message']
    acked = plan(env, 'datastore-create', dict(NEW, preallocation='off', thin_ack=True))
    assert acked.ok and acked.facts['preallocation'] == 'off'
    assert 'preallocation_exposes_writes' in _codes(acked.public(), 'warnings')
    # the word changes nothing for another mode, and goes into the digest with thin
    meta = plan(env, 'datastore-create', dict(NEW, preallocation='metadata', thin_ack=True)).public()
    assert meta['ok'] and 'preallocation_exposes_writes' not in _codes(meta, 'warnings')
    row = run_job(env, 'datastore-create', dict(NEW, preallocation='off', thin_ack=True))
    assert row['state'] == 'done' and _storage(env, 'ocfsnew')['preallocation'] == 'off'


def test_a_new_domain_asks_the_same(db, monkeypatch):
    import _ocfs2_fake_regions as FR
    e = make_env(monkeypatch)
    p = plan(e, 'domain-create', FR.create_params(hb=N.HB[:2], preallocation='off')).public()
    assert _codes(p) == ['preallocation_off_needs_ack'], p['refusals']
    p = plan(e, 'domain-create', FR.create_params(hb=N.HB[:2], preallocation='off', thin_ack=True)).public()
    assert p['ok'] and 'preallocation_exposes_writes' in _codes(p, 'warnings')


def test_an_import_that_keeps_a_thin_storage_says_so_without_asking(lost):
    _storage(lost, 'ocfsdata')['preallocation'] = 'off'
    p = plan(lost, 'datastore-import', dict(IMPORT, preallocation=None))
    assert p.ok and p.facts['preallocation'] == 'off'
    assert 'preallocation_exposes_writes' in _codes(p.public(), 'warnings')
    # and one that sets metadata on it says nothing of thin
    p = plan(lost, 'datastore-import', dict(IMPORT, preallocation='metadata'))
    assert p.ok and 'preallocation' in [s['id'] for s in p.steps]
    assert 'preallocation_exposes_writes' not in _codes(p.public(), 'warnings')
