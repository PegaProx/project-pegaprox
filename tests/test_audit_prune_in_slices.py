"""The audit retention prune deletes a backlog in slices, each signed, and lets the hub write between.

The prune ran off the hub, but its one DELETE held SQLite's write lock for as long as it
took, and the hub's own writes (an audit row, a token's last use, a session) waited for that
lock inside the busy handler, on the hub thread: with retention lowered from 90 to 30 days on
500k rows the whole instance stood still for 12.6 s. Now each transaction deletes at most
_PRUNE_SLICE chained rows and signs a checkpoint for them, the next slice is cut from that
checkpoint, and a pause after each slice gives the waiting writers the lock. Every hole is
covered by its signed checkpoint as before; a backlog leaves one per slice.

MK Dec 2026
"""
import pegaprox.core.dbcrypto as dbcrypto
from pegaprox.core.db import PegaProxDB

from test_audit_hash_chain import _add, _backdate, _rows


def _prunes(db):
    return [dict(r) for r in db.conn.execute(
        "SELECT * FROM audit_checkpoints WHERE kind = 'prune' ORDER BY cp_seq")]


def test_a_backlog_goes_in_slices_each_signed_and_the_chain_stays_intact(db, monkeypatch):
    monkeypatch.setattr(PegaProxDB, '_PRUNE_SLICE', 4, raising=False)
    monkeypatch.setattr(PegaProxDB, '_PRUNE_PAUSE_S', 0, raising=False)
    monkeypatch.setattr(PegaProxDB, '_PRUNE_ONE_GO', 0, raising=False)
    _add(db, 14)
    _backdate(db, 10)
    hashes = {r['chain_seq']: db._audit_row_hash(r) for r in _rows(db)}
    transactions = []
    real = dbcrypto.run_off_hub
    monkeypatch.setattr(dbcrypto, 'run_off_hub',
                        lambda work, path, **kw: transactions.append(bool(kw.get('durable')))
                        or real(work, path, **kw))
    forwarded, anchored = [], []
    monkeypatch.setattr(PegaProxDB, '_forward_checkpoint', lambda self, c: forwarded.append(c['cp_seq']))
    real_anchor = PegaProxDB._anchor_checkpoint
    monkeypatch.setattr(PegaProxDB, '_anchor_checkpoint',
                        lambda self, c: anchored.append(c['cp_seq']) or real_anchor(self, c))

    cp = db.prune_audit_log('2021-01-01T00:00:00')

    prunes = _prunes(db)
    assert [p['pruned_rows'] for p in prunes] == [4, 4, 2], \
        f'one transaction deleted {max(p["pruned_rows"] for p in prunes)} rows'
    assert [p['chain_seq'] for p in prunes] == [4, 8, 10]
    assert [p['row_hash'] for p in prunes] == [hashes[4], hashes[8], hashes[10]]
    # three slices, each synced to disk in the worker before it is told to anyone
    assert transactions == [True, True, True]
    # every slice's checkpoint reaches the SIEM targets in order, the anchor takes the newest
    assert forwarded == [p['cp_seq'] for p in prunes]
    assert anchored == [prunes[-1]['cp_seq']]
    assert cp['chain_seq'] == 10 and cp['pruned_rows'] == 10
    assert [r['chain_seq'] for r in _rows(db)] == [11, 12, 13, 14]
    res = db.verify_audit_log_integrity()
    assert res['intact'] is True, res
    assert res['chain']['pruned_through'] == 10 and res['chain']['missing'] == 0
    _add(db, 1, 'after')
    assert db.verify_audit_log_integrity()['intact'] is True


def test_a_slice_that_meets_a_changed_row_ends_the_run_there(db, monkeypatch):
    monkeypatch.setattr(PegaProxDB, '_PRUNE_SLICE', 3, raising=False)
    monkeypatch.setattr(PegaProxDB, '_PRUNE_PAUSE_S', 0, raising=False)
    monkeypatch.setattr(PegaProxDB, '_PRUNE_ONE_GO', 0, raising=False)
    _add(db, 9)
    _backdate(db, 9)
    db.conn.execute("UPDATE audit_log SET details = 'rewritten' WHERE chain_seq = 5")
    db.conn.commit()
    cp = db.prune_audit_log('2021-01-01T00:00:00')
    assert [p['pruned_rows'] for p in _prunes(db)] == [3, 1]
    assert cp['chain_seq'] == 4 and cp['pruned_rows'] == 4
    assert [r['chain_seq'] for r in _rows(db)] == [5, 6, 7, 8, 9]
    assert db.verify_audit_log_integrity()['chain']['edited_seqs'] == [5]


def test_the_rows_from_before_the_chain_go_with_the_first_slice(db, monkeypatch):
    from test_audit_hash_chain import _legacy
    monkeypatch.setattr(PegaProxDB, '_PRUNE_SLICE', 2, raising=False)
    monkeypatch.setattr(PegaProxDB, '_PRUNE_PAUSE_S', 0, raising=False)
    monkeypatch.setattr(PegaProxDB, '_PRUNE_ONE_GO', 0, raising=False)
    _legacy(db, '2020-01-01T00:00:00', '2020-02-01T00:00:00', '2026-01-01T00:00:00')
    _add(db, 5)
    _backdate(db, 3)
    cp = db.prune_audit_log('2021-01-01T00:00:00')
    prunes = _prunes(db)
    assert [p['pruned_rows'] for p in prunes] == [4, 1]       # 2 legacy + 2 chained, then 1
    assert [p['legacy_count'] for p in prunes] == [1, 1]
    assert cp['pruned_rows'] == 5
    res = db.verify_audit_log_integrity()
    assert res['intact'] is True, res
    assert res['legacy']['rows'] == 1 and res['legacy']['changed_since_chain_start'] is False


def test_a_daily_prune_is_one_slice_as_before(db):
    _add(db, 6)
    _backdate(db, 4)
    db.prune_audit_log('2021-01-01T00:00:00')
    assert [p['pruned_rows'] for p in _prunes(db)] == [4]


def test_a_run_up_to_the_one_go_size_is_one_transaction_and_past_it_slices(db, monkeypatch):
    monkeypatch.setattr(PegaProxDB, '_PRUNE_SLICE', 4, raising=False)
    monkeypatch.setattr(PegaProxDB, '_PRUNE_ONE_GO', 6, raising=False)
    monkeypatch.setattr(PegaProxDB, '_PRUNE_PAUSE_S', 0, raising=False)
    _add(db, 9)
    _backdate(db, 6)
    db.prune_audit_log('2021-01-01T00:00:00')
    assert [p['pruned_rows'] for p in _prunes(db)] == [6]
    _add(db, 7, 'more')
    _backdate(db, 7)        # the three rows left and four of the new ones: 7 > 6
    db.prune_audit_log('2021-01-01T00:00:00')
    assert [p['pruned_rows'] for p in _prunes(db)] == [6, 4, 3]


def test_each_slice_is_on_disk_and_forwarded_before_the_next_one_starts(db, monkeypatch):
    """MK Dec 2026 - the SIEM targets heard of every slice at the end only: a process that ended
    between two slices had deleted and signed the first ones and told nobody."""
    monkeypatch.setattr(PegaProxDB, '_PRUNE_SLICE', 4, raising=False)
    monkeypatch.setattr(PegaProxDB, '_PRUNE_PAUSE_S', 0, raising=False)
    monkeypatch.setattr(PegaProxDB, '_PRUNE_ONE_GO', 0, raising=False)
    _add(db, 14)
    _backdate(db, 10)
    events = []
    real_sync = dbcrypto.sync_wal
    monkeypatch.setattr(dbcrypto, 'sync_wal', lambda path: events.append('sync') or real_sync(path))
    monkeypatch.setattr(PegaProxDB, '_forward_checkpoint', lambda self, c: events.append(('sent', c['cp_seq'])))
    real_insert = PegaProxDB._insert_checkpoint

    def insert(self, cur, cp):
        events.append('slice')
        return real_insert(self, cur, cp)
    monkeypatch.setattr(PegaProxDB, '_insert_checkpoint', insert)

    db.prune_audit_log('2021-01-01T00:00:00')

    seqs = [p['cp_seq'] for p in _prunes(db)]
    assert len(seqs) == 3
    assert events == ['slice', 'sync', ('sent', seqs[0]), 'slice', 'sync', ('sent', seqs[1]),
                      'slice', 'sync', ('sent', seqs[2])], events
