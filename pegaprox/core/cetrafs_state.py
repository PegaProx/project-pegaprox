"""The cetrafs datastores PegaProx added, per cluster (table cetrafs_datastores, highly
experimental like the rest of cetrafs).

What the generic storage routes and the HA heartbeat ask before they take a storage for an
ordinary directory storage: a datastore's storage entry deleted alone leaves its units mounted
on the nodes, and they mount it again at every boot; and an experimental filesystem is no
source of recovery evidence for the HA heartbeat. The datastore add writes a row and the remove
takes it away; a status read fills in a datastore the nodes name that is older than the table.

MK Dec 2026
"""
import logging
import threading
from datetime import datetime, timezone
from sqlite3 import IntegrityError

from pegaprox.core.db import get_db

log = logging.getLogger(__name__)
_write_lock = threading.Lock()


def _write(sql, params):
    conn = get_db().conn
    with _write_lock:
        try:
            cur = conn.execute(sql, params)
            conn.commit()
            return cur.rowcount
        except IntegrityError as e:
            conn.rollback()
            log.warning(f"[cetrafs] a datastore row was refused by the database: {e}")
            return 0
        except Exception:
            conn.rollback()
            raise


def record(cluster_id, storeid, device='', fs_uuid=''):
    """The datastore storeid of cluster_id is one PegaProx added. True when the row is there."""
    now = datetime.now(timezone.utc).isoformat(timespec='seconds')
    return _write('INSERT INTO cetrafs_datastores (cluster_id, storeid, device, fs_uuid, added_at) '
                  'VALUES (?, ?, ?, ?, ?) ON CONFLICT (cluster_id, storeid) DO UPDATE SET '
                  'device = excluded.device, fs_uuid = excluded.fs_uuid',
                  (str(cluster_id), str(storeid), str(device or '')[:300], str(fs_uuid or '')[:36], now)) == 1


def forget(cluster_id, storeid):
    """The datastore went (or the storage of that id is no datastore any more)."""
    return _write('DELETE FROM cetrafs_datastores WHERE cluster_id = ? AND storeid = ?',
                  (str(cluster_id), str(storeid))) == 1


def managed(cluster_id):
    """{storeid} of the cetrafs datastores PegaProx added to cluster_id. Raises when the table
    cannot be read: a caller that guards with it refuses then rather than guess."""
    rows = get_db().conn.execute('SELECT storeid FROM cetrafs_datastores WHERE cluster_id = ?',
                                 (str(cluster_id),)).fetchall()
    return {r[0] for r in rows}


def fill_in(cluster_id, datastores):
    """A status read: every datastore it found (a directory storage the confs of the nodes
    name) gets its row, also one added before the table was there or by another instance.
    Rows are only added here, never taken away: a read that missed a node must not drop one."""
    try:
        have = managed(cluster_id)
    except Exception as e:
        log.warning(f"[cetrafs] the datastore rows of {cluster_id} could not be read: {e}")
        return
    for d in datastores or ():
        sid = d.get('storage') if isinstance(d, dict) else None
        if sid and sid not in have and d.get('confs_on'):
            record(cluster_id, sid, d.get('device') or '', d.get('uuid') or '')
