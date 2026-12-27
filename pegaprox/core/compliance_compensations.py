# -*- coding: utf-8 -*-
"""Compensating controls of the compliance dashboard (#728).

A hardening control that fails on the nodes of a cluster can be marked compensated: the
organisation covers what the control asks for in another way and writes down how. A mark
holds a justification (required), evidence (text or a link, optional), who made it and
when, and optionally the day it is to be reviewed by. From the day after that day it has
expired, and the control counts as failed again until someone renews or withdraws it.

Nothing is changed in place. A mark, a change and a withdrawal each add the next version
of the control on that cluster to compliance_compensations, so the rows of a control in
version order are its history and the newest one is what holds. Per cluster and not per
profile: what compensates for a control is the environment of the cluster, so a control
has the same mark whichever profile or framework the dashboard shows.

A mark never makes a control pass. The dashboard and the report count a failed result
under an active mark as compensated, apart from passed and failed; a passed result stays
passed and a result that did not come back stays not checked.

Writes take the rights of the custom hardening profiles, reads those of the hardening
check of the cluster; the routes are in api/reports.py.
MK Dec 2026
"""
import logging
import re
import secrets
import threading
import unicodedata
from datetime import date, datetime, timedelta, timezone

from pegaprox.core.dbcrypto import IntegrityError

STATE_COMPENSATED = 'compensated'
STATE_WITHDRAWN = 'withdrawn'
STATES = (STATE_COMPENSATED, STATE_WITHDRAWN)

JUSTIFICATION_MAX = 2000
EVIDENCE_MAX = 2000
REASON_MAX = 500
# a review date further out than this is no review date
REVIEW_MAX_DAYS = 3660
HISTORY_MAX = 200
_BY_MAX = 200

CONTROL_RE = re.compile(r'[a-z][a-z0-9_]{0,63}')
_ID_RE = re.compile(r'[0-9a-f]{16}')
_DAY_RE = re.compile(r'\d{4}-\d{2}-\d{2}')
_AT_RE = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z')
# C0 and C1 controls but the line break, and the bidi embeddings, overrides and isolates
# that make a text read other than it is stored
_CONTROL_CHARS = re.compile('[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]')
_COLUMNS = ('id', 'cluster_id', 'control_id', 'version', 'state', 'justification', 'evidence',
            'review_by', 'created_by', 'created_at')
_FIELDS = ('justification', 'evidence', 'review_by')
# written out, the columns of _COLUMNS in their order: no statement is put together from parts
_INSERT = ('INSERT INTO compliance_compensations (id, cluster_id, control_id, version, state, '
           'justification, evidence, review_by, created_by, created_at) VALUES (:id, :cluster_id, '
           ':control_id, :version, :state, :justification, :evidence, :review_by, :created_by, :created_at)')

_write_lock = threading.Lock()


class Refused(Exception):
    """A write that does not pass. status is the HTTP status the route answers with;
    current, where set, is the version that holds now (a 409)."""

    def __init__(self, message, status=400, current=None):
        super().__init__(message)
        self.status = status
        self.current = current


def today():
    """The day a review date is held against, in UTC."""
    return datetime.now(timezone.utc).date()


def _now_iso():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def known_controls(cluster_type):
    """The ids the hardening check of that kind of cluster answers for; none for a kind
    without a check (ESXi)."""
    if cluster_type == 'proxmox':
        from pegaprox.core.manager import PegaProxManager
        return list(PegaProxManager._all_hardening_controls())
    if cluster_type == 'xcpng':
        from pegaprox.core.xcpng import XcpngManager
        return list(XcpngManager._CIS_CHECKS)
    if cluster_type == 'incus':
        # MK Dec 2026 - the read-only set incus-debian-cis of an Incus member (#542)
        from pegaprox.core.incus_hardening import IncusHardeningMixin
        return list(IncusHardeningMixin._CIS_CHECKS)
    return []


def _conn(conn=None):
    if conn is not None:
        return conn
    from pegaprox.core.db import get_db
    return get_db().conn


def _day(value):
    """The date of a YYYY-MM-DD string, None for anything else."""
    if not isinstance(value, str) or not _DAY_RE.fullmatch(value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def public(row, now=None):
    """A stored version as the routes hand it out. active: it counts now, expired: its
    review date has passed. A review date that does not read as a day never keeps a
    mark alive, nor does a state this version does not know (a row from a later release,
    with the sync)."""
    now = now or today()
    state = row.get('state')
    review = row.get('review_by') if isinstance(row.get('review_by'), str) else ''
    compensated = state == STATE_COMPENSATED
    review_day = _day(review) if review else None
    expired = compensated and bool(review) and (review_day is None or review_day < now)
    return {
        'control': row.get('control_id'),
        'version': row.get('version'),
        'state': state if state in STATES else 'unknown',
        'active': compensated and not expired,
        'expired': expired,
        'justification': row.get('justification') or '',
        'evidence': row.get('evidence') or '',
        'review_by': review,
        'by': row.get('created_by') or '',
        'at': row.get('created_at') or '',
    }


def current(cluster_id, conn=None):
    """{control id: its newest stored version} of a cluster, withdrawn ones included.
    Raises when the table cannot be read: a caller must never take that for a cluster
    without marks."""
    rows = _conn(conn).execute(
        'SELECT c.* FROM compliance_compensations c JOIN ('
        'SELECT control_id, MAX(version) AS v FROM compliance_compensations '
        'WHERE cluster_id = ? GROUP BY control_id) m '
        'ON c.control_id = m.control_id AND c.version = m.v WHERE c.cluster_id = ?',
        (cluster_id, cluster_id)).fetchall()
    return {r['control_id']: dict(r) for r in rows}


def history(cluster_id, control_id, limit=HISTORY_MAX, conn=None):
    """The versions of one control on a cluster, newest first, and whether there are more
    than `limit`. Raises when the table cannot be read."""
    rows = _conn(conn).execute(
        'SELECT * FROM compliance_compensations WHERE cluster_id = ? AND control_id = ? '
        'ORDER BY version DESC LIMIT ?', (cluster_id, control_id, limit + 1)).fetchall()
    rows = [dict(r) for r in rows]
    return rows[:limit], len(rows) > limit


def _text(value, what, limit, required=False):
    if value is None:
        value = ''
    if not isinstance(value, str):
        raise Refused(f'The {what} is text')
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        # a lone surrogate from a JSON escape; the INSERT would refuse it with a 500
        raise Refused(f'The {what} is not valid text')
    value = value.replace('\r\n', '\n').replace('\r', '\n').replace('\t', ' ').strip()
    if len(value) > limit:
        raise Refused(f'The {what} is longer than {limit} characters')
    if _CONTROL_CHARS.search(value):
        raise Refused(f'The {what} holds a control character')
    if required and not any(unicodedata.category(ch)[0] in 'LN' for ch in value):
        raise Refused(f'Enter a {what}: how the organisation covers what the control asks for')
    return value


def _review_by(value, now):
    if value is None or (isinstance(value, str) and not value.strip()):
        return ''
    day = _day(value.strip()) if isinstance(value, str) else None
    if day is None:
        raise Refused('The review date is a day of the calendar, written YYYY-MM-DD')
    if day < now:
        raise Refused('The review date has passed already - pick today or a later day')
    if day > now + timedelta(days=REVIEW_MAX_DAYS):
        raise Refused('The review date is more than ten years ahead')
    return day.isoformat()


def _expected_version(body):
    v = body.get('version')
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        raise Refused('version is the number of the version the change was made on (0 for none)')
    return v


def record(cluster_id, control_id, body, user, withdraw=False, now=None):
    """Store the next version of a control on a cluster: a mark or a change of it, or with
    withdraw its withdrawal. Returns (stored row, names of the fields that changed); an
    unchanged mark stores nothing and returns the current row with no names.

    body: justification, evidence, review_by; the fields it leaves out keep the values of
    a mark that holds. For a withdrawal reason (optional). version, where given, is the
    version the caller saw; another one stored meanwhile refuses the write (409).
    Raises Refused, and whatever the database raises when it cannot be read or written."""
    now = now or today()
    expected = _expected_version(body)
    db_conn = _conn()
    with _write_lock:
        have = current(cluster_id, db_conn).get(control_id)
        version = have['version'] if have else 0
        if expected is not None and expected != version:
            who = have.get('created_by') if have else ''
            raise Refused(f'Changed meanwhile{f" by {who}" if who else ""} - look at version '
                          f'{version} and try again', 409, current=public(have, now) if have else None)
        holds = have is not None and have.get('state') == STATE_COMPENSATED
        if withdraw:
            if not holds:
                raise Refused('This control is not marked compensated on this cluster', 404)
            fields = {'state': STATE_WITHDRAWN, 'justification': _text(body.get('reason'), 'reason', REASON_MAX),
                      'evidence': '', 'review_by': ''}
            changed = ['state']
        else:
            base = have if holds else {}
            merged = {k: (body[k] if k in body else base.get(k, '')) for k in _FIELDS}
            fields = {'state': STATE_COMPENSATED,
                      'justification': _text(merged['justification'], 'justification', JUSTIFICATION_MAX,
                                             required=True),
                      'evidence': _text(merged['evidence'], 'evidence', EVIDENCE_MAX),
                      'review_by': _review_by(merged['review_by'], now)}
            if holds:
                changed = [k for k in _FIELDS if fields[k] != (have.get(k) or '')]
                if not changed:
                    return have, []
            else:
                changed = ['state'] + [k for k in _FIELDS if fields[k]]
        row = dict(fields, id=secrets.token_hex(8), cluster_id=cluster_id, control_id=control_id,
                   version=version + 1, created_by=str(user or 'system')[:_BY_MAX], created_at=_now_iso())
        try:
            db_conn.execute(_INSERT, row)
            db_conn.commit()
        except IntegrityError:
            # that version number was taken in between, by a write this lock does not see
            db_conn.rollback()
            raise Refused('Changed meanwhile - load the control again and try again', 409)
        except Exception:
            # nothing of it waits on the connection for the next commit
            db_conn.rollback()
            raise
    return row, changed


# -- the config backup ---------------------------------------------------------------------

def backup_rows():
    """Every version of every control, for a config backup (api/settings.py). Raises when
    the table cannot be read."""
    rows = _conn().execute('SELECT * FROM compliance_compensations '
                           'ORDER BY cluster_id, control_id, version').fetchall()
    return [{c: r[c] for c in _COLUMNS} for r in rows]


def _restorable(entry):
    """The row of a backup entry, checked; Refused when it does not read as one."""
    if not isinstance(entry, dict):
        raise Refused('an entry that is not an object')
    rid, cid, ctl = entry.get('id'), entry.get('cluster_id'), entry.get('control_id')
    if not isinstance(rid, str) or not _ID_RE.fullmatch(rid):
        raise Refused('an entry without a valid id')
    if not isinstance(cid, str) or not cid or len(cid) > 64:
        raise Refused(f'{rid}: no valid cluster')
    if not isinstance(ctl, str) or not CONTROL_RE.fullmatch(ctl):
        raise Refused(f'{rid}: no valid control')
    version = entry.get('version')
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise Refused(f'{rid}: no valid version')
    state = entry.get('state')
    if state not in STATES:
        raise Refused(f'{rid}: no valid state')
    if state == STATE_COMPENSATED:
        justification = _text(entry.get('justification'), 'justification', JUSTIFICATION_MAX, required=True)
    else:
        justification = _text(entry.get('justification'), 'reason', REASON_MAX)
    evidence = _text(entry.get('evidence'), 'evidence', EVIDENCE_MAX)
    # none is None or '', anything else is a day: a false or a 0 read as none would be a mark
    # that never expires. A review date of then may have passed since: that is an expired
    # mark, not a broken one
    review = entry.get('review_by')
    if review is None or review == '':
        review = ''
    elif _day(review) is None:
        raise Refused(f'{rid}: no valid review date')
    by, at = entry.get('created_by') or '', entry.get('created_at')
    if not isinstance(by, str) or len(by) > _BY_MAX or _CONTROL_CHARS.search(by):
        raise Refused(f'{rid}: no valid author')
    if not isinstance(at, str) or not _AT_RE.fullmatch(at):
        raise Refused(f'{rid}: no valid time')
    return {'id': rid, 'cluster_id': cid, 'control_id': ctl, 'version': version, 'state': state,
            'justification': justification, 'evidence': evidence, 'review_by': review,
            'created_by': by, 'created_at': at}


def _chain_of(entry):
    """(cluster id, control id) an entry of a backup names, None when it names none."""
    if not isinstance(entry, dict):
        return None
    cid, ctl = entry.get('cluster_id'), entry.get('control_id')
    if not isinstance(cid, str) or not isinstance(ctl, str):
        return None
    return cid, ctl


def _shown(value):
    """A cluster or control id out of a backup, fit for a message."""
    return re.sub(r'[^\w.-]', '?', value[:64])


def restore_rows(entries, has_cluster, dry_run=False):
    """Bring back the versions of a config backup this instance does not hold.

    Only for clusters has_cluster(id) knows. The history of a control is taken over when
    what is here is the start of it (the same rows, by id), and then only the versions
    after those; a control whose history here went another way since is left as it is
    and named. A history with a version that does not read, or with a version twice, is
    left out whole: without its last version (a withdrawal, say) the one before would
    hold again. An entry that names no cluster and control could be that version of any
    history, so then nothing is restored. All rows are checked before the first is
    written, and a write that fails takes the others back with it.
    Returns (rows restored, [why something was left out], [(cluster, control, version)
    written]); a dry run counts and writes nothing."""
    if not isinstance(entries, list):
        return 0, ['Compensating controls: not a list'], []
    errors, chains, broken = [], {}, set()
    for entry in entries:
        key = _chain_of(entry)
        if key is None:
            return 0, ['Compensating controls: an entry of the backup names no cluster and control, '
                       'none was restored'], []
        try:
            row = _restorable(entry)
        except Refused as e:
            errors.append(f'Compensating control left out: {e}')
            broken.add(key)
            continue
        versions = chains.setdefault(key, {})
        if row['version'] in versions:
            errors.append(f"Compensating control {_shown(key[1])} on {_shown(key[0])}: "
                          f"version {row['version']} twice in the backup")
            broken.add(key)
            continue
        versions[row['version']] = row
    conn = _conn()
    todo = []
    with _write_lock:
        # what is here, in one read: version -> id per cluster and control
        here = {}
        for r in conn.execute('SELECT cluster_id, control_id, version, id FROM compliance_compensations').fetchall():
            here.setdefault((r[0], r[1]), {})[r[2]] = r[3]
        for cid, ctl in sorted(set(chains) | broken):
            if (cid, ctl) in broken:
                errors.append(f'Compensating control {_shown(ctl)} on {_shown(cid)}: a version of it '
                              f'does not read, its history is left out whole')
                continue
            versions = chains[(cid, ctl)]
            if not has_cluster(cid):
                errors.append(f'Compensating control {ctl}: cluster {cid} is not on this instance')
                continue
            if sorted(versions) != list(range(1, len(versions) + 1)):
                errors.append(f'Compensating control {ctl} on {cid}: versions missing in the backup')
                continue
            ours = here.get((cid, ctl), {})
            # a history here that is longer than the backup's is no clash, one that differs is
            if any(v in versions and versions[v]['id'] != rid for v, rid in ours.items()):
                errors.append(f'Compensating control {ctl} on {cid}: changed here since the backup, '
                              f'kept as it is here')
                continue
            todo += [versions[v] for v in sorted(versions) if v not in ours]
        if todo and not dry_run:
            try:
                for row in todo:
                    conn.execute(_INSERT, row)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
    if dry_run:
        return len(todo), errors, []
    if todo:
        logging.info(f"[compliance] {len(todo)} versions of compensating controls restored")
    return len(todo), errors, [(r['cluster_id'], r['control_id'], r['version']) for r in todo]
