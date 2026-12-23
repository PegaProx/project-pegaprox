# -*- coding: utf-8 -*-
"""
Which optional columns each account shows in the two guest lists, kept on the server.

MK Dec 2026 (#1225) - the guest table of All Guests and the Resources list of a cluster
have a column picker in Modern and Corporate. The choice is the account's, whichever
browser it signs in from, so it lives here and not in localStorage (the browser keeps a
copy to draw the list before the read below answers).

A choice is kept per list and per view: 'all' is the list showing every guest, 'qemu' the
list filtered to virtual machines, 'lxc' to containers. A view without a choice of its own
shows what 'all' shows. A stored choice is {column: shown} for the columns the list
offered when it was saved; a column the list gained since is not in it and shows as the
page's default says. One row per account, list and view: six at most.
"""

import json
import logging
from datetime import datetime, timezone

from pegaprox.core.db import get_db

# the optional columns of each list, in the order the lists show them. The UI keeps the
# same lists (GUEST_LIST_COLUMNS in web/src/tables.js), a test holds the two together
LISTS = {
    'all_guests': ('cluster', 'node', 'cpu', 'mem', 'disk', 'uptime', 'ip', 'tags', 'pool', 'notes'),
    'resources': ('type', 'node', 'ip', 'cpu', 'mem', 'disk', 'agent', 'diskio', 'pool', 'notes'),
}
VIEWS = ('all', 'qemu', 'lxc')


def parse(body):
    """(list, view, columns) of a PUT body, columns None for a reset. Raises ValueError
    with the reason. columns is {column: bool} with every key one of the list's columns."""
    if not isinstance(body, dict):
        raise ValueError('Expected a JSON object')
    list_id, view = body.get('list'), body.get('view', 'all')
    # a list or an object is no key of LISTS (and no dict key at all)
    if not isinstance(list_id, str) or list_id not in LISTS:
        raise ValueError(f"list is one of {', '.join(LISTS)}")
    if not isinstance(view, str) or view not in VIEWS:
        raise ValueError(f"view is one of {', '.join(VIEWS)}")
    if body.get('reset') is True:
        if 'columns' in body:
            raise ValueError('reset takes no columns')
        return list_id, view, None
    columns = body.get('columns')
    if not isinstance(columns, dict) or not columns:
        raise ValueError('columns is an object of column: true or false')
    unknown = sorted(str(k) for k in columns if k not in LISTS[list_id])
    if unknown:
        raise ValueError(f"not a column of {list_id}: {', '.join(unknown[:5])}")
    if any(not isinstance(v, bool) for v in columns.values()):
        raise ValueError('a column is true (shown) or false (hidden)')
    # in the order of the list, whatever order the body came in
    return list_id, view, {k: columns[k] for k in LISTS[list_id] if k in columns}


def load(username):
    """{list: {view: {column: shown}}} of one account, the lists and views it chose for.
    A row that no longer reads as a choice (a column dropped since, a broken value) is
    left out, so that list shows its defaults."""
    out = {}
    rows = get_db().conn.execute(
        'SELECT list, view, columns FROM user_list_columns WHERE username = ?', (username,)).fetchall()
    for r in rows:
        list_id, view = r['list'], r['view']
        if list_id not in LISTS or view not in VIEWS:
            continue
        try:
            stored = json.loads(r['columns'] or '{}')
        except ValueError:
            logging.warning(f"[list-columns] unreadable choice of {list_id}/{view} left out")
            continue
        if not isinstance(stored, dict):
            continue
        cols = {k: v for k, v in stored.items() if k in LISTS[list_id] and isinstance(v, bool)}
        if cols:
            out.setdefault(list_id, {})[view] = cols
    return out


def save(username, list_id, view, columns):
    """Keep a choice (parse), or with columns None drop the view's own choice. Raises where
    the database does not take it, and leaves nothing of it open on the shared connection:
    a later commit of anything else must not write it after all."""
    conn = get_db().conn
    try:
        if columns is None:
            conn.execute('DELETE FROM user_list_columns WHERE username = ? AND list = ? AND view = ?',
                         (username, list_id, view))
        else:
            conn.execute(
                'INSERT OR REPLACE INTO user_list_columns (username, list, view, columns, updated_at) '
                'VALUES (?, ?, ?, ?, ?)',
                (username, list_id, view, json.dumps(columns, separators=(',', ':')),
                 datetime.now(timezone.utc).isoformat(timespec='seconds')))
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
