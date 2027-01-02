"""The inventory an installer posts is kept within 64 KB, key names included.

An inventory over the cap is replaced by a stub that names its first forty
top-level keys. Those names come from the sender just like the values do, and
they were listed at full length: a single 10 MB key name was stored whole, and
every load of the run list decoded and re-encoded it without yielding, so a
handful of such runs held up every other request.
"""

import json

import pytest

from test_automated_installations import FETCH_BODY, _admin, _create, _fetch, _runs

CAP = 64 * 1024


@pytest.mark.parametrize('filler', ['k', '\u00e9', '\U0001f600'])
def test_the_stub_of_an_oversized_inventory_stays_under_the_cap(api, seed, filler):
    # a char outside ASCII dumps as six bytes, an astral one as twelve
    c = _admin(api, seed)
    fat = dict(FETCH_BODY)
    fat.update({f'{n:02d}' + filler * 4000: 'dmesg' for n in range(40)})
    _fetch(api, _create(c)['token'], info=fat)
    run = _runs(c)[0]
    info = run['system_info']
    assert info.get('truncated') is True, str(info)[:200]
    assert len(json.dumps(info)) <= CAP
    assert len(info['keys']) == 40
    assert '00' + filler * 62 in info['keys']
    assert run['product'] == 'PowerEdge R660'


def test_a_short_key_name_is_listed_as_it_came(api, seed):
    c = _admin(api, seed)
    fat = dict(FETCH_BODY)
    fat['dmesg'] = 'x' * 200000
    _fetch(api, _create(c)['token'], info=fat)
    keys = _runs(c)[0]['system_info']['keys']
    assert 'dmesg' in keys and 'network_interfaces' in keys


def test_a_row_stored_over_the_cap_is_listed_as_a_stub(api, seed):
    """Rows written before the names were cut are still in the database. The list
    names their size and leaves the rest unread."""
    from pegaprox.core.db import get_db
    c = _admin(api, seed)
    _fetch(api, _create(c)['token'])
    run_id = _runs(c)[0]['id']
    stored = json.dumps({'k' * 300000: 'dmesg'})
    db = get_db()
    db.conn.cursor().execute('UPDATE auto_install_runs SET system_info = ? WHERE id = ?', (stored, run_id))
    db.conn.commit()
    r = c.get('/api/auto-install/runs')
    assert r.status_code == 200
    assert len(r.data) < CAP
    info = r.get_json()[0]['system_info']
    assert info == {'truncated': True, 'bytes': len(stored)}


def test_a_row_within_the_cap_is_listed_whole(api, seed):
    c = _admin(api, seed)
    _fetch(api, _create(c)['token'])
    info = _runs(c)[0]['system_info']
    assert info['dmi']['system']['serial'] == 'JH7K2X3'
