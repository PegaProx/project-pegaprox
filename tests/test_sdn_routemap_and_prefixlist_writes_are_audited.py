"""A change or delete of an SDN route map or prefix list leaves an audit entry.

The create routes of both families wrote one. The PUT and DELETE next to them handed the
Proxmox answer straight back and wrote nothing, so who changed the BGP policy of a cluster
could not be read from the audit log. Only a write Proxmox took is audited. MK Dec 2026
"""
from unittest.mock import MagicMock

import pytest

CID = 'c1'
BASE = f'/api/clusters/{CID}/datacenter/sdn'

CASES = [
    ('put', 'routemaps/rm1', 'route-maps/rm1', 'sdn.routemap_updated', 'Updated SDN routemap: rm1', 'info'),
    ('delete', 'routemaps/rm1', 'route-maps/rm1', 'sdn.routemap_deleted', 'Deleted SDN routemap: rm1', 'warning'),
    ('put', 'prefixlists/pl1', 'prefix-lists/pl1', 'sdn.prefixlist_updated', 'Updated SDN prefixlist: pl1', 'info'),
    ('delete', 'prefixlists/pl1', 'prefix-lists/pl1', 'sdn.prefixlist_deleted', 'Deleted SDN prefixlist: pl1', 'warning'),
]
IDS = [c[3] for c in CASES]


def _audit(db):
    return [dict(r) for r in db.conn.execute(
        "SELECT user, action, details, cluster, cluster_id, severity FROM audit_log "
        "WHERE action LIKE 'sdn.%' ORDER BY id")]


def _answer(status):
    r = MagicMock()
    r.status_code = status
    r.text = '{"errors": {"action": "value not allowed"}}'
    r.json.return_value = {'data': None}
    return r


def _admin(api, seed, status):
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.host, m.api_port = '192.0.2.10', 8006
    m.config.name = 'lab'
    m._api_put.return_value = _answer(status)
    m._api_delete.return_value = _answer(status)
    api.set_manager(CID, m)
    return m, api.as_user(seed.user('netadmin', role='admin'))


def _send(client, method, path):
    kw = {'json': {'action': 'permit'}} if method == 'put' else {}
    return getattr(client, method)(f'{BASE}/{path}', **kw)


@pytest.mark.parametrize('method,path,pve_path,action,text,severity', CASES, ids=IDS)
def test_a_write_proxmox_took_is_audited(api, seed, db, method, path, pve_path, action, text, severity):
    m, c = _admin(api, seed, 200)
    r = _send(c, method, path)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    sent = (m._api_put if method == 'put' else m._api_delete).call_args.args[0]
    assert sent == f'https://192.0.2.10:8006/api2/json/cluster/sdn/{pve_path}'
    row, = _audit(db)
    assert row == {'user': 'netadmin', 'action': action, 'details': f'{text} [lab]',
                   'cluster': 'lab', 'cluster_id': CID, 'severity': severity}


@pytest.mark.parametrize('method,path,pve_path,action,text,severity', CASES, ids=IDS)
def test_a_write_proxmox_refused_leaves_no_entry(api, seed, db, method, path, pve_path, action, text, severity):
    m, c = _admin(api, seed, 400)
    r = _send(c, method, path)
    assert r.status_code == 400, r.get_data(as_text=True)[:300]
    assert (m._api_put if method == 'put' else m._api_delete).called
    assert _audit(db) == []


@pytest.mark.parametrize('path,pve_path', [('routemaps/rm1', 'route-maps/rm1'),
                                           ('prefixlists/pl1', 'prefix-lists/pl1')])
def test_a_delete_as_the_ui_sends_it_reaches_proxmox(api, seed, db, path, pve_path):
    """datacenter.js sends {method: 'DELETE'} and nothing else. The helper read request.json
    for every method, which raises 415 without a JSON content type, and the except around
    it made that a 500: no delete ever reached Proxmox, so none could be audited either."""
    m, c = _admin(api, seed, 200)
    r = c.delete(f'{BASE}/{path}')
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    m._api_delete.assert_called_once_with(f'https://192.0.2.10:8006/api2/json/cluster/sdn/{pve_path}')


@pytest.mark.parametrize('method,path,pve_path,action,text,severity', CASES, ids=IDS)
def test_a_cluster_that_is_not_connected_leaves_no_entry(api, seed, db, method, path, pve_path, action,
                                                         text, severity):
    m, c = _admin(api, seed, 200)
    m.is_connected = False
    m.connection_error = 'Failed to connect to any Proxmox host'
    r = _send(c, method, path)
    assert r.status_code == 503, r.get_data(as_text=True)[:300]
    assert _audit(db) == []
