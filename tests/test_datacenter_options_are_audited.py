"""A change of the datacenter options leaves an audit entry.

PUT /api/clusters/<id>/datacenter/options writes datacenter.cfg of the whole cluster
(migration network, HA and fencing mode, MAC prefix, console, tag access). The firewall
options next to it wrote an audit entry, this route only did for a stripped crs key, so who
changed the cluster's options could not be read from the audit log.

The entry names the keys, not the values: an option value can be a mail address or a
notification target. MK Dec 2026
"""
from unittest.mock import MagicMock

import requests

CID = 'c1'
BASE = f'/api/clusters/{CID}/datacenter/options'


def _audit(db, action):
    return [dict(r) for r in db.conn.execute(
        "SELECT user, action, details, cluster FROM audit_log WHERE action = ? ORDER BY id", (action,))]


def _answer(status):
    r = MagicMock()
    r.status_code, r.text = status, '{"errors": {"keyboard": "value not allowed"}}'
    return r


def _admin(api, seed, status=200, pve=(9, 1)):
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.host, m.api_port = '192.0.2.10', 8006
    m.config.name = CID
    m.get_pve_version_tuple.return_value = pve
    m._create_session.return_value.put.return_value = _answer(status)
    api.set_manager(CID, m)
    return m, api.as_user(seed.user('root', role='admin'))


def test_a_change_of_the_options_is_audited_with_the_keys_it_sent(api, seed, db):
    m, c = _admin(api, seed)
    r = c.put(BASE, json={'keyboard': 'de', 'email_from': 'ops@example.com', 'not-an-option': 'x'})
    assert r.status_code == 200, r.data
    row, = _audit(db, 'datacenter.options_changed')
    assert row['user'] == 'root' and row['cluster'] == CID
    # what was sent to Proxmox, by name; the value of email_from stays out of the log
    assert row['details'] == f'Datacenter options updated: email_from, keyboard [{CID}]'
    assert 'ops@example.com' not in row['details'] and 'not-an-option' not in row['details']
    sent = m._create_session.return_value.put.call_args.kwargs['data']
    assert sorted(sent) == ['email_from', 'keyboard']


def test_a_change_proxmox_refused_leaves_no_entry(api, seed, db):
    _m, c = _admin(api, seed, status=400)
    r = c.put(BASE, json={'keyboard': 'xx'})
    assert r.status_code >= 400
    assert _audit(db, 'datacenter.options_changed') == []


def test_a_stripped_crs_key_and_the_change_are_both_audited(api, seed, db):
    """The crs branch imported log_audit inside the function, which made the name local to
    all of it: the entry for the change would have raised wherever the branch did not run."""
    _m, c = _admin(api, seed, pve=(9, 2))
    r = c.put(BASE, json={'crs': 'scheduling=basic,ha-rebalance-on-start=1'})
    assert r.status_code == 200, r.data
    assert len(_audit(db, 'datacenter.crs.stripped')) == 1
    row, = _audit(db, 'datacenter.options_changed')
    assert row['details'] == f'Datacenter options updated: crs [{CID}]'


def test_a_change_proxmox_did_not_answer_in_time_is_audited_as_sent(api, seed, db):
    """The 504 says the change may still have been written; the log says it was sent."""
    m, c = _admin(api, seed)
    m._create_session.return_value.put.side_effect = requests.exceptions.Timeout()
    r = c.put(BASE, json={'keyboard': 'de', 'email_from': 'ops@example.com'})
    assert r.status_code == 504 and r.get_json()['timeout'] is True
    row, = _audit(db, 'datacenter.options_changed')
    assert row['user'] == 'root' and row['cluster'] == CID
    assert row['details'] == ('Datacenter options sent (email_from, keyboard), '
                              f'Proxmox did not answer in time [{CID}]')
    assert 'ops@example.com' not in row['details']


def test_a_timeout_before_anything_went_out_leaves_no_entry(api, seed, db):
    # the version check of the crs branch runs before the PUT
    m, c = _admin(api, seed)
    m.get_pve_version_tuple.side_effect = requests.exceptions.Timeout()
    r = c.put(BASE, json={'crs': 'scheduling=basic'})
    assert r.status_code == 504
    assert not m._create_session.return_value.put.called
    assert _audit(db, 'datacenter.options_changed') == []
