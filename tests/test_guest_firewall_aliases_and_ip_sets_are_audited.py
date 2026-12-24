"""A change of a guest's firewall aliases and IP sets leaves an audit entry.

The guest firewall tab writes options, rules, aliases and IP sets. Options, rule create and
rule delete were audited as vm.firewall.*, the alias and IP set writes were not: who opened
a guest to an address could not be read from the audit log. Each write Proxmox takes is
audited now, with the guest and the name of what changed; one Proxmox refused is not.

MK Dec 2026
"""
import json

import pytest

CID = 'c1'
FW = f'/api/clusters/{CID}/vms/pve1/qemu/100/firewall'


class _Resp:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body
        self.text = json.dumps(body)

    def json(self):
        return self._body


@pytest.fixture
def admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


@pytest.fixture
def pve(api):
    fake = api.make_fake_manager(CID)
    fake.is_connected = True
    fake.host, fake.api_port = 'pve1.lab', 8006
    fake.config.name = 'lab'
    api.set_manager(CID, fake)
    return fake._create_session.return_value


def _audit(db, action):
    return [dict(r) for r in db.conn.execute(
        "SELECT user, details, severity FROM audit_log WHERE action = ? ORDER BY id", (action,))]


# verb, path under the guest's firewall, body, action, details as stored, severity
WRITES = [
    ('post', '/aliases', {'name': 'web01', 'cidr': '192.0.2.7'},
     'vm.firewall.alias_created', 'VM 100 firewall alias web01 created [lab]', 'info'),
    ('put', '/aliases/web01', {'cidr': '192.0.2.8'},
     'vm.firewall.alias_updated', 'VM 100 firewall alias web01 updated [lab]', 'info'),
    ('put', '/aliases/web01', {'cidr': '192.0.2.8', 'rename': 'web02'},
     'vm.firewall.alias_updated', 'VM 100 firewall alias web01 updated, renamed to web02 [lab]', 'info'),
    ('delete', '/aliases/web01', None,
     'vm.firewall.alias_deleted', 'VM 100 firewall alias web01 deleted [lab]', 'warning'),
    ('post', '/ipset', {'name': 'blocked', 'comment': 'scanners'},
     'vm.firewall.ipset_created', 'VM 100 firewall IP set blocked created [lab]', 'info'),
    # PVE's 'rename' on this POST is the set that is there, 'name' what it is called after
    ('post', '/ipset', {'name': 'denied', 'rename': 'blocked'},
     'vm.firewall.ipset_updated', 'VM 100 firewall IP set blocked renamed to denied [lab]', 'info'),
    ('post', '/ipset', {'name': 'blocked', 'rename': 'blocked', 'comment': 'new'},
     'vm.firewall.ipset_updated', 'VM 100 firewall IP set blocked updated [lab]', 'info'),
    ('post', '/ipset/blocked', {'cidr': '198.51.100.0/24', 'comment': 'scanner net'},
     'vm.firewall.ipset_entry_added', 'VM 100 firewall IP set blocked: 198.51.100.0/24 added [lab]', 'info'),
    ('delete', '/ipset/blocked/198.51.100.0%2F24', None,
     'vm.firewall.ipset_entry_deleted', 'VM 100 firewall IP set blocked: 198.51.100.0/24 deleted [lab]', 'warning'),
    ('delete', '/ipset/blocked', None,
     'vm.firewall.ipset_deleted', 'VM 100 firewall IP set blocked deleted [lab]', 'warning'),
]
IDS = [f'{w[0]} {w[1]} {w[3]}' for w in WRITES]


def _send(admin, verb, path, body):
    if body is None:
        return getattr(admin, verb)(FW + path)
    return getattr(admin, verb)(FW + path, json=body)


@pytest.mark.parametrize('verb, path, body, action, details, severity', WRITES, ids=IDS)
def test_a_write_proxmox_takes_is_audited(admin, pve, db, verb, path, body, action, details, severity):
    getattr(pve, verb).return_value = _Resp(200, {'data': None})
    r = _send(admin, verb, path, body)
    assert r.status_code == 200 and r.get_json() == {'success': True}
    # by name only: the comment of a set or an entry stays out
    assert _audit(db, action) == [{'user': 'root', 'details': details, 'severity': severity}]


@pytest.mark.parametrize('verb, path, body, action, details, severity', WRITES, ids=IDS)
def test_a_write_proxmox_refuses_is_not_audited(admin, pve, db, verb, path, body, action, details, severity):
    getattr(pve, verb).return_value = _Resp(400, {'data': None, 'errors': {'name': 'invalid format'}})
    r = _send(admin, verb, path, body)
    assert r.status_code == 400
    assert _audit(db, action) == []


def test_a_body_that_is_no_object_still_answers_the_write_proxmox_took(admin, pve, db):
    # the body goes to PVE as it came; a list there must not turn its 200 into a 500 here
    pve.post.return_value = _Resp(200, {'data': None})
    r = admin.post(FW + '/aliases', json=[['name', 'web01'], ['cidr', '192.0.2.7']])
    assert r.status_code == 200, r.get_json()
    assert _audit(db, 'vm.firewall.alias_created') == [
        {'user': 'root', 'details': 'VM 100 firewall alias ? created [lab]', 'severity': 'info'}]
