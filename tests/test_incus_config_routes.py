"""The config routes of an Incus guest end to end: the real route (its Incus arm hands the
caller on), the real IncusManager on the protocol fake, the real policy. What the route's
caller is decides: an admin, a user of the cluster, a caller confined by a VM ACL row. The
refusal of the policy comes back with its status and code, and nothing is written.

MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config
from test_ha_api import _admin

CID = 'inc0cfgr'
ENDPOINTS = {'vms.update_vm_config_api', 'vms.resize_vm_disk_api', 'vms.add_disk_api', 'vms.remove_disk_api',
             'vms.set_cdrom_api', 'vms.add_network_api', 'vms.update_network_api', 'vms.remove_network_api'}


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_instance('web1', location='incus1')
    f.add_volume('local', 'data2', config={'size': '1GiB'}, location='incus1')
    yield f
    f.stop()


@pytest.fixture
def env(api, seed, db, fake, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ENDPOINTS)
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    vmid = next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == 'web1')
    yield api, mgr, vmid
    stop_incus_managers(ppglobals.cluster_managers)


def _writes(fake):
    return [c for c in fake.calls if c.method != 'GET']


def test_the_caller_of_the_route_is_who_the_policy_asks(env, seed, fake):
    api, _mgr, vmid = env
    base = f'/api/clusters/{CID}/vms/incus1/lxc/{vmid}'
    admin = _admin(api, seed)
    r = admin.put(f'{base}/config', json={'security.nesting': 'true'})
    assert r.status_code == 200, r.data
    assert fake.instance('web1')['config']['security.nesting'] == 'true'

    user = api.as_user(seed.user('alice', role='user'))
    fake.clear_calls()
    r = user.put(f'{base}/config', json={'delete': 'security.nesting'})
    assert r.status_code == 403 and r.get_json().get('code') == pol.KEY_REFUSED, r.data
    assert _writes(fake) == [] and fake.instance('web1')['config']['security.nesting'] == 'true'
    r = user.put(f'{base}/config', json={'cores': 2})
    assert r.status_code == 200, r.data
    assert fake.instance('web1')['config']['limits.cpu'] == '2'

    # a VM ACL row confines: a volume no guest of theirs was given reads as a missing one
    seed.vm_acl(CID, vmid, ['bob'], inherit_role=False, permissions=['vm.view', 'vm.config'])
    from pegaprox.utils.rbac import invalidate_vm_acls_cache
    invalidate_vm_acls_cache()
    bob = api.as_user(seed.user('bob', role='viewer'))
    fake.clear_calls()
    answers = []
    for vol in ('data2', 'nothere'):
        r = bob.post(f'{base}/disks', json={'storage': 'local', 'volume': vol, 'name': 'extra'})
        answers.append((r.status_code, r.get_json().get('code'), r.get_json().get('error', '').replace(vol, 'x')))
    assert answers[0] == answers[1] == (403, pol.FOREIGN_VOLUME, 'Storage volume local/x is not one this guest may use')
    r = bob.put(f'{base}/config', json={'cloud-init.user-data': '#cloud-config'})
    assert r.status_code == 403 and r.get_json().get('code') == pol.KEY_REFUSED
    assert _writes(fake) == []
    # what every caller may, the confined one may too
    r = bob.post(f'{base}/networks', json={'network': 'incusbr0', 'net_id': 'eth9'})
    assert r.status_code == 400 and r.get_json().get('code') == pol.NIC_TWICE, r.data
    r = bob.put(f'{base}/config', json={'snapshots.schedule': '@daily'})
    assert r.status_code == 200, r.data
    assert fake.instance('web1')['config']['snapshots.schedule'] == '@daily'


def test_the_audit_line_of_a_config_change_holds_no_secret(env, seed, db):
    """The trail is read with cluster.view: cloud-init data (a chpasswd), its older user.*
    spelling and a container's environment are named with *** for their value."""
    api, _mgr, vmid = env
    admin = _admin(api, seed)
    data = '#cloud-config\nchpasswd:\n  list: |\n    root:Sup3rSecret\n'
    r = admin.put(f'/api/clusters/{CID}/vms/incus1/lxc/{vmid}/config',
                  json={'cloud-init.user-data': data, 'user.vendor-data': 'vendorS3cret',
                        'environment.DB_PASS': 'hunter2', 'boot.autostart': 'true'})
    assert r.status_code == 200, r.data
    rows = [dict(x) for x in db.conn.execute("SELECT * FROM audit_log WHERE action = 'vm.config_changed'")]
    assert len(rows) == 1, rows
    text = ' '.join(str(v) for v in rows[0].values())
    assert not any(s in text for s in ('Sup3rSecret', 'chpasswd', 'vendorS3cret', 'hunter2')), text
    for shown in ('cloud-init.user-data=***', 'user.vendor-data=***', 'environment.DB_PASS=***',
                  'boot.autostart=true'):
        assert shown in text, (shown, text)


def test_the_audit_line_masks_a_systemd_credential_and_every_user_value(env, seed, db):
    """MK Dec 2026 - the audit line masks what a config read masks: a systemd credential Incus
    hands the guest and any user.* value, not only the cloud-init ones."""
    api, _mgr, vmid = env
    admin = _admin(api, seed)
    r = admin.put(f'/api/clusters/{CID}/vms/incus1/lxc/{vmid}/config',
                  json={'systemd.credential.dbpass': 'CredS3cret', 'user.api-key': 'ApiS3cret',
                        'boot.autostart': 'false'})
    assert r.status_code == 200, r.data
    rows = [dict(x) for x in db.conn.execute("SELECT * FROM audit_log WHERE action = 'vm.config_changed'")]
    text = ' '.join(str(v) for v in rows[-1].values())
    assert 'CredS3cret' not in text and 'ApiS3cret' not in text, text
    for shown in ('systemd.credential.dbpass=***', 'user.api-key=***', 'boot.autostart=false'):
        assert shown in text, (shown, text)


def test_one_rule_says_which_values_are_masked():
    """The read of a config, the preview of a create and the audit line ask the same rule."""
    from pegaprox.core.incus_guests import masked_key
    from pegaprox.core.incus_lifecycle import _masked
    for key in ('systemd.credential.x', 'systemd.credential-binary.y', 'smbios11.io.systemd.credential:z',
                'user.anything', 'cloud-init.user-data', 'environment.DB_PASS', 'raw.my_token'):
        assert masked_key(key), key
    for key in ('boot.autostart', 'limits.cpu', 'snapshots.schedule', 'security.nesting'):
        assert not masked_key(key), key
    got = _masked({'name': 'v1', 'config': {'systemd.credential.x': 's', 'smbios11.a': 'b', 'limits.cpu': '2'}})
    assert got['config'] == {'systemd.credential.x': '***', 'smbios11.a': '***', 'limits.cpu': '2'}, got
