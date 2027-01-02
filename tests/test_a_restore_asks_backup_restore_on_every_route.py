"""Putting a backup back asks backup.restore, on the cluster's restore routes as on the guest's.

Making backups is vm.backup, restoring one is backup.restore: the guest's own restore route
asks it of the role and then vm.backup on the guest. POST /backup-restore (the wizard, in
the modes new, overwrite and test), its /batch form and a verification that keeps its test
guest asked vm.backup alone, so an account or API token an admin had withheld or denied
backup.restore overwrote guests from old backups there, up to a hundred per request. A
verification that removes its test guest again puts nothing back and keeps asking vm.backup
only. The batch outlives its request and asks again before each row. MK Jan 2027
"""
import json

import pegaprox.utils.rbac as rbac
from pegaprox.core import batch_restore as batch
from test_batch_restore import CID, _Pve, _over, _start, _vol, _wait, fast  # noqa: F401 (fixture)

VERIFY = {'node': 'pve1', 'vmid': 100, 'backup_volid': _vol(100)}


def _verifications(monkeypatch):
    import pegaprox.core.backup_verify as bv
    started = []
    monkeypatch.setattr(bv, 'start_verification', lambda mgr, data: started.append(dict(data)) or 'task1')
    return started


def _every_restore(c, **kw):
    """The answer of each route and mode that restores backup 100."""
    answers = [c.post(f'/api/clusters/{CID}/backup-restore/batch', json={
        'items': [{'volid': _vol(100)}], 'mode': mode, 'target_node': 'pve1', 'confirm': True}, **kw)
        for mode in batch.MODES]
    answers += [c.post(f'/api/clusters/{CID}/backup-restore', json={
        'volid': _vol(100), 'target_node': 'pve1', 'target_vmid': vmid, 'mode': mode}, **kw)
        for mode, vmid in (('new', 6600), ('overwrite', 100), ('test', 100))]
    answers.append(c.post(f'/api/clusters/{CID}/backup-verify', json=dict(VERIFY, auto_cleanup=False), **kw))
    return answers


def _refused_for_backup_restore(answers):
    for r in answers:
        assert r.status_code == 403 and r.get_json().get('required') == 'backup.restore', \
            (r.request.path, r.status_code, r.get_data(as_text=True))


def test_an_account_denied_backup_restore_restores_nothing(api, seed, monkeypatch):
    started = _verifications(monkeypatch)
    pve = _Pve(api)
    c = api.as_user(seed.user('saver', role='user', denied=['backup.restore']))
    # the guest's own route, for comparison
    r = c.post(f'/api/clusters/{CID}/vms/pve1/qemu/100/backups/restore', json={'volid': _vol(100)})
    assert r.status_code == 403 and r.get_json().get('required') == 'backup.restore'

    _refused_for_backup_restore(_every_restore(c))

    assert pve.started == [] and started == [] and batch.runs() == []
    # a verification that deletes its test guest again keeps nothing: vm.backup is enough
    assert c.post(f'/api/clusters/{CID}/backup-verify', json=VERIFY).status_code == 200
    assert len(started) == 1 and started[0].get('auto_cleanup', True) is True


def test_a_token_of_a_backup_only_role_restores_nothing(api, seed, monkeypatch):
    """The token of a backup script: its role makes backups and holds no backup.restore, and
    it belongs to an administrator who holds everything."""
    from pegaprox.utils.auth import create_api_token
    started = _verifications(monkeypatch)
    pve = _Pve(api)
    seed.tenant('t', [CID])
    seed.db.conn.execute("INSERT INTO custom_roles (name, permissions, description, tenant_id, created_at) "
                         "VALUES ('t-backup', ?, 't-backup', 't', '2027-01-01T00:00:00')",
                         (json.dumps(['cluster.view', 'vm.view', 'vm.backup', 'backup.view', 'backup.create']),))
    seed.db.conn.commit()
    rbac.invalidate_roles_cache()
    seed.user('root', role='admin')
    made = create_api_token('root', 'backup-script', role='t-backup')
    assert made.get('token'), made
    headers = {'Authorization': f"Bearer {made['token']}"}

    _refused_for_backup_restore(_every_restore(api.anon(), headers=headers))

    assert pve.started == [] and started == [] and batch.runs() == []


def test_an_account_that_holds_backup_restore_restores_as_before(api, seed, monkeypatch):
    started = _verifications(monkeypatch)
    pve = _Pve(api)
    c = api.as_user(seed.user('ops', role='user'))
    _start(c, [_vol(100)], first_vmid=6400)
    _wait(lambda: pve.running() == [6400], what='the restore')
    r = c.post(f'/api/clusters/{CID}/backup-verify', json=dict(VERIFY, auto_cleanup=False))
    assert r.status_code == 200, r.get_data(as_text=True)
    assert len(started) == 1


def test_backup_restore_taken_away_meanwhile_skips_the_rest(api, seed, monkeypatch):
    monkeypatch.setattr(batch, 'AUTHZ_SECONDS', 0)
    pve = _Pve(api)
    run = _start(api.as_user(seed.user('ops', role='user')), [_vol(100), _vol(101)], first_vmid=6300)
    _wait(lambda: pve.running() == [6300], what='the first restore')
    stored = seed.db.get_user('ops')
    stored['denied_permissions'] = ['backup.restore']
    seed.db.save_user('ops', stored)
    pve.finish(6300)
    _wait(lambda: _over(run['id']), what='the end of the batch')
    rows = batch.get(run['id']).rows_copy()
    assert [(r['state'], r['note']) for r in rows] == [('done', ''), ('skipped', 'Permission denied: backup.restore')]
    assert pve.targets() == [6300]
