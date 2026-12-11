"""A role made from a template that is there to back up can back up.

Every per-VM backup route asks vm.backup on top of its own backup.* permission: backup now
(backup.create), restore (backup.restore) and delete (backup.delete) of a guest's backup, and
the PBS and batch restores ask vm.backup alone. backup_operator, storage_admin, developer and
tenant_user carried backup.create without vm.backup, so an account on a role made from one of
them got "Permission denied: vm.backup" for every backup it started. The backup job delete in
api/storage.py had been bent around it for backup_operator; the template was never changed.

Only roles made from a template from now on get it; one made before keeps its stored list.
MK Dec 2026
"""
import types

import pytest

from pegaprox.utils.rbac import ROLE_TEMPLATES


CLUSTER = 'cluster_1'
HANDLES_BACKUPS = ('backup.create', 'backup.restore', 'backup.delete')
BACKS_UP = sorted(t for t, tpl in ROLE_TEMPLATES.items() if 'backup.create' in tpl['permissions'])


def _template_cases():
    for name in sorted(ROLE_TEMPLATES):
        perms = ROLE_TEMPLATES[name]['permissions']
        if not any(p in perms for p in HANDLES_BACKUPS):
            continue
        marks = ()
        if name == 'helpdesk':
            # restore only: vm.backup alone also runs a backup job now and starts a backup
            # verification, which this template was not meant to do
            marks = pytest.mark.xfail(strict=True, reason=(
                'helpdesk carries backup.restore for restoring for users, and the restore asks '
                'vm.backup, which would also let it run backup jobs: needs a decision'))
        yield pytest.param(name, marks=marks, id=name)


@pytest.mark.parametrize('template', list(_template_cases()))
def test_a_template_that_handles_backups_carries_vm_backup(template):
    assert 'vm.backup' in ROLE_TEMPLATES[template]['permissions']


def test_the_templates_that_back_up_are_the_ones_meant_to():
    # the list the route test below walks; a template that gains or loses backup.create
    # shows up here first
    assert BACKS_UP == ['backup_operator', 'developer', 'storage_admin', 'tenant_admin',
                        'tenant_operator', 'tenant_user', 'vm_operator']


def _vzdump_manager(api):
    m = api.make_fake_manager(CLUSTER)
    m.is_connected = True
    m.host, m.api_port = 'pve.test', 8006
    m.config.name = CLUSTER
    m._create_session.return_value.post.return_value = types.SimpleNamespace(
        status_code=200, text='', json=lambda: {'data': 'UPID:pve1:vzdump'})
    return api.set_manager(CLUSTER, m)


@pytest.mark.parametrize('template', BACKS_UP)
def test_backup_now_works_for_a_role_made_from_the_template(api, seed, template):
    seed.tenant('acme', clusters=[CLUSTER])
    root = api.as_user(seed.user('root', role='admin'))
    m = _vzdump_manager(api)
    r = root.post(f'/api/roles/templates/{template}/apply', json={'tenant_id': 'acme'})
    assert r.status_code == 200, r.get_data(as_text=True)
    holder = api.as_user(seed.user('holder', role=template, tenant_id='acme'))

    r = holder.post(f'/api/clusters/{CLUSTER}/vms/pve1/qemu/100/backups/create',
                    json={'storage': 'local'})

    assert r.status_code == 200, r.get_data(as_text=True)
    (url,), _ = m._create_session.return_value.post.call_args
    assert url.endswith('/nodes/pve1/vzdump')
