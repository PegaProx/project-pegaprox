"""The portal's audit rows in the admin task bar say how the action ended.

The task feed turns a cluster's recent portal.* audit rows into finished tasks. Every one of
them came out with exitstatus OK, so a portal VM create that failed (portal.vm_create_failed,
written with the cluster id) showed as a green task next to the ones that worked. A *_failed
row is a failed task now, and both VM create rows carry a type the task bar has a name for.
"""
import os
from unittest.mock import MagicMock

import pytest

import pegaprox.globals as ppglobals
from pegaprox.background.broadcast import _get_recent_audit_tasks
from pegaprox.utils.audit import log_audit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def cluster(db):
    ppglobals.cluster_managers.clear()
    m = MagicMock()
    m.config.name = 'Production'
    ppglobals.cluster_managers['c_prod'] = m
    yield 'c_prod'
    ppglobals.cluster_managers.clear()


@pytest.mark.parametrize('action,details,ended', [
    ('portal.vm_created', 'Client portal: created VM "web01" (VM 105) from template 9000 on c_prod/pve1', 'OK'),
    ('portal.vm_create_failed', 'Client portal: VM 105 on c_prod/pve1: configuring the VM failed, so it was removed',
     'failed, see the audit log')], ids=['created', 'failed'])
def test_a_portal_vm_create_shows_how_it_ended(cluster, action, details, ended):
    log_audit('cust', action, details, cluster='Production', cluster_id=cluster)

    [task] = _get_recent_audit_tasks(cluster, 'Production')

    assert task['type'] == 'portalvmcreate'
    assert task['exitstatus'] == ended
    assert task['vmid'] == 105 and task['pegaprox_user'] == 'cust'


def test_the_other_portal_rows_still_end_ok(cluster):
    log_audit('cust', 'portal.vm.start', 'Client portal: start VM 204', cluster='Production', cluster_id=cluster)

    [task] = _get_recent_audit_tasks(cluster, 'Production')

    assert task['type'] == 'portalstart' and task['exitstatus'] == 'OK'


def test_the_task_bar_has_a_name_for_it():
    """Without one the task bar shows the raw type. In the source and in the bundle built from it."""
    with open(os.path.join(ROOT, 'web', 'src', 'dashboard.js'), encoding='utf-8') as fh:
        assert "'portalvmcreate': 'Portal: VM Create'," in fh.read()
    with open(os.path.join(ROOT, 'web', 'index.html'), encoding='utf-8') as fh:
        assert "'portalvmcreate':'Portal: VM Create'" in fh.read()
