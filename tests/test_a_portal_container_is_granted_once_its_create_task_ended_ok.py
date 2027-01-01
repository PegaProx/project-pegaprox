"""A container the Client Portal creates is granted to the customer once PVE's task for it ended OK.

PVE answers the container create as soon as the config is written and unpacks the template in
a task. The portal granted the new id to the customer on that answer. When the task failed (a
template that unpacks to more than the 1 GB the form allows), PVE removed the container and
freed the id, the ACL row stayed, and the next guest on that id, a dashboard create of another
tenant or a restore, went to the customer with power, console and snapshots. The create waits
for the task now, as the portal's VM create waits for its clone, and grants nothing, holds no
quota and audits the failure when the task did not end OK. MK Jan 2027
"""
import pytest

import plugins.client_portal as portal
from pegaprox.utils import rbac
from tests.test_portal_ct_create import CT_FORM, _as, _holds, _with_quota, mgr  # noqa: F401


def _acl(vmid):
    from pegaprox.core.db import get_db
    rbac.invalidate_vm_acls_cache()
    return get_db().get_all_vm_acls().get('cluster_a', {}).get(str(vmid))


@pytest.fixture
def audited(monkeypatch):
    seen = []
    monkeypatch.setattr('pegaprox.utils.audit.log_audit',
                        lambda user, action, *a, **kw: seen.append((action, kw.get('cluster_id'))))
    return seen


@pytest.mark.parametrize('task', ['UPID:pve1:create', None], ids=['the task failed', 'no task'])
def test_a_container_whose_create_task_failed_is_granted_to_nobody(api, mgr, seed, audited, task):
    _with_quota(seed, quota_max_vms=5)
    mgr.create_container.return_value = {'success': True, 'vmid': 200, 'task': task}
    mgr._wait_for_task.return_value = False
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert isinstance(res, tuple) and res[1] == 500, res
    assert 'failed' in res[0]['error']
    assert _acl(200) is None, 'the freed id was granted to the customer'
    assert _holds() == [], 'the quota still counts a container that is not there'
    # the row is the cluster's, so whoever reads that cluster's audit sees it
    assert ('portal.ct_create_failed', 'cluster_a') in audited
    assert 'portal.ct_created' not in [action for action, _ in audited]
    if task:
        assert mgr._wait_for_task.call_args.args[:2] == ('pve1', task)


def test_a_container_whose_task_ended_ok_is_granted_to_the_customer(api, mgr, seed, audited):
    mgr.create_container.return_value = {'success': True, 'vmid': 200, 'task': 'UPID:pve1:create'}
    mgr._wait_for_task.return_value = True
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert not isinstance(res, tuple) and res['success'] is True, res
    assert mgr._wait_for_task.call_args.args[:2] == ('pve1', 'UPID:pve1:create')
    row = _acl(200)
    assert row and row['users'] == ['cust'] and not row.get('groups')
    assert ('portal.ct_created', 'cluster_a') in audited


def test_the_page_keeps_one_click_to_one_container():
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    html = open(os.path.join(root, 'plugins', 'client_portal', 'portal.html'), encoding='utf-8').read()
    body = html[html.index('async function submitCreateCt('):]
    body = body[:body.index('\n}\n')]
    assert "id=\"ctBtn\"" in html
    assert "b.disabled=true" in body and 'may still be created' in body
