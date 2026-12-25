"""A tenant follows the create it started in its granted project (#542, phase 3b).

The task of a create has no vmid until the guest exists, and the task status and log routes
refused a confined caller every task of no guest. The wizard polls the status at once, got a 403
and said "This account may not read its task" for a create that went through (seen on Incus
7.0.2 with a tenant in tenant-a). Now the account that started such a task reads its status and
its log while it has no vmid, as it may cancel it, and the task list of the cluster shows it;
another tenant is still refused, and once the task has its vmid the check of that guest holds.
Its starter reads how it ended (the status) also in the seconds between the vmid and the guest
in the pool its grant reaches, which the wizard polls in; the log is the guest's from then on.

Against the protocol fake (tests/_incus_fake.py), through the real routes. MK Dec 2026
"""
from _incus_env import wait_for
from _incus_projects_env import CID, app_lab, lab, listed, tenant  # noqa: F401


def _ct(name):
    return {'name': name, 'image': 'debian/13'}


def _status(client, task):
    return client.get(f'/api/clusters/{CID}/nodes/incus-2/tasks/{task}/status')


def _log(client, task):
    return client.get(f'/api/clusters/{CID}/nodes/incus-2/tasks/{task}/log')


def _listed(client):
    r = client.get(f'/api/clusters/{CID}/tasks')
    assert r.status_code == 200, r.get_json()
    return [t.get('upid') for t in r.get_json()]


def test_the_tenant_that_started_a_create_follows_it_and_another_does_not(app_lab, seed):
    api, m, lab = app_lab
    tina = tenant(api, seed, 'tina', {'tenant-a': ['pool.view', 'vm.create']})
    tom = tenant(api, seed, 'tom', {'tenant-b': ['pool.view', 'vm.create']})
    lab.plan_operation(hold=True)
    r = tina.post(f'/api/clusters/{CID}/nodes/incus-2/lxc', json=_ct('ct5'))
    assert r.status_code == 200, r.get_json()
    task = r.get_json()['task']
    assert m.new_task_owner(task) == (True, 'tina')
    # while Incus makes the guest, the task has no vmid: its starter reads it
    r = _status(tina, task)
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['status'] == 'running'
    assert _log(tina, task).status_code == 200
    # and finds it in the task list of the cluster
    assert task in _listed(tina)
    # another tenant does not
    assert _status(tom, task).status_code == 403
    assert _log(tom, task).status_code == 403
    assert task not in _listed(tom)
    lab.finish_operation(task)
    assert wait_for(lambda: (m.get_task_status('incus-2', task) or {}).get('status') == 'stopped')
    assert m.refresh_cache(force=True)
    # with its vmid the task is one of the guest: the tenant reads it, the other one still not
    assert m.task_vmid(task) is not None
    r = _status(tina, task)
    assert r.status_code == 200 and r.get_json()['exitstatus'] == 'OK', r.get_json()
    assert _status(tom, task).status_code == 403


def test_a_task_of_no_guest_that_the_tenant_did_not_start_stays_refused(app_lab, seed):
    api, m, lab = app_lab
    tina = tenant(api, seed, 'tina', {'tenant-a': ['pool.view', 'vm.create']})
    # an operation of Incus no one started here: no vmid, no starter
    lab.plan_operation(hold=True)
    op = lab._new_op('default', 'Downloading image', {}, 'incus-2', None).id
    assert m.refresh_cache(force=True)
    assert m.new_task_owner(op) == (False, None)
    assert _status(tina, op).status_code == 403
    assert _log(tina, op).status_code == 403
    lab.finish_operation(op)


def test_the_starter_reads_how_its_create_ended_before_the_guest_is_in_its_pool(app_lab, seed):
    """The create ended and has its vmid; the pool cache knows the guest after the next pass.
    The wizard polls in between: its starter gets the end (OK), another tenant and the log
    stay refused until the guest is visible through the grant."""
    from pegaprox.utils import rbac
    api, m, lab = app_lab
    tina = tenant(api, seed, 'tina', {'tenant-a': ['pool.view', 'vm.create']})
    tom = tenant(api, seed, 'tom', {'tenant-b': ['pool.view', 'vm.create']})
    lab.plan_operation(hold=True)
    r = tina.post(f'/api/clusters/{CID}/nodes/incus-2/lxc', json=_ct('ct6'))
    assert r.status_code == 200, r.get_json()
    task = r.get_json()['task']
    rbac.get_pool_membership_cache(CID)
    lab.finish_operation(task)
    assert wait_for(lambda: (m.get_task_status('incus-2', task) or {}).get('status') == 'stopped')
    vmid = m.task_vmid(task)
    assert vmid is not None and m.new_task_owner(task) == (False, None)
    assert rbac.get_vm_pool_cached(CID, vmid, 'lxc') is None, 'the pool does not have the guest yet'
    r = _status(tina, task)
    assert r.status_code == 200 and r.get_json()['exitstatus'] == 'OK', r.get_json()
    assert _status(tom, task).status_code == 403
    assert _log(tina, task).status_code == 403


def test_a_create_that_gets_its_vmid_between_the_two_reads_still_answers_its_starter(app_lab, seed, monkeypatch):
    """The status route reads the vmid of the task, then asks who started it. The follower hands the
    task its vmid in between (played here by a hook on the first read, which lets the operation end
    and waits until the vmid is there): the starter still reads its create, as the wizard polls it,
    and another tenant stays refused."""
    api, m, lab = app_lab
    tina = tenant(api, seed, 'tina', {'tenant-a': ['pool.view', 'vm.create']})
    tom = tenant(api, seed, 'tom', {'tenant-b': ['pool.view', 'vm.create']})
    lab.plan_operation(hold=True)
    r = tina.post(f'/api/clusters/{CID}/nodes/incus-2/lxc', json=_ct('ct7'))
    assert r.status_code == 200, r.get_json()
    task = r.get_json()['task']
    real, fired = m.task_vmid, []

    def landed_meanwhile(upid):
        got = real(upid)
        if upid == task and got is None and not fired:
            fired.append(upid)
            lab.finish_operation(task)
            assert wait_for(lambda: real(task) is not None)
        return got
    monkeypatch.setattr(m, 'task_vmid', landed_meanwhile)
    r = _status(tina, task)
    assert fired == [task], 'the vmid did not come between the two reads'
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['status'] in ('running', 'stopped'), r.get_json()
    monkeypatch.setattr(m, 'task_vmid', real)
    assert _status(tom, task).status_code == 403
