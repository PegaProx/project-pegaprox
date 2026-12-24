"""A create, a clone, an image pull or an ISO import PegaProx started has no vmid while it runs
(_track_new_op): the cancel route cannot check a guest for it. The account that started it,
or an admin, cancels it; anyone else is refused before anything goes to Incus. An operation of
no guest that PegaProx did not start (an image download of the CLI) stays nobody's to cancel
from here, and one of ours stops being "new" once it has its vmid, the guest's check then
holds as for every other task.

On the protocol fake through the real app. MK Dec 2026 (#542, phase 2)
"""
from pegaprox.core.incus_client import IncusResponse
from test_incus_tasks_routes import CID, _ok, cluster, fake  # noqa: F401


def _ours(mgr, fake, user, description='Downloading image', action='image_download'):
    """An operation PegaProx started that makes something new, held running and cancellable
    (Incus may cancel an image download while it reads, daemon_images.go)."""
    fake.plan_operation(hold=True, may_cancel=True)
    op = fake._new_op('default', description, {}, 'incus1', None)
    resp = IncusResponse('async', 202, 103, op.render(), None, op.id)
    upid = mgr._track_new_op(resp, action, 'default', 'debian/13', None, 'incus1', user=user)
    assert upid == op.id
    return upid


def _cancels(fake, upid):
    return len(fake.calls_to(f'/1.0/operations/{upid}', 'DELETE'))


def test_the_starter_and_an_admin_cancel_it_and_nobody_else(cluster, fake, seed):
    api, admin, mgr = cluster
    seed.user('alice', role='user')
    seed.user('bob', role='user')
    alice = api.as_user(seed.db.get_user('alice') | {'username': 'alice'})
    bob = api.as_user(seed.db.get_user('bob') | {'username': 'bob'})

    hers = _ours(mgr, fake, 'alice')
    assert mgr.new_task_owner(hers) == (True, 'alice')
    r = bob.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{hers}')
    assert r.status_code == 403, r.data
    assert _cancels(fake, hers) == 0
    assert _ok(alice.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{hers}'))['success'] is True
    assert _cancels(fake, hers) == 1

    theirs = _ours(mgr, fake, 'bob', description='Creating instance', action='create')
    assert _ok(admin.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{theirs}'))['success'] is True
    assert _cancels(fake, theirs) == 1


def test_one_of_no_guest_we_did_not_start_stays_refused(cluster, fake):
    _api, admin, mgr = cluster
    fake.plan_operation(hold=True, may_cancel=True)
    cli = fake._new_op('default', 'Downloading image', {}, 'incus1', None).id
    assert mgr.refresh_cache(force=True)
    assert mgr.new_task_owner(cli) == (False, None)
    r = admin.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{cli}')
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_TASK_NO_GUEST', r.data
    assert mgr.stop_task('incus1', cli) is False
    assert _cancels(fake, cli) == 0


def test_one_that_has_its_vmid_is_checked_as_a_task_of_its_guest(cluster, fake):
    _api, _admin, mgr = cluster
    upid = _ours(mgr, fake, 'alice')
    with mgr._task_lock:
        mgr._ops[upid]['vmid'] = 4242
    assert mgr.new_task_owner(upid) == (False, None)
    assert mgr.task_vmid(upid) == 4242
    fake.finish_operation(upid)
