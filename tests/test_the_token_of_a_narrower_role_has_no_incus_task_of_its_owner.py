"""An Incus create, clone, image pull or ISO import PegaProx started is its starter's to cancel,
read and list, and an API token minted on a narrower role is not that starter by its name.

Such an operation has no vmid while it runs, so the cancel route, the task status and log
routes and the task list of the cluster let the account that started it through by name. A
token given a role of its own carries its owner's name with only that role's reach, and the
name alone let it cancel what its owner started, and, confined to one guest, read and list it.
The name counts together with rbac.acts_as_account now, and the operation keeps the token whose
request started it, so such a token still has what it started itself. MK Jan 2027
"""
from flask import request as _rq

from pegaprox.core.incus_client import IncusResponse
from pegaprox.utils.auth import create_api_token
from test_incus_tasks_routes import CID, _confined, _ok, _vmid, cluster, fake  # noqa: F401


def _token(owner, role):
    res = create_api_token(owner, 'ci', role=role)
    assert res.get('token'), res
    return {'Authorization': 'Bearer ' + res['token']}, res['token_id']


def _ours(api, mgr, fake, user, token_id=None):
    """An image pull of ours, held running and cancellable, started in a request of `user`
    (through the API token token_id when one is given)."""
    fake.plan_operation(hold=True, may_cancel=True)
    op = fake._new_op('default', 'Downloading image', {}, 'incus1', None)
    resp = IncusResponse('async', 202, 103, op.render(), None, op.id)
    session = {'user': user, 'role': 'user'}
    if token_id is not None:
        session.update(api_token=True, token_id=token_id)
    with api.app.test_request_context('/', base_url='http://localhost'):
        _rq.session = session
        upid = mgr._track_new_op(resp, 'image_download', 'default', 'debian/13', None, 'incus1', user=user)
    assert upid == op.id
    return upid


def _cancels(fake, upid):
    return len(fake.calls_to(f'/1.0/operations/{upid}', 'DELETE'))


def test_the_token_of_a_narrower_role_cancels_no_incus_create_of_its_owner(cluster, fake):
    api, admin, mgr = cluster     # admin: root
    lower, tid = _token('root', 'user')
    anon = api.anon()
    owners = _ours(api, mgr, fake, 'root')
    own = _ours(api, mgr, fake, 'root', token_id=tid)
    assert mgr.new_task_owner(owners) == (True, 'root') and mgr.new_task_token(owners) is None
    assert mgr.new_task_owner(own) == (True, 'root') and mgr.new_task_token(own) == tid
    r = anon.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{owners}', headers=lower)
    assert r.status_code == 403, r.data
    assert _cancels(fake, owners) == 0
    # nor does another token of root on that role cancel what the first one started
    other, _ = _token('root', 'user')
    assert anon.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{own}', headers=other).status_code == 403
    assert _cancels(fake, own) == 0
    # what the token started it cancels, and root cancels his own
    assert _ok(anon.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{own}', headers=lower))['success'] is True
    assert _cancels(fake, own) == 1
    assert _ok(admin.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{owners}'))['success'] is True
    assert _cancels(fake, owners) == 1


def test_a_confined_token_of_a_narrower_role_reads_and_lists_no_incus_create_of_its_owner(cluster, fake, seed):
    api, _admin, mgr = cluster
    seed.vm_acl(CID, _vmid(mgr, 'web1'), users=['alice'], inherit_role=True)
    alice = api.as_user(_confined(seed))
    lower, tid = _token('alice', 'viewer')
    anon = api.anon()
    hers = _ours(api, mgr, fake, 'alice')
    own = _ours(api, mgr, fake, 'alice', token_id=tid)
    for path in ('status', 'log'):
        r = anon.get(f'/api/clusters/{CID}/nodes/incus1/tasks/{hers}/{path}', headers=lower)
        assert r.status_code == 403, (path, r.data)
        assert anon.get(f'/api/clusters/{CID}/nodes/incus1/tasks/{own}/{path}', headers=lower).status_code == 200
        assert alice.get(f'/api/clusters/{CID}/nodes/incus1/tasks/{hers}/{path}').status_code == 200
    listed = [t['upid'] for t in _ok(anon.get(f'/api/clusters/{CID}/tasks', headers=lower))]
    assert own in listed and hers not in listed
    # alice herself follows both: the token's was started in her name, with her reach or less
    listed = [t['upid'] for t in _ok(alice.get(f'/api/clusters/{CID}/tasks'))]
    assert own in listed and hers in listed
    for upid in (hers, own):
        fake.finish_operation(upid)
