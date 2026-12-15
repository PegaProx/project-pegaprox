"""A VM create goes through the session it is given, the OCFS2 subcluster path included.

The container create could already post through a root@pam session (for the feature flags
only root@pam may set); the VM create always used the cluster connection. It takes a session
now, for the VM options only root@pam may set, and hands its POST to the subcluster path,
which makes qualifying disks on the node first and posts the create (and its fallback) itself.
"""
import types
from unittest.mock import MagicMock

from pegaprox.core import ocfs2_subclusters
from test_start_after_create import VM, _manager


def _root():
    root = MagicMock(name='root session')
    root.post.return_value = types.SimpleNamespace(status_code=200, text='', json=lambda: {'data': 'UPID:n1:root'})
    return root


def test_the_vm_create_posts_through_the_session():
    m = _manager()
    root = _root()
    res = m.create_vm('n1', dict(VM), session=root)
    assert res['success'] is True and res['task'] == 'UPID:n1:root'
    url, = root.post.call_args.args
    assert url.endswith('/nodes/n1/qemu')
    assert root.post.call_args.kwargs['data']['vmid'] == 100
    assert m.posted == []


def test_without_a_session_the_connection_posts():
    m = _manager()
    assert m.create_vm('n1', dict(VM))['success'] is True
    assert len(m.posted) == 1


def test_the_subcluster_path_gets_the_post_of_the_session(monkeypatch):
    m = _manager()
    root = _root()
    seen = {}

    def create(mgr, cid, node, vmid, url, config, post=None):
        seen['post'] = post
        return post(url, data=config), None
    monkeypatch.setattr(ocfs2_subclusters, 'create', create)
    assert m.create_vm('n1', dict(VM), session=root)['success'] is True
    assert seen['post'] is not None and root.post.called and m.posted == []


def test_the_subcluster_fallback_posts_through_it_too(monkeypatch):
    """A create PVE refused with the images made here goes again without them, the same way"""
    m = _manager()
    calls = []

    def post(url, data=None):
        calls.append(dict(data))
        if len(calls) == 1:
            return types.SimpleNamespace(status_code=500, text='{"errors":{"scsi0":"bad"}}', json=lambda: {})
        return types.SimpleNamespace(status_code=200, text='', json=lambda: {'data': 'UPID:x'})
    place = types.SimpleNamespace(made=['scsi0'], original={'vmid': 100, 'scsi0': 'st:8'}, notes=[],
                                  report=lambda: {'made': 1})
    monkeypatch.setattr(ocfs2_subclusters, 'prepare', lambda *a: place)
    monkeypatch.setattr(ocfs2_subclusters, '_refused', lambda resp: True)
    monkeypatch.setattr(ocfs2_subclusters, '_fall_back', lambda place, why, again: again())
    resp, _report = ocfs2_subclusters.create(m, 'c1', 'n1', 100, 'https://pve/qemu', {'vmid': 100, 'scsi0': 'x'},
                                             post=post)
    assert resp.status_code == 200
    assert calls == [{'vmid': 100, 'scsi0': 'x'}, {'vmid': 100, 'scsi0': 'st:8'}]
    assert m.posted == []
