"""A cloud image template deploy asks the OCFS2 fill limit in its worker, and an accepted
deploy is audited.

The deploy route refused a datastore at its fill limit, the worker did not ask again: a
library blueprint without a template of its own calls the worker directly, and a datastore
that locked while the image came down got the VM shell and the qm importdisk all the same.
The worker asks right before the VM shell now, and leaves nothing on the datastore when it
is refused. And the route queued a deployment without an audit entry; it writes one now,
with the acting user and, through the request, the source address.

MK Dec 2026
"""
import contextlib
import types

import pytest

import pegaprox.api.templates_lib as tpl
from tests.conftest import QCOW2_HEAD_OD, make_fake_manager

CID = 'cluster_1'


@pytest.fixture
def node(monkeypatch):
    """A node that answers every command, and what was sent to it."""
    import pegaprox.utils.url_security as us
    cmds, deps = [], []

    class Out:
        channel = types.SimpleNamespace(recv_exit_status=lambda: 0)

        def __init__(self, text=''):
            self.text = text

    def exec_command(cmd, **kw):
        cmds.append(cmd)
        return None, Out(QCOW2_HEAD_OD if cmd.startswith('od ') else ''), Out()

    ssh = types.SimpleNamespace(exec_command=exec_command, close=lambda: None)
    mgr = make_fake_manager(CID)
    mgr._ssh_connect.return_value = ssh
    mgr._get_node_ip.return_value = '10.0.0.5'
    monkeypatch.setitem(tpl.cluster_managers, CID, mgr)
    monkeypatch.setattr(tpl, '_update_dep', lambda dep_id, **kw: deps.append(kw))
    monkeypatch.setattr(tpl, '_read_capped', lambda f: f.text)
    monkeypatch.setattr(us, 'sanitize_outbound_url', lambda url, **kw: url)
    return types.SimpleNamespace(cmds=cmds, deps=deps, mgr=mgr)


def test_a_datastore_at_its_fill_limit_gets_no_vm_shell_and_no_import(node, monkeypatch):
    from pegaprox.core import ocfs2_fill
    asked = []
    monkeypatch.setattr(ocfs2_fill, 'refusal', lambda mgr, cid, targets, action='copy', adds=None:
                        asked.append((cid, list(targets))) or 'ocfsdata is at its fill limit')

    tpl._run_deploy('d1', CID, 'node1', 'debian-13', 'ocfsdata', 9101, 'tpl-debian-13')

    assert asked == [(CID, ['ocfsdata'])]
    assert not [c for c in node.cmds if c.startswith(('qm create', 'qm importdisk', 'qm set'))], node.cmds
    # the download goes again, and the deploy ends failed with the reason
    assert node.cmds[-1].startswith('rm -rf /tmp/pegaprox-ci-')
    last = node.deps[-1]
    assert last['status'] == 'failed' and 'fill limit' in last['error']


def test_a_datastore_with_room_is_deployed_onto_as_before(node, monkeypatch):
    from pegaprox.core import ocfs2_fill
    monkeypatch.setattr(ocfs2_fill, 'refusal', lambda *a, **kw: None)
    tpl._run_deploy('d2', CID, 'node1', 'debian-13', 'local-lvm', 9102, 'tpl-debian-13')
    assert [c.split()[1] for c in node.cmds if c.startswith('qm ')] == [
        'create', 'importdisk', 'set', 'template']
    assert node.deps[-1]['status'] == 'completed'


@contextlib.contextmanager
def _ctx(api, session, body):
    from flask import request as _rq
    with api.app.test_request_context('/', base_url='http://localhost', json=body,
                                      environ_base={'REMOTE_ADDR': '198.51.100.7'}):
        _rq.session = session
        yield


def _handler(name):
    fn = getattr(tpl, name)
    while hasattr(fn, '__wrapped__'):
        fn = fn.__wrapped__
    return fn


def test_an_accepted_deploy_is_audited_with_who_and_from_where(api, seed, monkeypatch):
    seed.user('root7', role='admin')
    mgr = make_fake_manager(CID)
    mgr.config = types.SimpleNamespace(name='lab')
    api.set_manager(CID, mgr)
    monkeypatch.setattr(tpl, '_lookup_template',
                        lambda tid: {'name': 'Debian 12', 'distro': 'debian', 'version': '12'})
    monkeypatch.setattr(tpl.threading, 'Thread', lambda **kw: type('T', (), {'start': lambda self: None})())
    from pegaprox.core import ocfs2_fill
    monkeypatch.setattr(ocfs2_fill, 'refusal', lambda *a, **kw: None)

    with _ctx(api, {'user': 'root7', 'role': 'admin'},
              {'template_id': 'debian-12', 'node': 'pve1', 'storage': 'local', 'vmid': 150}):
        resp = _handler('deploy')(CID)

    body = resp.get_json()
    assert body['status'] == 'queued'
    rows = seed.db.query("SELECT user, action, details, ip_address FROM audit_log "
                         "WHERE action = 'template.deploy'")
    assert len(rows) == 1, rows
    row = dict(rows[0])
    assert row['user'] == 'root7' and row['ip_address'] == '198.51.100.7'
    assert body['deployment_id'] in row['details'] and 'VMID 150' in row['details']


def test_a_refused_deploy_is_not_audited_as_one(api, seed, monkeypatch):
    seed.user('root7', role='admin')
    api.set_manager(CID, make_fake_manager(CID))
    monkeypatch.setattr(tpl, '_lookup_template', lambda tid: None)
    with _ctx(api, {'user': 'root7', 'role': 'admin'},
              {'template_id': 'nope', 'node': 'pve1', 'storage': 'local', 'vmid': 150}):
        resp = _handler('deploy')(CID)
    assert resp[1] == 400
    assert seed.db.query("SELECT 1 FROM audit_log WHERE action = 'template.deploy'") == []
