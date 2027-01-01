"""The "start after creation" box of the create dialogs reaches PVE, and it is not a way
around vm.start for someone who may only create."""
from unittest.mock import MagicMock

import pytest

from pegaprox.core.manager import PegaProxManager

CID = 'cluster_1'


class _Manager(PegaProxManager):
    host, api_port, is_connected = 'pve', 8006, True


def _manager():
    m = _Manager.__new__(_Manager)
    m.id, m.api_timeout = CID, 5
    m.logger = MagicMock()
    m.config = MagicMock()
    m.posted = []
    def post(url, **kw):
        m.posted.append((url, kw.get('data') or {}))
        return MagicMock(status_code=200, json=lambda: {'data': 'UPID:x'})
    m._api_post = post
    # what a create reads first (the node's storages, package versions, HA groups) is not there
    m._api_get = lambda url, **kw: MagicMock(status_code=404, text='', json=lambda: {'data': None})
    return m


VM = {'vmid': 100, 'name': 'a', 'cores': 1, 'sockets': 1, 'memory': 512}
CT = {'vmid': 100, 'hostname': 'a', 'template': 'local:vztmpl/x.tar.zst', 'cores': 1, 'memory': 512,
      'password': 'pw-for-a-test', 'storage': 'local', 'disk_size': '4'}


@pytest.mark.parametrize('kind, config, create', [('qemu', VM, 'create_vm'), ('lxc', CT, 'create_container')])
@pytest.mark.parametrize('start, sent', [(True, '1'), (False, None), (None, None)])
def test_the_box_reaches_the_create_call(kind, config, create, start, sent):
    m = _manager()
    body = dict(config)
    if start is not None:
        body['start'] = start
    assert getattr(m, create)('n1', body)['success'] is True
    url, data = m.posted[0]
    assert url.endswith(f'/nodes/n1/{kind}')
    assert data.get('start') == sent


@pytest.mark.parametrize('kind, create', [('qemu', 'create_vm'), ('lxc', 'create_container')])
class TestRoute:
    def _fake(self, api, create):
        fake = api.make_fake_manager(CID, **{create: {'success': True, 'vmid': 100}})
        fake.is_connected = True
        api.set_manager(CID, fake)
        return getattr(fake, create)

    def _post(self, client, kind, body):
        # a container is refused without a root password or key, or a template, whatever else
        # it asks for
        if kind == 'lxc':
            body = dict(body, password='pw-for-a-test', template=CT['template'])
        return client.post(f'/api/clusters/{CID}/nodes/n1/{kind}', json=body)

    def test_create_without_start_permission_may_not_ask_for_a_start(self, api, seed, kind, create):
        called = self._fake(api, create)
        user = seed.user('creator', role='viewer', permissions=['vm.create'])
        client = api.as_user(user)
        r = self._post(client, kind, {'vmid': 100, 'start': True})
        assert r.status_code == 403
        assert r.get_json()['required'] == 'vm.start'
        called.assert_not_called()

    def test_the_same_user_still_creates_without_the_box(self, api, seed, kind, create):
        called = self._fake(api, create)
        user = seed.user('creator', role='viewer', permissions=['vm.create'])
        r = self._post(api.as_user(user), kind, {'vmid': 100, 'start': False})
        assert r.status_code == 200
        called.assert_called_once()

    def test_with_both_permissions_the_start_goes_through(self, api, seed, kind, create):
        called = self._fake(api, create)
        user = seed.user('both', role='viewer', permissions=['vm.create', 'vm.start'])
        r = self._post(api.as_user(user), kind, {'vmid': 100, 'start': True})
        assert r.status_code == 200
        assert called.call_args[0][1]['start'] is True

    def test_a_user_without_create_gets_the_create_refusal(self, api, seed, kind, create):
        called = self._fake(api, create)
        user = seed.user('starter', role='viewer', permissions=['vm.start'])
        r = self._post(api.as_user(user), kind, {'vmid': 100, 'start': True})
        assert r.status_code == 403
        called.assert_not_called()


class TestXcpng:
    """XCP-ng starts a guest under xapi.vm.power, so that is what the box asks for there."""

    def _fake(self, api):
        fake = api.make_fake_manager(CID, cluster_type='xcpng', create_vm={'success': True, 'vmid': 'u-1'})
        fake.is_connected = True
        api.set_manager(CID, fake)
        return fake.create_vm

    def test_xapi_vm_power_is_enough_without_vm_start(self, api, seed):
        called = self._fake(api)
        user = seed.user('xo', role='viewer', permissions=['vm.create', 'xapi.vm.create', 'xapi.vm.power'])
        r = api.as_user(user).post(f'/api/clusters/{CID}/nodes/n1/qemu', json={'name': 'a', 'start': True})
        assert r.status_code == 200, r.get_data(as_text=True)
        called.assert_called_once()

    def test_vm_start_is_not_what_starts_a_guest_there(self, api, seed):
        called = self._fake(api)
        user = seed.user('xo', role='viewer', permissions=['vm.create', 'xapi.vm.create', 'vm.start'])
        r = api.as_user(user).post(f'/api/clusters/{CID}/nodes/n1/qemu', json={'name': 'a', 'start': True})
        assert r.status_code == 403
        assert r.get_json()['required'] == 'xapi.vm.power'
        called.assert_not_called()

    def test_creating_without_the_box_needs_no_power_permission(self, api, seed):
        called = self._fake(api)
        user = seed.user('xo', role='viewer', permissions=['vm.create', 'xapi.vm.create'])
        r = api.as_user(user).post(f'/api/clusters/{CID}/nodes/n1/qemu', json={'name': 'a', 'start': False})
        assert r.status_code == 200, r.get_data(as_text=True)
        called.assert_called_once()

    def test_a_body_that_is_no_object_is_refused_as_one(self, api, seed):
        called = self._fake(api)
        user = seed.user('xo', role='viewer', permissions=['vm.create', 'xapi.vm.create'])
        r = api.as_user(user).post(f'/api/clusters/{CID}/nodes/n1/qemu', json=['start'])
        assert r.status_code == 400 and 'JSON object' in r.get_json()['error'], r.get_data(as_text=True)
        called.assert_not_called()


class TestRestore:
    """A restore sends PVE the start parameter of a create, so it asks the power route's
    question as well, of the guest that will run."""

    VOLID = 'local:backup/vzdump-qemu-100-2026_10_01-00_00_00.vma.zst'

    def _fake(self, api):
        fake = api.make_fake_manager(CID)
        fake.is_connected = True
        fake.host, fake.api_port = '192.0.2.10', 8006
        post = fake._create_session.return_value.post
        post.return_value.status_code = 200
        post.return_value.json.return_value = {'data': 'UPID:n1:restore'}
        api.set_manager(CID, fake)
        return post

    def _restore(self, client, **body):
        return client.post(f'/api/clusters/{CID}/vms/n1/qemu/100/backups/restore',
                           json={'volid': self.VOLID, **body})

    @pytest.mark.parametrize('target', [100, 555])
    @pytest.mark.parametrize('start', [True, 'yes', 1])
    def test_a_restore_without_vm_start_may_not_ask_for_a_start(self, api, seed, target, start):
        post = self._fake(api)
        user = seed.user('restorer', role='viewer', permissions=['backup.restore', 'vm.backup'])
        r = self._restore(api.as_user(user), target_vmid=target, start=start)
        assert r.status_code == 403, r.get_data(as_text=True)
        assert r.get_json()['required'] == 'vm.start'
        post.assert_not_called()

    def test_a_grant_without_vm_start_starts_nothing_either(self, api, seed):
        # the role has vm.start, the row the guest is reached by does not
        post = self._fake(api)
        seed.tenant('t', [])
        user = seed.user('portal', role='user', tenant_id='t')
        seed.vm_acl(CID, 100, ['portal'], inherit_role=False, permissions=['vm.view', 'vm.backup'])
        client = api.as_user(user)
        assert client.post(f'/api/clusters/{CID}/vms/n1/qemu/100/start').status_code == 403
        r = self._restore(client, start=True)
        assert r.status_code == 403 and r.get_json()['required'] == 'vm.start', r.get_data(as_text=True)
        post.assert_not_called()

    @pytest.mark.parametrize('start', [None, False, 'false', 0])
    def test_the_same_user_still_restores_without_a_start(self, api, seed, start):
        post = self._fake(api)
        user = seed.user('restorer', role='viewer', permissions=['backup.restore', 'vm.backup'])
        r = self._restore(api.as_user(user), **({} if start is None else {'start': start}))
        assert r.status_code == 200, r.get_data(as_text=True)
        assert 'start' not in post.call_args[1]['data']

    def test_with_vm_start_the_restored_guest_is_started(self, api, seed):
        post = self._fake(api)
        user = seed.user('both', role='viewer', permissions=['backup.restore', 'vm.backup', 'vm.start'])
        r = self._restore(api.as_user(user), start=True)
        assert r.status_code == 200, r.get_data(as_text=True)
        assert post.call_args[1]['data']['start'] == 1
