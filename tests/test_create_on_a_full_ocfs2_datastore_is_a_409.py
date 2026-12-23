"""A create onto an OCFS2 datastore at its fill limit is a 409 with its code.

Clone, add disk, a config change, move disk and snapshot answer the fill lock with 409 and
OCFS2_FILL_LOCKED; the VM and container create (and their previews) answered the same refusal
with a 400, so a client could not tell it from a value it had sent wrong. Every other refusal
of the manager stays a 400.
"""
import pytest

from test_start_after_create import VM, CT, CID

SAID = ('ocfsdata is 90.2 % full counting the local alloc windows of its nodes (limit 90 %): PegaProx puts '
        'no new disk, clone, copy, restore, import or snapshot on it.')


@pytest.mark.parametrize('kind, method, body', [('qemu', 'create_vm', VM), ('lxc', 'create_container', CT)])
@pytest.mark.parametrize('suffix', ['', '/preview'], ids=['create', 'preview'])
def test_a_full_datastore_is_a_409(api, seed, kind, method, body, suffix):
    m = api.make_fake_manager(CID)
    m.is_connected = True
    api.set_manager(CID, m)
    admin = api.as_user(seed.user('root', role='admin'))
    getattr(m, method).return_value = {'success': False, 'error': SAID, 'code': 'OCFS2_FILL_LOCKED'}
    r = admin.post(f'/api/clusters/{CID}/nodes/n1/{kind}{suffix}', json=dict(body))
    assert r.status_code == 409, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'OCFS2_FILL_LOCKED' and r.get_json()['error'] == SAID
    getattr(m, method).return_value = {'success': False, 'error': 'Proxmox VE said no'}
    assert admin.post(f'/api/clusters/{CID}/nodes/n1/{kind}{suffix}', json=dict(body)).status_code == 400
