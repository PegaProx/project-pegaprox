"""An upload whose body came after its account lost the right to it goes to no cluster.

The upload route asks every question before it reads the body, so that nobody without
storage.upload has up to 100 GB spooled to this host's disk. The body comes whenever the
client sends it, though, and a large one has no clock. An upload parked with its body held
back went on to the node once the body came, after its account had been disabled, lowered
to a viewer or moved to a tenant without the cluster, and after its sessions had ended. With
the body spooled, the gate and the cluster's checks are asked again now, and only then does
anything go to the cluster. The upload relayed to another site of a federation is in
test_federation_relay.
"""
import io

import pytest
from werkzeug.datastructures import FileStorage, MultiDict
from werkzeug.test import encode_multipart

import pegaprox.utils.auth as authmod
from test_a_parked_request_does_not_outlive_its_session import _Arriving
from test_confined_storage_writes import CID, PERMS, _manager, _pve_was_asked


def _multipart():
    boundary, body = encode_multipart(MultiDict([
        ('content', 'iso'), ('node', 'pve1'),
        ('file', FileStorage(io.BytesIO(b'not really an iso'), 'ubuntu.iso'))]))
    return f'multipart/form-data; boundary={boundary}', body


def _parked_upload(client, storage, meanwhile):
    ctype, body = _multipart()
    stream = _Arriving(body, meanwhile)
    # the content type in the environ as well: the test client makes a boundary of its own
    r = client.post(f'/api/clusters/{CID}/datastores/{storage}/upload', content_type=ctype,
                    environ_overrides={'wsgi.input': stream, 'CONTENT_LENGTH': str(len(body)),
                                       'CONTENT_TYPE': ctype})
    return r, stream


@pytest.fixture
def ops(api, seed):
    seed.tenant('ops', [CID])
    seed.tenant('acme', ['cluster_2'])
    seed.user('op', role='user', tenant_id='ops', permissions=PERMS)
    return api.as_user({'username': 'op', 'role': 'user'})


def _change(seed, **row):
    def meanwhile():
        rec = seed.db.get_user('op')
        rec.update(row)
        seed.db.save_user('op', rec)
    return meanwhile


def _signed_out(client):
    return lambda: authmod.invalidate_session(client.session_id)


@pytest.mark.parametrize('cluster_type,storage', [('proxmox', 'local'), ('xcpng', 'iso-sr')])
@pytest.mark.parametrize('what,status', [
    ('disabled', 401), ('signed out', 401), ('lowered to a viewer', 403), ('moved to another tenant', 403)])
def test_an_upload_parked_while_its_account_lost_the_right_goes_nowhere(api, seed, ops, cluster_type,
                                                                       storage, what, status):
    m = _manager(api, cluster_type=cluster_type)
    meanwhile = {'disabled': _change(seed, enabled=False),
                 'signed out': _signed_out(ops),
                 'lowered to a viewer': _change(seed, role='viewer', permissions=[]),
                 'moved to another tenant': _change(seed, tenant_id='acme')}[what]

    r, stream = _parked_upload(ops, storage, meanwhile)

    assert stream.asked, 'the body was never read'
    assert r.status_code == status, r.data
    assert not _pve_was_asked(m), f'the upload of an account {what} went to the cluster'


@pytest.mark.parametrize('cluster_type,storage', [('proxmox', 'local'), ('xcpng', 'iso-sr')])
def test_an_upload_of_an_account_that_keeps_its_right_goes_on(api, seed, ops, cluster_type, storage):
    """Counterproof: nothing happened while the body came, and the fake cluster is asked
    (it answers 500, past every gate)."""
    m = _manager(api, cluster_type=cluster_type)

    r, stream = _parked_upload(ops, storage, None)

    assert stream.asked and r.status_code == 500, r.data
    assert _pve_was_asked(m)


def test_the_upload_route_reads_no_body_for_a_caller_it_refuses(api, seed):
    """The second look at the caller comes after the body; the first one still comes before
    it: a viewer's upload is refused with its body unread."""
    _manager(api)
    seed.user('vic', role='viewer')
    r, stream = _parked_upload(api.as_user({'username': 'vic', 'role': 'viewer'}), 'local', None)
    assert r.status_code == 403, r.data
    assert not stream.asked
