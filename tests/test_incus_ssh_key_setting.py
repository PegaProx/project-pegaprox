"""The SSH key of an Incus cluster can be edited (D1 of the phase 3 plan): the node jobs of a
member (core/incus_ssh.py) log in with it. The add and the re-configure kept it already
(api/clusters.py _incus_config), the edit (PUT /api/clusters/<id>, PATCH .../config)
dropped it. Now the edit sets a private key, keeps the stored one for an empty field (the
dialog cannot read it back) and takes it away with ssh_key_remove: true.

The key never comes back: not in the answer of the edit, the export, the cluster list, the
audit line nor the log, and its column is encrypted.

MK Dec 2026 (#542)
"""
import logging

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

import pegaprox.globals as ppglobals
from _incus_env import stop_incus_managers
from _incus_fake import IncusFake
from test_ha_api import _admin


def _key():
    return ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()).decode()


@pytest.fixture
def fake():
    f = IncusFake().start()
    yield f
    f.stop()


@pytest.fixture
def cluster(api, seed, fake):
    admin = _admin(api, seed)
    r = admin.post('/api/clusters', json={'cluster_type': 'incus', 'name': 'lab', 'host': fake.host,
                                          'api_port': fake.port, 'trust_token': fake.issue_token('pegaprox-lab')})
    assert r.status_code == 201, r.data
    cid = r.get_json()['id']
    yield api, admin, cid, ppglobals.cluster_managers[cid]
    stop_incus_managers(ppglobals.cluster_managers)


def _body_of(fragment):
    # the base64 part of the key, which no answer may carry in any spelling
    return ''.join(fragment.strip().splitlines()[1:-1])[:40]


def test_an_edit_sets_the_key_and_nothing_hands_it_out(cluster, seed, db, caplog):
    api, admin, cid, mgr = cluster
    key = _key()
    secret = _body_of(key)
    caplog.set_level(logging.DEBUG)
    r = admin.put(f'/api/clusters/{cid}', json={'ssh_key': key, 'ssh_user': 'debian'})
    assert r.status_code == 200, r.data
    assert r.get_json()['updated_fields'] == ['ssh_key', 'ssh_user']
    assert mgr.config.ssh_key == key and mgr.config.ssh_user == 'debian'
    # stored, encrypted: the row reads back the key, the column does not hold it
    assert db.get_cluster(cid)['ssh_key'] == key
    raw = db.conn.execute('SELECT ssh_key_encrypted FROM clusters WHERE id = ?', (cid,)).fetchone()[0]
    assert raw and secret not in raw and 'PRIVATE KEY' not in raw
    out = []
    for url in (f'/api/clusters/{cid}/config/export', '/api/clusters', f'/api/clusters/{cid}'):
        got = admin.get(url)
        if got.status_code == 200:
            out.append(got.get_data(as_text=True))
    assert out and all(secret not in t and 'PRIVATE KEY' not in t for t in out)
    assert admin.get(f'/api/clusters/{cid}/config/export').get_json()['has_ssh_key'] is True
    details = [row[0] for row in db.conn.execute(
        "SELECT details FROM audit_log WHERE action = 'cluster.config_changed'").fetchall()]
    assert details and all(secret not in d for d in details) and 'ssh_key' in details[-1]
    assert secret not in caplog.text and secret not in r.get_data(as_text=True)


def test_an_empty_field_keeps_it_and_a_remove_takes_it_away(cluster, db):
    api, admin, cid, mgr = cluster
    key, other = _key(), _key()
    assert admin.patch(f'/api/clusters/{cid}/config', json={'ssh_key': key}).status_code == 200
    r = admin.put(f'/api/clusters/{cid}', json={'name': 'lab2', 'ssh_key': '   '})
    assert r.status_code == 200 and r.get_json()['updated_fields'] == ['name']
    assert mgr.config.ssh_key == key
    assert admin.put(f'/api/clusters/{cid}', json={'ssh_key': other}).status_code == 200
    assert mgr.config.ssh_key == other and db.get_cluster(cid)['ssh_key'] == other
    r = admin.put(f'/api/clusters/{cid}', json={'ssh_key': key, 'ssh_key_remove': True})
    assert r.status_code == 400 and mgr.config.ssh_key == other
    r = admin.patch(f'/api/clusters/{cid}/config', json={'ssh_key_remove': True})
    assert r.status_code == 200 and r.get_json()['updated_fields'] == ['ssh_key']
    assert mgr.config.ssh_key == '' and not db.get_cluster(cid).get('ssh_key')
    assert admin.get(f'/api/clusters/{cid}/config/export').get_json()['has_ssh_key'] is False


def test_an_edit_that_is_not_stored_changes_nothing(cluster, db, monkeypatch):
    """save_config logs a row it cannot write and goes on: the edit asks for the row itself, and
    one that is not stored is a 500 with the key and the rest as before (after a restart the old
    ones would be back)."""
    from pegaprox.core.db import get_db
    api, admin, cid, mgr = cluster
    key = _key()
    assert admin.patch(f'/api/clusters/{cid}/config', json={'ssh_key': key}).status_code == 200

    def broken(*a, **k):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(get_db(), 'save_cluster', broken)
    for send, url in ((admin.patch, f'/api/clusters/{cid}/config'), (admin.put, f'/api/clusters/{cid}')):
        r = send(url, json={'ssh_key_remove': True, 'ssh_user': 'debian'})
        assert r.status_code == 500, r.data
        assert mgr.config.ssh_key == key and getattr(mgr.config, 'ssh_user', None) != 'debian'
    monkeypatch.undo()
    assert db.get_cluster(cid)['ssh_key'] == key


def test_two_edits_at_once_keep_the_one_that_was_stored(cluster, db, monkeypatch):
    """An edit whose row is not stored puts back what it found. One that ran beside it would have
    written its fields as well and lost its own change to that put-back: one edit at a time."""
    import threading
    import gevent
    from pegaprox.core.db import get_db
    api, admin, cid, mgr = cluster
    store = get_db()
    real = store.save_cluster
    inside, go = threading.Event(), threading.Event()

    def save(cluster_id, data):
        if data.get('ssh_user') == 'first':
            inside.set()
            go.wait(10)
            raise RuntimeError('database is locked')
        return real(cluster_id, data)
    monkeypatch.setattr(store, 'save_cluster', save)
    out = {}
    first = threading.Thread(target=lambda: out.setdefault('a', admin.patch(f'/api/clusters/{cid}/config',
                                                                            json={'ssh_user': 'first'})))
    first.start()
    assert inside.wait(10)
    second = threading.Thread(target=lambda: out.setdefault('b', admin.patch(f'/api/clusters/{cid}/config',
                                                                             json={'ssh_port': 2222})))
    second.start()
    gevent.sleep(0.5)
    go.set()
    first.join(10)
    second.join(10)
    assert (out['a'].status_code, out['b'].status_code) == (500, 200), (out['a'].data, out['b'].data)
    assert mgr.config.ssh_port == 2222 and getattr(mgr.config, 'ssh_user', None) != 'first'
    monkeypatch.undo()
    row = db.get_cluster(cid)
    assert row['ssh_port'] == 2222 and row.get('ssh_user') != 'first', row


@pytest.mark.parametrize('bad', [
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPublicKeyPastedByMistake user@host',
    ['-----BEGIN OPENSSH PRIVATE KEY-----'],
    '-----BEGIN OPENSSH PRIVATE KEY-----\n' + 'A' * (17 * 1024) + '\n-----END OPENSSH PRIVATE KEY-----\n',
    42,
])
def test_what_is_no_private_key_is_refused_and_not_said_back(cluster, bad):
    api, admin, cid, mgr = cluster
    before = getattr(mgr.config, 'ssh_key', '')
    r = admin.put(f'/api/clusters/{cid}', json={'ssh_key': bad, 'name': 'renamed'})
    assert r.status_code == 400, r.data
    assert 'PublicKeyPastedByMistake' not in r.get_data(as_text=True)
    assert mgr.config.ssh_key == before and mgr.config.name == 'lab'
    r = admin.put(f'/api/clusters/{cid}', json={'ssh_key_remove': 'yes'})
    assert r.status_code == 400


def test_only_who_may_configure_the_cluster_sets_it(cluster, seed):
    api, admin, cid, mgr = cluster
    plain = api.as_user(seed.user('plain', role='user'))
    r = plain.put(f'/api/clusters/{cid}', json={'ssh_key': _key()})
    assert r.status_code == 403 and not getattr(mgr.config, 'ssh_key', '')
