"""The ISO upload of an Incus cluster (core/incus_storage.py upload_to_storage, the Incus arm of
the upload route): streamed with its length and never read into memory, capped, twice its size
free on the pool, one upload per cluster at a time; a body that breaks off leaves no volume and
is never sent again, a lost answer after the whole body is the upload done.

On the lab fake, which streams the body through a hash and keeps none of it here. MK Dec 2026
(#542)
"""
import hashlib
import io
import json
import os

import gevent
import pytest

from _incus_env import wait_for
from _incus_infra_env import (ADMIN, CID, CONFINED, USER, _no_claims_left, app_lab, lab, listed,  # noqa: F401
                              mgr, writes)
from pegaprox.core import incus_storage

MIB = 1 << 20
IMPORT = '/1.0/storage-pools/local/volumes/custom'


def _rss():
    with open('/proc/self/status') as f:
        for line in f:
            if line.startswith('VmRSS:'):
                return int(line.split()[1]) * 1024
    raise AssertionError('no VmRSS')


class _Source:
    """A file of `size` bytes of 0x5a that is made as it is read, as a spooled upload is read
    from disk: one piece at a time, each a new object as a file read gives it (a slice of one
    piece kept here would be that same object every time, and a reader that keeps them all would
    hold no more memory than one). peak: the highest RSS seen right after a read."""

    def __init__(self, size, on_read=None):
        self.left = size
        self.peak = 0
        self.reads = 0
        self.on_read = on_read

    def read(self, n=-1):
        if self.on_read:
            self.on_read(self)
        if self.left <= 0:
            return b''
        k = self.left if n is None or n < 0 else min(n, self.left)
        self.left -= k
        self.reads += 1
        out = b'\x5a' * k
        self.peak = max(self.peak, _rss())
        return out


def _volume(lab, name):
    return next((v for (p, _pr, n, _l), v in lab.volumes.items() if p == 'local' and n == name), None)


# -- the stream ---------------------------------------------------------------------------

def test_the_iso_streams_whole_and_lands_as_a_volume(mgr, lab):
    data = os.urandom(3 * MIB + 17)
    lab.clear_calls()
    r = mgr.upload_to_storage('incus-2', 'local', 'alpine-virt-3.22.iso', io.BytesIO(data), 'iso', length=len(data),
                              caller=ADMIN)
    assert r['success'], r
    assert r['data'] == {'volid': 'local/alpine-virt-3.22.iso', 'iso': 'local/alpine-virt-3.22.iso',
                         'name': 'alpine-virt-3.22.iso', 'storage': 'local', 'node': 'incus-2', 'size': len(data)}
    [up] = lab.uploads
    assert (up['content_length'], up['bytes'], up['complete'], up['cut']) == (len(data), len(data), True, False)
    assert up['sha256'] == hashlib.sha256(data).hexdigest()
    [post] = [c for c in lab.calls if c.method == 'POST']
    assert post.path == IMPORT and post.query.get('target') == 'incus-2'
    assert post.headers.get('X-Incus-type') == 'iso' and post.headers.get('X-Incus-name') == 'alpine-virt-3.22.iso'
    assert post.headers.get('Content-Type') == 'application/octet-stream'
    vol = _volume(lab, 'alpine-virt-3.22.iso')
    # the volume is on the member of ?target, where Incus forwards the import (storage_volumes.go
    # storagePoolVolumesPost); the fake places an import on the member it answers as
    assert vol['content_type'] == 'iso' and vol['config']['size'] == str(len(data))
    assert not incus_storage.iso_upload_busy(CID)


def test_without_a_node_a_pool_of_each_member_gets_it_on_the_member_we_talk_to(mgr, lab):
    assert mgr.upload_to_storage(None, 'local', 'a.iso', io.BytesIO(b'x' * 1000), 'iso', length=1000,
                                 caller=USER)['success']
    assert _volume(lab, 'a.iso')['location'] == 'incus-1'


def test_a_large_upload_is_never_held_in_memory(mgr, lab):
    lab.upload_keep = 0
    size = 256 * MIB
    src = _Source(size)
    base = _rss()
    # the RSS the whole way through the upload, the end too, not only right after each read
    seen = []

    def watch():
        while True:
            seen.append(_rss())
            gevent.sleep(0.01)
    watcher = gevent.spawn(watch)
    try:
        r = mgr.upload_to_storage('incus-1', 'local', 'big.iso', src, 'iso', length=size, caller=ADMIN)
    finally:
        watcher.kill()
    seen.append(_rss())
    assert r['success'], r
    assert lab.uploads[-1]['bytes'] == size and lab.uploads[-1]['complete']
    # read in pieces of 1 MiB; what is held at a time is a few of them, not the file
    assert src.reads >= size // MIB
    peak = max([src.peak] + seen)
    assert peak - base < 96 * MIB, (peak - base) // MIB


def test_a_cut_upload_leaves_no_volume_and_is_not_sent_again(mgr, lab):
    lab.cut_upload_after(1 * MIB)
    data = b'y' * (4 * MIB)
    r = mgr.upload_to_storage('incus-1', 'local', 'cut.iso', io.BytesIO(data), 'iso', length=len(data), caller=ADMIN)
    assert r['success'] is False and r['http_status'] == 503 and 'no volume was made' in r['error']
    assert _volume(lab, 'cut.iso') is None
    assert len(lab.uploads) == 1 and lab.uploads[0]['cut'] is True and lab.uploads[0]['complete'] is False
    assert not incus_storage.iso_upload_busy(CID)


def test_a_stream_that_ends_short_is_cut_and_leaves_no_volume(mgr, lab):
    r = mgr.upload_to_storage('incus-1', 'local', 'short.iso', io.BytesIO(b'z' * MIB), 'iso', length=4 * MIB,
                              caller=ADMIN)
    assert r['success'] is False and r['code'] == 'INCUS_UPLOAD_SHORT'
    # the client resets the connection: the fake may see part of the body or none of it, never all
    gevent.sleep(0.5)
    lab.settle()
    assert not any(u['complete'] for u in lab.uploads)
    assert all(u['bytes'] <= MIB for u in lab.uploads)
    assert _volume(lab, 'short.iso') is None


def test_a_lost_answer_after_the_whole_body_is_the_upload_done(mgr, lab):
    lab.fail(IMPORT, kind='lost', method='POST', exact=True)
    data = b'w' * (2 * MIB)
    r = mgr.upload_to_storage('incus-1', 'local', 'lost.iso', io.BytesIO(data), 'iso', length=len(data), caller=ADMIN)
    assert r['success'], r
    assert 'answer of Incus was lost' in r['message']
    assert len(lab.uploads) == 1 and lab.uploads[0]['complete']
    if r.get('task'):
        assert wait_for(lambda: not mgr.task_running(r['task']))
    assert wait_for(lambda: (lab.settle(), _volume(lab, 'lost.iso'))[1] is not None)


def test_a_slow_import_is_followed_as_a_task(mgr, lab, monkeypatch):
    monkeypatch.setattr(incus_storage, 'ISO_WAIT', 0.3)
    lab.plan_operation(hold=True)
    r = mgr.upload_to_storage('incus-1', 'local', 'slow.iso', io.BytesIO(b'v' * 4096), 'iso', length=4096,
                              caller=ADMIN)
    assert r['success'] and r['task'] and 'being written' in r['message'], r
    assert mgr.task_running(r['task'])
    lab.finish_operation(r['task'])
    assert wait_for(lambda: not mgr.task_running(r['task']))
    assert _volume(lab, 'slow.iso') is not None


# -- refused before anything is sent ------------------------------------------------------

def test_an_iso_past_the_cap_sends_nothing(mgr, lab, monkeypatch):
    monkeypatch.setenv('PEGAPROX_INCUS_ISO_MAX_GB', '0.001')
    lab.clear_calls()
    r = mgr.upload_to_storage('incus-1', 'local', 'x.iso', _Source(2 * MIB), 'iso', length=2 * MIB, caller=ADMIN)
    assert (r['http_status'], r['code']) == (413, 'INCUS_ISO_TOO_LARGE')
    assert lab.calls == [] and lab.uploads == []
    monkeypatch.setenv('PEGAPROX_INCUS_ISO_MAX_GB', '500')
    assert incus_storage.iso_max_bytes() == 100 << 30
    monkeypatch.delenv('PEGAPROX_INCUS_ISO_MAX_GB')
    assert incus_storage.iso_max_bytes() == 8 << 30


def test_twice_the_size_has_to_be_free(mgr, lab):
    lab.members['incus-1']['_pools'] = {'local': (0, 5 * MIB)}
    r = mgr.upload_to_storage('incus-1', 'local', 'x.iso', _Source(3 * MIB), 'iso', length=3 * MIB, caller=ADMIN)
    assert (r['http_status'], r['code']) == (507, 'INCUS_NO_SPACE') and 'needs 6 MiB' in r['error']
    assert lab.uploads == []
    assert mgr.upload_to_storage('incus-1', 'local', 'y.iso', _Source(2 * MIB), 'iso', length=2 * MIB,
                                 caller=ADMIN)['success']


def test_a_free_space_nobody_read_sends_nothing(mgr, lab):
    lab.fail('/1.0/storage-pools/local/resources', status=500, message='statfs failed')
    r = mgr.upload_to_storage('incus-1', 'local', 'x.iso', _Source(MIB), 'iso', length=MIB, caller=ADMIN)
    assert r['success'] is False and 'statfs failed' in r['error'] and lab.uploads == []



def test_a_free_space_incus_did_not_say_sends_nothing(mgr, lab):
    body = json.dumps({'type': 'sync', 'status': 'Success', 'status_code': 200, 'metadata': {'inodes': {}}}).encode()
    lab.fail('/1.0/storage-pools/local/resources', kind='raw', raw=(200, {'Content-Type': 'application/json'}, body))
    r = mgr.upload_to_storage('incus-1', 'local', 'x.iso', _Source(MIB), 'iso', length=MIB, caller=ADMIN)
    assert (r['success'], r['http_status']) == (False, 503) and 'could not be read' in r['error']
    assert lab.uploads == []

def test_one_upload_per_cluster_at_a_time(mgr, lab):
    second = []

    def meanwhile(src):
        if not second:
            assert incus_storage.iso_upload_busy(CID)
            second.append(mgr.upload_to_storage('incus-2', 'local', 'two.iso', io.BytesIO(b'a'), 'iso', length=1,
                                                caller=ADMIN))
    r = mgr.upload_to_storage('incus-1', 'local', 'one.iso', _Source(3 * MIB, on_read=meanwhile), 'iso',
                              length=3 * MIB, caller=ADMIN)
    assert r['success'], r
    assert (second[0]['http_status'], second[0]['code']) == (409, 'INCUS_UPLOAD_RUNNING')
    assert [u['name'] for u in lab.uploads] == ['one.iso']
    assert not incus_storage.iso_upload_busy(CID)


def test_a_name_in_use_is_refused(mgr, lab):
    lab.add_volume('local', 'a.iso', location='incus-1', content_type='iso')
    r = mgr.upload_to_storage('incus-1', 'local', 'a.iso', _Source(MIB), 'iso', length=MIB, caller=ADMIN)
    assert (r['http_status'], r['code']) == (409, 'INCUS_VOLUME_EXISTS') and lab.uploads == []


@pytest.mark.parametrize('kw,status', [
    ({'caller': None}, 403), ({'caller': CONFINED}, 403), ({'length': None}, 411), ({'length': 0}, 411),
    ({'length': True}, 411), ({'content_type': 'vztmpl'}, 400), ({'filename': '...'}, 400),
    ({'storage': 'nope'}, 404), ({'node': 'incus-9'}, 404),
])
def test_what_an_upload_does_not_take_sends_nothing(mgr, lab, kw, status):
    args = dict(node='incus-1', storage='local', filename='x.iso', file_stream=_Source(MIB), content_type='iso',
                length=MIB, caller=ADMIN)
    args.update(kw)
    lab.clear_calls()
    r = mgr.upload_to_storage(**args)
    assert r['success'] is False and r['http_status'] == status, r
    assert writes(lab) == [] and lab.uploads == []
    if kw.get('caller', ADMIN) is not ADMIN:
        assert lab.calls == []


def test_an_offline_member_takes_no_upload(mgr, lab):
    lab.set_member('incus-3', status='Offline')
    assert mgr.refresh_cache(force=True)
    r = mgr.upload_to_storage('incus-3', 'local', 'x.iso', _Source(MIB), 'iso', length=MIB, caller=ADMIN)
    assert r['http_status'] == 503 and lab.uploads == []


def test_volume_names_of_files():
    assert incus_storage.iso_volume_name('alpine-virt-3.22.0-x86_64.iso') == 'alpine-virt-3.22.0-x86_64.iso'
    assert incus_storage.iso_volume_name('My Disk (1).iso') == 'My-Disk--1-.iso'
    assert incus_storage.iso_volume_name('../../etc/passwd.iso') == 'passwd.iso'
    assert incus_storage.iso_volume_name('ä' * 70 + '.iso') is not None
    assert incus_storage.iso_volume_name('...') is None


# -- through the route --------------------------------------------------------------------

def _post_iso(client, data, node='incus-1', name='alpine.iso'):
    return client.post(f'/api/clusters/{CID}/datastores/local/upload',
                       data={'file': (io.BytesIO(data), name), 'node': node, 'content': 'iso'},
                       content_type='multipart/form-data')


def test_the_upload_route_streams_the_iso_and_audits_it(app_lab, seed, db):
    from test_ha_api import _admin
    api, _m, lab = app_lab
    data = os.urandom(MIB + 3)
    r = _post_iso(_admin(api, seed), data)
    assert r.status_code == 200, r.get_json()
    assert lab.uploads[-1]['sha256'] == hashlib.sha256(data).hexdigest()
    assert _volume(lab, 'alpine.iso')['content_type'] == 'iso'
    rows = db.get_audit_log(limit=20, action='storage.upload')
    assert rows and 'alpine.iso' in rows[0]['details']


def test_the_route_refuses_past_the_cap_before_it_reads_the_body(app_lab, seed, monkeypatch):
    from werkzeug import formparser
    from test_ha_api import _admin
    api, _m, lab = app_lab
    admin = _admin(api, seed)
    parsed = []
    real = formparser.MultiPartParser.parse
    monkeypatch.setattr(formparser.MultiPartParser, 'parse', lambda self, *a, **kw: (parsed.append(1),
                                                                                     real(self, *a, **kw))[1])
    monkeypatch.setenv('PEGAPROX_INCUS_ISO_MAX_GB', '0.001')
    r = _post_iso(admin, b'q' * (3 * MIB))
    assert r.status_code == 413 and r.get_json()['code'] == 'INCUS_ISO_TOO_LARGE'
    assert parsed == [] and lab.uploads == []
    # one upload per cluster, asked before the body is read too
    monkeypatch.delenv('PEGAPROX_INCUS_ISO_MAX_GB')
    assert incus_storage.claim(CID, 'iso')
    r = _post_iso(admin, b'q' * 1000)
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_UPLOAD_RUNNING'
    assert parsed == [] and lab.uploads == []
    incus_storage.release(CID, 'iso')
    assert _post_iso(admin, b'q' * 1000).status_code == 200
    assert parsed == [1]


def test_the_route_refuses_a_confined_caller_before_anything(app_lab, seed):
    api, m, lab = app_lab
    seed.user('carol', role='user', permissions=['storage.upload'])
    seed.vm_acl(CID, m._cache['guest_keys'][('default', 'vm1')], ['carol'])
    carol = api.as_user(seed.db.get_user('carol') | {'username': 'carol'})
    lab.clear_calls()
    r = _post_iso(carol, b'q' * 1000)
    assert r.status_code == 403
    assert writes(lab) == [] and lab.uploads == []

