"""The pull of a catalogue image into an Incus cluster (IncusCatalogMixin.pull_image).

The pull goes through the Incus server: POST /1.0/images with a source of type image, mode
pull, protocol simplestreams and the URL of a configured remote, auto_update off, followed as
a task (type download). One pull per alias and type at a time, claimed before the request goes
out; a POST that got no answer keeps the alias for PULL_LOST_HOLD. Fail closed: no caller, a
portal caller or one confined to part of the cluster sends nothing.

The fake of tests/_incus_fake.py takes POST /1.0/images here (_ImagesFake), as upstream
cmd/incusd/images.go imagesPost does for a JSON body. MK Dec 2026 (#542)
"""
import hashlib
import json

import gevent
import pytest

from _incus_env import manager_from_db, store, trusted_identity, wait_for
from _incus_fake import IncusFake, _Reply, _async, _sync
from pegaprox.core import incus_catalog as cat
from pegaprox.core.incus_policy import Caller

CID = 'inc0pull'
ADMIN = Caller('admin', 'admin', CID)
URL = 'https://images.linuxcontainers.org'


class _ImagesFake(IncusFake):
    """POST /1.0/images of a JSON body, as imagesPost answers it: 202 "Downloading image",
    which ends with {fingerprint, size} in its metadata."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.pulls = []

    def _route(self, call):
        if call.raw_path == '/1.0/images' or call.raw_path.startswith('/1.0/images/'):
            caller = self._need_trust(call)
            if call.method != 'POST' or call.raw_path != '/1.0/images':
                raise _Reply(404, 'not found')
            return self._image_post(call, caller)
        return super()._route(call)

    def _image_post(self, call, caller):
        project = self._project(call, caller)
        if call.headers.get('Content-Type') != 'application/json':
            raise _Reply(400, 'Not a JSON body')
        body = call.json if isinstance(call.json, dict) else {}
        src = body.get('source')
        if not isinstance(src, dict):
            raise _Reply(400, 'Missing image source')
        if src.get('type') not in ('container', 'instance', 'virtual-machine', 'snapshot', 'image', 'url'):
            raise _Reply(500, 'Invalid images JSON')
        with self.lock:
            self.pulls.append({'body': body, 'project': project})
        fp = hashlib.sha256(json.dumps(src, sort_keys=True).encode()).hexdigest()
        op = self._new_op(project, 'Downloading image', {}, self.server_name, None)

        def done():
            if not (src.get('alias') or src.get('fingerprint')):
                raise Exception('must specify one of alias or fingerprint for init from image')
            op.metadata.update({'fingerprint': fp, 'size': '123456'})
        op.effect = done
        return _async(op)


@pytest.fixture
def fake():
    f = _ImagesFake().start()
    f.add_member('incus2')
    yield f
    f.stop()


def _manager(db, fake, **ident):
    store(db, CID, fake, trusted_identity(fake, **ident))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    return m


@pytest.fixture
def mgr(db, fake):
    m = _manager(db, fake)
    yield m
    m.stop()


@pytest.fixture(autouse=True)
def _nothing_kept():
    cat.forget_catalogues()
    yield
    cat.forget_catalogues()


def _ended(mgr, upid, state='OK'):
    assert wait_for(lambda: (mgr.catalog_pull(upid) or {}).get('state') == state, 10), mgr.catalog_pull(upid)
    return mgr.catalog_pull(upid)


def _task(mgr, upid):
    return next(t for t in mgr.get_tasks(100) if t['upid'] == upid)


# -- the pull itself ------------------------------------------------------------------------

def test_the_pull_goes_through_incus_from_the_configured_remote(mgr, fake):
    mgr._refreshed['images'] = mgr._mono()
    out = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN, user='admin', ip='10.0.0.9')
    assert out['success'] is True, out
    upid = out['task']
    assert out['node'] == 'incus1'
    assert out['data'] == {'upid': upid, 'node': 'incus1', 'remote': 'images', 'alias': 'debian/13',
                           'type': 'container', 'project': 'default'}
    assert fake.pulls == [{'project': 'default', 'body': {
        'source': {'type': 'image', 'mode': 'pull', 'server': URL, 'protocol': 'simplestreams',
                   'alias': 'debian/13', 'image_type': 'container'},
        'auto_update': False}}]
    pulled = _ended(mgr, upid)
    assert len(pulled['fingerprint']) == 64 and pulled['size'] == 123456 and pulled['error'] is None
    task = _task(mgr, upid)
    assert task['type'] == 'download' and task['status'] == 'OK' and task['pegaprox_user'] == 'admin'
    assert task['node'] == 'incus1'
    # the local images are read again at the next pass
    assert wait_for(lambda: 'images' not in mgr._refreshed, 5)
    assert mgr.catalog_pulls()[0]['upid'] == upid


def test_the_url_comes_from_the_settings_and_nowhere_else(mgr, fake, db):
    # the key is written on its own, as PUT /api/incus/image-remotes writes it
    db.save_server_setting(cat.REMOTES_SETTING, [
        {'name': 'lan', 'url': 'https://mirror.lan/ss', 'allow_private': True}])
    out = mgr.pull_image('lan', 'debian/13', 'container', caller=ADMIN)
    assert out['success'] is True, out
    assert fake.pulls[-1]['body']['source']['server'] == 'https://mirror.lan/ss'
    # the default remote is gone once the admin saved a list without it, and a URL is no name
    for remote in ('images', 'https://evil.test', URL):
        refused = mgr.pull_image(remote, 'debian/13', 'container', caller=ADMIN)
        assert refused['code'] == 'INCUS_CATALOG_NO_REMOTE' and refused['http_status'] == 404, remote
    assert len(fake.pulls) == 1


# -- one per alias ------------------------------------------------------------------------

def test_one_pull_per_alias_and_type_in_flight(mgr, fake):
    fake.plan_operation(hold=True)
    first = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert first['success'], first
    again = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert again == {'success': False, 'error': 'debian/13 is being pulled already', 'code': 'INCUS_PULL_RUNNING',
                     'http_status': 409, 'task': first['task']}
    assert len(fake.pulls) == 1
    # the VM image of the same alias is another pull
    fake.plan_operation(hold=True)
    vm = mgr.pull_image('images', 'debian/13', 'virtual-machine', caller=ADMIN)
    assert vm['success'] and len(fake.pulls) == 2
    # once the first ended, the alias is free again
    fake.finish_operation(first['task'])
    _ended(mgr, first['task'])
    third = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert third['success'] and len(fake.pulls) == 3
    fake.finish_operation(vm['task'])


def test_two_requests_at_once_send_one_pull(mgr, fake, monkeypatch):
    real = mgr._client.post

    def slow_post(*a, **kw):
        gevent.sleep(0.3)
        return real(*a, **kw)
    monkeypatch.setattr(mgr._client, 'post', slow_post)
    fake.plan_operation(hold=True)
    jobs = [gevent.spawn(mgr.pull_image, 'images', 'alpine/3.22', 'container', caller=ADMIN) for _ in range(3)]
    gevent.joinall(jobs, timeout=20)
    got = [j.value for j in jobs]
    assert sorted(g['success'] for g in got) == [False, False, True], got
    assert {g.get('code') for g in got if not g['success']} == {'INCUS_PULL_RUNNING'}
    assert len(fake.pulls) == 1
    fake.finish_operation(next(g['task'] for g in got if g['success']))


def test_a_pull_without_an_answer_holds_its_alias_for_a_while(mgr, fake, monkeypatch):
    fake.fail('/1.0/images', kind='reset', method='POST')
    out = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert out['success'] is False and out['http_status'] == 504 and out['code'] == 'INCUS_UNREACHABLE', out
    assert 'may still run' in out['error']
    pull = mgr.catalog_pulls()[0]
    assert pull['state'] == 'unknown' and pull['upid'] is None
    # the request may have reached Incus: the alias stays held
    again = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert again['code'] == 'INCUS_PULL_RUNNING' and 'task' not in again
    later = cat._clock() + cat.PULL_LOST_HOLD + 1
    monkeypatch.setattr(cat, '_clock', lambda: later)
    assert mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)['success'] is True
    assert len(fake.calls_to('/1.0/images', 'POST')) == 2


def test_a_refusal_of_incus_frees_the_alias_at_once(mgr, fake):
    fake.fail('/1.0/images', kind='status', status=400, message='Image source not allowed', method='POST')
    out = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert out['success'] is False and out['http_status'] == 400 and 'Image source not allowed' in out['error']
    assert mgr.catalog_pulls()[0]['state'] == 'failed'
    # a 403 of Incus is no 403 of PegaProx (#1142)
    fake.fail('/1.0/images', kind='status', status=403, message='not authorized', method='POST')
    assert mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)['http_status'] == 502
    assert mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)['success'] is True


@pytest.mark.parametrize('refusal', ['ha', 'federation'])
def test_a_write_refused_at_the_exit_goes_up_as_it_is_and_frees_the_alias(mgr, fake, monkeypatch, refusal):
    from pegaprox.core.federation import LeaseRefused
    from pegaprox.core.ha import GuardRefused
    err = GuardRefused('POST /1.0/images', 'no lease') if refusal == 'ha' else LeaseRefused(CID, 'POST /1.0/images')

    def refused(*a, **kw):
        raise err
    monkeypatch.setattr(mgr._client, 'post', refused)
    # the app answers these as it answers every write refused there (503 HA_NO_LEASE, 409 FED_NO_LEASE)
    with pytest.raises(type(err)):
        mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert mgr.catalog_pulls()[0]['state'] == 'failed' and fake.pulls == []
    monkeypatch.undo()
    assert mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)['success'] is True


def test_a_pull_that_fails_in_incus_ends_failed_and_frees_the_alias(mgr, fake):
    fake.plan_operation(outcome='failure', err='Failed getting remote image info: The requested image could not be found')
    out = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    pulled = _ended(mgr, out['task'], 'failed')
    assert 'could not be found' in pulled['error'] and pulled['fingerprint'] is None
    assert _task(mgr, out['task'])['status'] == 'failed'
    assert mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)['success'] is True


def test_a_task_given_up_on_frees_the_alias_without_a_hook(mgr, fake):
    fake.plan_operation(hold=True)
    out = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)['code'] == 'INCUS_PULL_RUNNING'
    # what a stop does to the tasks: nobody follows them any more, no hook runs
    mgr._abandon_ops()
    assert mgr.catalog_pull(out['task'])['state'] == 'failed'
    fake.plan_operation(hold=True)
    again = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert again['success'] is True, again
    for upid in (out['task'], again['task']):
        fake.finish_operation(upid)


def test_a_task_the_tasks_let_go_of_frees_the_alias_and_the_list_stays_readable(mgr, fake):
    """A pull whose task left the task list without an end (kept past its time, or one of too
    many) is unknown and frees its alias; the next look at it neither raises nor holds it."""
    fake.plan_operation(hold=True)
    out = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)['code'] == 'INCUS_PULL_RUNNING'
    with mgr._task_lock:
        mgr._ops.pop(out['task'], None)
    for _ in range(2):
        rows = mgr.catalog_pulls()
        assert [r['state'] for r in rows if r['upid'] == out['task']] == ['unknown']
    assert mgr.catalog_pull(out['task'])['state'] == 'unknown'
    fake.plan_operation(hold=True)
    again = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert again['success'] is True, again
    for upid in (out['task'], again['task']):
        fake.finish_operation(upid)


# -- who and what -------------------------------------------------------------------------

@pytest.mark.parametrize('caller,code', [
    (None, 'INCUS_NO_CALLER'),
    ({'kind': 'admin', 'username': 'admin', 'cluster_id': CID}, 'INCUS_NO_CALLER'),
    (Caller('portal', 'p', CID), 'INCUS_NO_CALLER'),
    (Caller('admin', 'admin', 'another'), 'INCUS_NO_CALLER'),
    (Caller('confined', 'carol', CID), 'INCUS_CONFINED'),
])
def test_a_pull_without_a_caller_who_may_sends_nothing(mgr, fake, caller, code):
    out = mgr.pull_image('images', 'debian/13', 'container', caller=caller)
    assert out['success'] is False and out['code'] == code and out['http_status'] == 403
    assert fake.pulls == [] and mgr.catalog_pulls() == []


def test_a_plain_user_may_pull(mgr, fake):
    assert mgr.pull_image('images', 'debian/13', 'container', caller=Caller('user', 'bob', CID))['success']


@pytest.mark.parametrize('alias,itype,code', [
    ('../etc', 'container', 'INCUS_BAD_ALIAS'), ('a..b', 'container', 'INCUS_BAD_ALIAS'),
    ('with space', 'container', 'INCUS_BAD_ALIAS'), ('', 'container', 'INCUS_BAD_ALIAS'),
    ('x' * 129, 'container', 'INCUS_BAD_ALIAS'), (['debian/13'], 'container', 'INCUS_BAD_ALIAS'),
    ('/debian', 'container', 'INCUS_BAD_ALIAS'), ('debian/13', 'lxc', 'INCUS_BAD_TYPE'),
    ('debian/13', None, 'INCUS_BAD_TYPE'),
])
def test_bad_input_sends_nothing(mgr, fake, alias, itype, code):
    out = mgr.pull_image('images', alias, itype, caller=ADMIN)
    assert out['code'] == code and out['http_status'] == 400
    assert fake.pulls == []


def _seed(rows, remote=None):
    remote = remote or dict(cat.DEFAULT_REMOTES[0])
    ent = cat._entry(remote)
    ent.rows, ent.fetched_at, ent.fetched_mono = rows, cat._wall(), cat._clock()


ROW = {'alias': 'debian/13', 'aliases': ['debian/trixie', 'debian/13'], 'os': 'Debian', 'release': 'trixie',
       'variant': 'default', 'arch': 'amd64', 'architecture': 'x86_64', 'version': '20261220_02:03',
       'type': 'container', 'size': 1}


def test_an_alias_a_read_catalogue_does_not_list_is_refused(mgr, fake):
    _seed([ROW])
    for alias, itype in (('nope/1', 'container'), ('debian/13', 'virtual-machine'), ('debian/13/arm64', 'container')):
        out = mgr.pull_image('images', alias, itype, caller=ADMIN)
        assert out['code'] == 'INCUS_CATALOG_NO_ALIAS' and out['http_status'] == 404, alias
    assert fake.pulls == []
    # each alias as listed, and with the architecture after it as upstream lists it too
    assert mgr.pull_image('images', 'debian/trixie', 'container', caller=ADMIN)['success']
    assert mgr.pull_image('images', 'debian/13/amd64', 'container', caller=ADMIN)['success']
    assert [p['body']['source']['alias'] for p in fake.pulls] == ['debian/trixie', 'debian/13/amd64']


def test_a_restricted_certificate_pulls_into_its_own_project(db, fake):
    fake.add_project('tenant-a')
    m = _manager(db, fake, restricted=True, projects=['tenant-a'])
    try:
        out = m.pull_image('images', 'debian/13', 'container', caller=ADMIN)
        assert out['success'] and out['data']['project'] == 'tenant-a'
        assert fake.pulls[0]['project'] == 'tenant-a'
        _ended(m, out['task'])
    finally:
        m.stop()


def test_an_offline_cluster_sends_nothing(mgr, fake):
    mgr.disconnect()
    out = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert out['code'] == 'INCUS_OFFLINE' and out['http_status'] == 503 and fake.pulls == []


# -- on a member ----------------------------------------------------------------------------

def test_a_target_member_gets_the_request_at_its_own_address(db, fake):
    # Incus does not forward POST /1.0/images by ?target=: the request goes to the member.
    # Its operations are forwarded, here by one table both fakes share
    other = _ImagesFake(server_name='incus2', cert=(fake.cert_pem, fake.key_pem)).start()
    try:
        other.operations = fake.operations
        fake.members.pop('incus2')
        fake.add_member('incus2', url=f'https://127.0.0.1:{other.port}')
        ident = trusted_identity(fake)
        other.trust(ident['client_cert_pem'])
        store(db, CID, fake, ident)
        m = manager_from_db(db, CID)
        assert m.connect() and m.refresh_cache(force=True)
        try:
            out = m.pull_image('images', 'debian/13', 'container', target='incus2', caller=ADMIN)
            assert out['success'] and out['node'] == 'incus2', out
            assert len(other.pulls) == 1 and fake.pulls == []
            assert _task(m, out['task'])['node'] == 'incus2'
            _ended(m, out['task'])
            # the member the cluster client talks to takes it on that client
            out = m.pull_image('images', 'debian/13', 'virtual-machine', target='incus1', caller=ADMIN)
            assert out['success'] and len(fake.pulls) == 1 and len(other.pulls) == 1
        finally:
            m.stop()
    finally:
        other.stop()


def test_a_target_that_is_no_member_or_offline_sends_nothing(mgr, fake):
    for target, code, status in (('nope', 'INCUS_BAD_MEMBER', 400), ('a/b', 'INCUS_BAD_MEMBER', 400),
                                 (7, 'INCUS_BAD_MEMBER', 400)):
        out = mgr.pull_image('images', 'debian/13', 'container', target=target, caller=ADMIN)
        assert (out['code'], out['http_status']) == (code, status), target
    fake.set_member('incus2', status='Offline')
    assert mgr.refresh_cache(force=True) is not None
    out = mgr.pull_image('images', 'debian/13', 'container', target='incus2', caller=ADMIN)
    assert (out['code'], out['http_status']) == ('INCUS_MEMBER_OFFLINE', 409)
    assert fake.pulls == []


def test_the_pulls_kept_are_bounded(mgr):
    book = mgr._catalog_book()
    now = int(cat._wall())
    with book.lock:
        book.recent['old'] = {'upid': 'old', 'ended': now - int(cat.PULL_KEPT_S) - 5, 'started': 0}
        book.by_upid['old'] = book.recent['old']
        for i in range(cat.PULLS_KEPT + 10):
            book.recent[i] = {'upid': f'u{i}', 'ended': now, 'started': i}
        book.recent['flight'] = {'upid': None, 'ended': None, 'started': 1}
        mgr._catalog_keep(book, now)
        assert len(book.recent) == cat.PULLS_KEPT
        assert 'old' not in book.recent and 'old' not in book.by_upid and 0 not in book.recent
        # one in flight stays whatever its age
        assert 'flight' in book.recent


class _AtOnceFake(_ImagesFake):
    """POST /1.0/images answered at once, a sync answer with `said` as its metadata (imagesPost
    answers a pull with an operation; a server or a proxy may not)."""

    said = None

    def _image_post(self, call, caller):
        with self.lock:
            self.pulls.append({'body': call.json, 'project': self._project(call, caller)})
        return _sync(self.said)


@pytest.mark.parametrize('said, fp', [({'fingerprint': 'e5' * 32, 'size': 7}, 'e5' * 32), ({}, None), (None, None),
                                      ({'fingerprint': 'not-one'}, None)])
def test_a_pull_answered_at_once_names_the_image_it_left(db, said, fp):
    """No task leads the caller to the image of a pull that came back at once: the answer names
    it where Incus said it, None where it did not, and the alias is free again."""
    f = _AtOnceFake().start()
    f.said = said
    try:
        m = _manager(db, f)
        try:
            out = m.pull_image('images', 'debian/13', 'container', caller=ADMIN)
            assert out['success'] is True and out['task'] is None, out
            assert out['data']['fingerprint'] == fp, out
            [row] = m.catalog_pulls()
            assert row['state'] == 'OK' and row['fingerprint'] == fp and row['upid'] is None, row
            assert m.pull_image('images', 'debian/13', 'container', caller=ADMIN)['success'] is True
            assert len(f.pulls) == 2
        finally:
            m.stop()
    finally:
        f.stop()
