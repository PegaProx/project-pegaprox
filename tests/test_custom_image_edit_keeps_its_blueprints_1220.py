"""A custom image of the template library is edited in place, and the blueprints on it keep
working (#1220).

A custom image could only be deleted and added again: a new id, and every blueprint that named
the old one said its image was gone. PUT /api/templates/custom/<id> changes name, URL,
checksum and the rest under the same id, checked as an add is (clean http(s) URL, the SSRF
guard, numbers of at least 1, a SHA-256 of 64 hex digits). Only the one who added it or an
admin changes it, and a new URL or checksum of an image that blueprints of other accounts name
only an admin: the catalog is everyone's, so that would swap what their VMs get unseen. The
catalog shows a login in the URL as ****; sent back like that, the stored URL stays, and any other
URL with that login is refused. An edit is not written over a URL or checksum changed since it read
the image. A checksum is held against the download before PVE imports it. Add, edit and delete are
audited, an edit of the URL or checksum with the blueprints on the image. The answer counts the
templates built from the image that are still there and the caller may see, each once.

MK Dec 2026
"""
import shlex
import time

import pytest

import pegaprox.api.templates_lib as tpl
import pegaprox.utils.url_security as us
from tests.conftest import QCOW2_HEAD_OD, make_fake_manager
from tests.test_vm_blueprints_1220 import GOOD

IMG = {'name': 'Company Ubuntu', 'image_url': 'https://mirror.example.org/ubuntu.qcow2', 'distro': 'ubuntu',
       'version': '24.04', 'default_user': 'ops', 'cores': 2, 'memory': 2048, 'disk_gb': 20, 'tags': ['internal']}
SUM = 'a' * 64


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    # the SSRF guard resolves the host; the test hosts are public addresses
    import socket
    dns = {'mirror.example.org': '203.0.113.7', 'new.example.org': '203.0.113.8', 'meta.example.org': '169.254.169.254'}

    def fake(host, port, *a, **kw):
        if host not in dns:
            raise socket.gaierror('unknown host')
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (dns[host], 0))]
    monkeypatch.setattr(us.socket, 'getaddrinfo', fake)


@pytest.fixture
def admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


def _add(client, **over):
    r = client.post('/api/templates/custom', json=dict(IMG, **over))
    assert r.status_code == 200, r.get_json()
    return r.get_json()['template']


def _catalog(client, tid):
    return next(t for t in client.get('/api/templates/catalog').get_json()['templates'] if t['id'] == tid)


def _listed(api, cluster_id, guests):
    """A cluster whose guest list, as the poll keeps it, has `guests`"""
    m = api.set_manager(cluster_id, make_fake_manager(cluster_id))
    m._vm_resources_cache = (time.time(), guests)
    return m


def _builds(db, tid, *rows):
    for i, (cluster_id, vmid, status) in enumerate(rows):
        db.conn.execute("INSERT INTO cloud_init_deployments (id, cluster_id, node, template_id, vmid, status, "
                        "started_at) VALUES (?, ?, 'pve1', ?, ?, ?, '2026-12-01')", (f'b{i}', cluster_id, tid, vmid, status))
    db.conn.commit()


def test_an_image_is_edited_in_place_and_its_blueprint_keeps_it(api, admin, db):
    img = _add(admin)
    bp = admin.post('/api/blueprints', json=dict(GOOD, template_id=img['id'])).get_json()['blueprint']
    _listed(api, 'c1', [{'vmid': 9001, 'type': 'qemu', 'template': 1, 'node': 'pve1'}])
    _builds(db, img['id'], ('c1', 9001, 'completed'))
    r = admin.put(f"/api/templates/custom/{img['id']}",
                  json=dict(IMG, name='Company Ubuntu 26.04', image_url='https://new.example.org/u2604.qcow2',
                            sha256=SUM.upper(), memory=4096))
    assert r.status_code == 200, r.get_json()
    got = r.get_json()
    assert got['template']['id'] == img['id'] and got['url_changed'] is True
    assert got['in_use'] == {'blueprints': 1, 'templates': 1, 'templates_unread': 0}
    shown = _catalog(admin, img['id'])
    assert (shown['name'], shown['image_url'], shown['sha256'], shown['memory']) == \
        ('Company Ubuntu 26.04', 'https://new.example.org/u2604.qcow2', SUM, 4096)
    listed = next(b for b in admin.get('/api/blueprints').get_json()['blueprints'] if b['id'] == bp['id'])
    assert listed['template_missing'] is False and listed['template_name'] == 'Company Ubuntu 26.04'
    # and the build of the next cluster takes the new URL
    assert tpl._lookup_template(img['id'])['image_url'] == 'https://new.example.org/u2604.qcow2'


def test_the_in_use_count_takes_each_template_once_and_only_while_it_is_there(api, admin, db):
    img = _add(admin)
    _listed(api, 'c1', [{'vmid': 9001, 'type': 'qemu', 'template': 1, 'node': 'pve1'},
                        {'vmid': 9003, 'type': 'qemu', 'template': 0, 'node': 'pve1'},
                        {'vmid': 9005, 'type': 'qemu', 'template': 1, 'node': 'pve2'}])
    # a cluster the poll has not listed yet
    api.set_manager('c2', make_fake_manager('c2'))
    _builds(db, img['id'],
            ('c1', 9001, 'completed'), ('c1', 9001, 'completed'),  # rebuilt under the same VMID
            ('c1', 9002, 'completed'),                              # its template deleted since
            ('c1', 9003, 'completed'),                              # the VMID is a plain VM by now
            ('c1', 9005, 'failed'),                                 # a build that did not finish
            ('c2', 9100, 'completed'), ('c2', 9100, 'completed'))
    r = admin.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, name='renamed'))
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['in_use'] == {'blueprints': 0, 'templates': 1, 'templates_unread': 1}


def test_the_in_use_count_reads_no_cluster(api, admin, db):
    img = _add(admin)
    m = _listed(api, 'c1', [{'vmid': 9001, 'type': 'qemu', 'template': 1, 'node': 'pve1'}])
    _builds(db, img['id'], ('c1', 9001, 'completed'))
    r = admin.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, name='renamed'))
    assert r.get_json()['in_use']['templates'] == 1
    assert not m.get_vm_resources.called and not m._api_get.called


def _blueprint(client, img, name):
    r = client.post('/api/blueprints', json=dict(GOOD, name=name, template_id=img['id']))
    assert r.status_code == 201, r.get_json()
    return r.get_json()['blueprint']


def test_a_new_url_or_checksum_of_an_image_others_build_on_needs_an_admin(api, seed, admin, db):
    ann = api.as_user(seed.user('ann', permissions=['vm.create']))
    bob = api.as_user(seed.user('bob', permissions=['vm.create']))
    img = _add(ann)
    url = f"/api/templates/custom/{img['id']}"
    # her own blueprints on it leave the image hers
    _blueprint(ann, img, 'ann web')
    first = 'https://new.example.org/one.img'
    assert ann.put(url, json=dict(IMG, image_url=first)).status_code == 200
    _blueprint(bob, img, 'bob web')
    for over in ({'image_url': 'https://new.example.org/two.img'}, {'sha256': SUM}):
        r = ann.put(url, json=dict(IMG, **dict({'image_url': first}, **over)))
        assert r.status_code == 403, (over, r.get_json())
        got = r.get_json()
        assert got['code'] == 'IMAGE_IN_USE' and got['blueprints'] == 1 and '(1 of them you can see)' in got['error']
    shown = _catalog(admin, img['id'])
    assert (shown['image_url'], shown['sha256']) == (first, '')
    # what is not the content stays hers to change
    r = ann.put(url, json=dict(IMG, image_url=first, name='Company Ubuntu LTS'))
    assert r.status_code == 200 and r.get_json()['url_changed'] is False
    # an admin changes it, and the audit entry names every blueprint on it
    r = admin.put(url, json=dict(IMG, image_url='https://new.example.org/two.img', sha256=SUM))
    assert r.status_code == 200, r.get_json()
    entry = db.conn.execute("SELECT details FROM audit_log WHERE action = 'template.custom_updated' "
                            "ORDER BY id DESC").fetchone()['details']
    assert 'new image URL or checksum' in entry and "'ann web'" in entry and "'bob web'" in entry


def test_the_audit_entry_names_a_long_list_of_blueprints_in_part(monkeypatch, admin, db):
    monkeypatch.setattr(tpl, '_AUDIT_NAMES', 2)
    img = _add(admin)
    for n in ('a1', 'a2', 'a3', 'a4'):
        _blueprint(admin, img, n)
    r = admin.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, image_url='https://new.example.org/x.img'))
    assert r.status_code == 200
    entry = db.conn.execute("SELECT details FROM audit_log WHERE action = 'template.custom_updated'").fetchone()['details']
    assert "'a1'" in entry and "'a2'" in entry and "'a3'" not in entry and 'and 2 more' in entry


def test_an_edit_that_keeps_url_and_checksum_says_so(admin):
    img = _add(admin, sha256=SUM)
    r = admin.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, sha256=SUM, description='now with docs'))
    assert r.status_code == 200 and r.get_json()['url_changed'] is False
    assert _catalog(admin, img['id'])['description'] == 'now with docs'


def test_only_the_one_who_added_it_or_an_admin_edits_an_image(api, seed, admin):
    ann = api.as_user(seed.user('ann', permissions=['vm.create']))
    bob = api.as_user(seed.user('bob', permissions=['vm.create']))
    img = _add(ann)
    assert bob.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, name='mine')).status_code == 403
    assert _catalog(admin, img['id'])['name'] == 'Company Ubuntu'
    assert ann.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, name='v2')).status_code == 200
    assert admin.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, name='v3')).status_code == 200
    viewer = api.as_user(seed.user('val', role='viewer'))
    assert viewer.put(f"/api/templates/custom/{img['id']}", json=IMG).status_code == 403
    # the built-in catalog is no one's to change, an id that is not there is not found
    assert admin.put('/api/templates/custom/debian-12', json=IMG).status_code == 400
    assert admin.put('/api/templates/custom/custom-nope-000000', json=IMG).status_code == 404


@pytest.mark.parametrize('over,field', [
    ({'image_url': 'ftp://mirror.example.org/x.img'}, 'image_url'),
    ({'image_url': 'https://mirror.example.org/x.img; reboot'}, 'image_url'),
    ({'image_url': 'http://meta.example.org/latest/meta-data'}, 'image_url'),
    ({'sha256': 'abc'}, 'sha256'),
    ({'sha256': 'g' * 64}, 'sha256'),
    ({'name': ''}, None),
    ({'cores': -1}, None),
    ({'memory': 'lots'}, None),
])
def test_an_edit_is_checked_as_an_add_is(admin, over, field):
    img = _add(admin)
    r = admin.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, **over))
    assert r.status_code == 400, r.get_json()
    assert r.get_json().get('field') == field
    assert _catalog(admin, img['id'])['image_url'] == IMG['image_url']


def test_the_masked_login_of_an_image_url_keeps_the_stored_one(admin):
    secret = 'https://deploy:s3cret@mirror.example.org/ubuntu.qcow2'
    img = _add(admin, image_url=secret)
    shown = _catalog(admin, img['id'])['image_url']
    assert 's3cret' not in shown and '****@' in shown
    r = admin.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, image_url=shown, name='renamed'))
    assert r.status_code == 200 and r.get_json()['url_changed'] is False, r.get_json()
    assert tpl._lookup_template(img['id'])['image_url'] == secret
    assert 's3cret' not in str(r.get_json())


def test_a_changed_url_that_keeps_the_hidden_login_is_refused(admin):
    # the path edited in the dialog, the login left as the catalog shows it
    secret = 'https://deploy:s3cret@mirror.example.org/ubuntu.qcow2'
    img = _add(admin, image_url=secret)
    shown = _catalog(admin, img['id'])['image_url']
    r = admin.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, image_url=shown.replace('ubuntu.qcow2', 'u26.qcow2')))
    assert r.status_code == 400 and r.get_json()['code'] == 'IMAGE_URL_MASKED' and r.get_json()['field'] == 'image_url'
    assert tpl._lookup_template(img['id'])['image_url'] == secret


def test_a_dialog_opened_before_the_url_changed_does_not_store_the_hidden_login(admin):
    first = 'https://deploy:s3cret@mirror.example.org/ubuntu.qcow2'
    img = _add(admin, image_url=first)
    stale = _catalog(admin, img['id'])['image_url']
    url = f"/api/templates/custom/{img['id']}"
    second = 'https://ops:n3w@new.example.org/ubuntu.qcow2'
    assert admin.put(url, json=dict(IMG, image_url=second)).status_code == 200
    # the first dialog saves a new description with the URL it showed
    r = admin.put(url, json=dict(IMG, image_url=stale, description='docs'))
    assert r.status_code == 400 and r.get_json()['code'] == 'IMAGE_URL_MASKED'
    assert tpl._lookup_template(img['id'])['image_url'] == second


def test_an_edit_does_not_write_over_a_url_changed_while_it_was_checked(api, seed, admin, db, monkeypatch):
    ann = api.as_user(seed.user('ann', permissions=['vm.create']))
    img = _add(ann)
    real = tpl._custom_fields

    def slow(body):
        # an admin saves a new URL while this request resolves the host of its own
        db.conn.execute("UPDATE custom_cloud_templates SET image_url = 'https://new.example.org/admin.img' "
                        "WHERE id = ?", (img['id'],))
        db.conn.commit()
        return real(body)
    monkeypatch.setattr(tpl, '_custom_fields', slow)
    r = ann.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, name='renamed'))
    assert r.status_code == 409 and r.get_json()['code'] == 'IMAGE_CHANGED', r.get_json()
    row = db.conn.execute('SELECT name, image_url FROM custom_cloud_templates WHERE id = ?', (img['id'],)).fetchone()
    assert (row['name'], row['image_url']) == ('Company Ubuntu', 'https://new.example.org/admin.img')


def test_a_dialog_opened_before_a_checksum_was_added_does_not_take_it_away(admin, db):
    # the old form still has no checksum: saved as it is, the downloads of the image would go
    # unchecked again. was is what that dialog read
    img = _add(admin)
    stale = _catalog(admin, img['id'])
    url = f"/api/templates/custom/{img['id']}"
    assert admin.put(url, json=dict(IMG, sha256=SUM)).status_code == 200
    was = {'image_url': stale['image_url'], 'sha256': stale['sha256']}
    r = admin.put(url, json=dict(IMG, name='renamed', was=was))
    assert r.status_code == 409 and r.get_json()['code'] == 'IMAGE_CHANGED', r.get_json()
    row = db.conn.execute('SELECT name, sha256 FROM custom_cloud_templates WHERE id = ?', (img['id'],)).fetchone()
    assert (row['name'], row['sha256']) == ('Company Ubuntu', SUM)
    # read again, the same edit goes through and keeps the checksum
    now = _catalog(admin, img['id'])
    r = admin.put(url, json=dict(IMG, name='renamed', sha256=now['sha256'],
                                 was={'image_url': now['image_url'], 'sha256': now['sha256'].upper()}))
    assert r.status_code == 200, r.get_json()
    assert tpl._lookup_template(img['id'])['sha256'] == SUM


def test_was_takes_the_url_as_the_catalog_shows_it(admin):
    secret = 'https://deploy:s3cret@mirror.example.org/ubuntu.qcow2'
    img = _add(admin, image_url=secret)
    shown = _catalog(admin, img['id'])['image_url']
    r = admin.put(f"/api/templates/custom/{img['id']}",
                  json=dict(IMG, image_url=shown, name='renamed', was={'image_url': shown, 'sha256': ''}))
    assert r.status_code == 200 and r.get_json()['url_changed'] is False, r.get_json()
    assert tpl._lookup_template(img['id'])['image_url'] == secret


@pytest.mark.parametrize('was', ['https://mirror.example.org/ubuntu.qcow2', {'image_url': 1}, {'sha256': None}])
def test_a_was_that_is_not_what_the_editor_read_is_refused_at_its_field(admin, was):
    img = _add(admin)
    r = admin.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, name='renamed', was=was))
    assert r.status_code == 400 and r.get_json()['field'] == 'was', r.get_json()
    assert tpl._lookup_template(img['id'])['name'] == 'Company Ubuntu'


def test_a_blueprint_of_another_account_saved_while_the_edit_was_checked_keeps_the_url(api, seed, db, monkeypatch):
    ann = api.as_user(seed.user('ann', permissions=['vm.create']))
    seed.user('bob', permissions=['vm.create'])
    img = _add(ann)
    real = tpl._in_use_refusal

    def late(tpl_id, me):
        # the check finds none; bob saves his blueprint on the image before the write
        out = real(tpl_id, me)
        db.conn.execute("INSERT OR IGNORE INTO vm_blueprints (id, name, template_id, created_by, created_at, updated_at) "
                        "VALUES ('bp-bob', 'bob web', ?, 'bob', '2026-12-15', '2026-12-15')", (img['id'],))
        db.conn.commit()
        return out
    monkeypatch.setattr(tpl, '_in_use_refusal', late)
    r = ann.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, image_url='https://new.example.org/two.img'))
    assert r.status_code == 403 and r.get_json()['code'] == 'IMAGE_IN_USE', r.get_json()
    assert tpl._lookup_template(img['id'])['image_url'] == IMG['image_url']


def test_the_refusal_counts_no_blueprint_of_another_tenant(api, seed, db):
    import pegaprox.utils.rbac as rbac
    seed.tenant('t_a', ['c1'])
    seed.tenant('t_b', ['c1'])
    rbac.invalidate_tenants_cache()
    ann = api.as_user(seed.user('ann', tenant_id='t_a', permissions=['vm.create']))
    uma = api.as_user(seed.user('uma', tenant_id='t_b', permissions=['vm.create']))
    img = _add(ann)
    _blueprint(uma, img, 'uma web')
    r = ann.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, image_url='https://new.example.org/two.img'))
    got = r.get_json()
    # still an admin's call, but how many blueprints another tenant keeps is not hers to learn
    assert r.status_code == 403 and got['code'] == 'IMAGE_IN_USE' and got['blueprints'] == 0, got
    assert not any(ch.isdigit() for ch in got['error'])
    rbac.invalidate_tenants_cache()


def test_the_in_use_count_takes_only_the_templates_the_caller_may_see(api, seed, db):
    # ann reaches the cluster through one VM of hers; the templates there are not hers to count
    seed.user('ann', permissions=['vm.create'])
    seed.vm_acl('c1', 100, ['ann'], inherit_role=True)
    ann = api.as_user(seed.user('ann', permissions=['vm.create']))
    img = _add(ann)
    _listed(api, 'c1', [{'vmid': 9001, 'type': 'qemu', 'template': 1, 'node': 'pve1'},
                        {'vmid': 100, 'type': 'qemu', 'template': 0, 'node': 'pve1'}])
    _builds(db, img['id'], ('c1', 9001, 'completed'))
    r = ann.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, name='renamed'))
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['in_use']['templates'] == 0


def test_a_vmid_a_later_build_of_another_image_took_counts_for_that_one(api, admin, db):
    img = _add(admin)
    other = _add(admin, name='Other')
    _listed(api, 'c1', [{'vmid': 9001, 'type': 'qemu', 'template': 1, 'node': 'pve1'}])
    db.conn.execute("INSERT INTO cloud_init_deployments (id, cluster_id, node, template_id, vmid, status, started_at, "
                    "finished_at) VALUES ('old', 'c1', 'pve1', ?, 9001, 'completed', '2026-11-01', '2026-11-01T10:00')",
                    (img['id'],))
    db.conn.execute("INSERT INTO cloud_init_deployments (id, cluster_id, node, template_id, vmid, status, started_at, "
                    "finished_at) VALUES ('new', 'c1', 'pve1', ?, 9001, 'completed', '2026-12-01', '2026-12-01T10:00')",
                    (other['id'],))
    db.conn.commit()
    r = admin.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, name='renamed'))
    assert r.get_json()['in_use']['templates'] == 0
    r = admin.put(f"/api/templates/custom/{other['id']}", json=dict(IMG, name='Other'))
    assert r.get_json()['in_use']['templates'] == 1


@pytest.mark.parametrize('over,field', [
    ({'name': 42}, 'name'),
    ({'image_url': ['https://mirror.example.org/x.img']}, 'image_url'),
    ({'description': {'a': 1}}, 'description'),
    ({'default_user': 7}, 'default_user'),
    # a checksum that is no text does not read as none
    ({'sha256': False}, 'sha256'),
    ({'sha256': 0}, 'sha256'),
])
def test_a_field_that_is_no_text_is_refused_at_its_field(admin, over, field):
    r = admin.post('/api/templates/custom', json=dict(IMG, **over))
    assert r.status_code == 400 and r.get_json()['field'] == field, r.get_json()
    img = _add(admin)
    r = admin.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, **over))
    assert r.status_code == 400 and r.get_json()['field'] == field, r.get_json()


@pytest.mark.parametrize('body', [[IMG], ['x'], 'https://mirror.example.org/x.img', 42, True])
def test_a_body_that_is_no_object_is_refused_by_add_and_edit(admin, body):
    r = admin.post('/api/templates/custom', json=body)
    assert r.status_code == 400 and 'JSON object' in r.get_json()['error'], (r.status_code, r.get_data(as_text=True)[:200])
    img = _add(admin)
    r = admin.put(f"/api/templates/custom/{img['id']}", json=body)
    assert r.status_code == 400 and 'JSON object' in r.get_json()['error']


def test_a_template_deploy_hands_its_worker_the_image_it_counted(api, admin, monkeypatch):
    import threading
    started = []

    class _T:
        def __init__(self, target=None, args=(), **kw):
            self.args = args

        def start(self):
            started.append(self.args)
    monkeypatch.setattr(threading, 'Thread', _T)
    img = _add(admin)
    api.set_manager('c1', make_fake_manager('c1'))
    from pegaprox.core import ocfs2_fill
    monkeypatch.setattr(ocfs2_fill, 'refusal', lambda *a, **kw: None)
    r = admin.post('/api/clusters/c1/templates/deploy', json={'template_id': img['id'], 'node': 'pve1',
                                                               'storage': 'local-lvm', 'vmid': 9400})
    assert r.status_code == 200, r.get_json()
    assert started[0][-1]['image_url'] == IMG['image_url'] and started[0][-1]['disk_gb'] == 20


def test_add_edit_and_delete_of_an_image_are_audited(admin, db):
    img = _add(admin)
    admin.put(f"/api/templates/custom/{img['id']}", json=dict(IMG, image_url='https://new.example.org/x.img'))
    admin.delete(f"/api/templates/custom/{img['id']}")
    rows = db.conn.execute("SELECT action, details FROM audit_log WHERE action LIKE 'template.custom_%' "
                           "ORDER BY id").fetchall()
    assert [r['action'] for r in rows] == ['template.custom_added', 'template.custom_updated',
                                           'template.custom_deleted']
    assert 'new image URL' in rows[1]['details']


# --- the checksum at the build ----------------------------------------------------------

class _Chan:
    def __init__(self, rc):
        self.rc = rc

    def recv_exit_status(self):
        return self.rc


class _Out:
    def __init__(self, text='', rc=0):
        self.text, self.channel = text, _Chan(rc)


class _Node:
    """A node whose download has the SHA-256 `digest`"""

    def __init__(self, digest):
        self.digest, self.cmds = digest, []

    def exec_command(self, cmd, **kw):
        self.cmds.append(cmd)
        toks = shlex.split(cmd)
        if toks[0] == 'sha256sum':
            return None, _Out(f'{self.digest}  {toks[-1]}\n'), _Out()
        if toks[0] == 'od':
            return None, _Out(QCOW2_HEAD_OD), _Out()
        if toks[0] == 'qm' and toks[1] == 'importdisk':
            return None, _Out(f"Successfully imported disk as 'unused0:local-lvm:vm-{toks[2]}-disk-0'"), _Out()
        return None, _Out(), _Out()

    def close(self):
        pass


def _build(monkeypatch, digest, sha256):
    monkeypatch.setattr(tpl, '_read_capped', lambda f: f.text)
    node = _Node(digest)
    mgr = make_fake_manager('cl_sum')
    mgr._ssh_connect.return_value = node
    mgr._get_node_ip.return_value = '10.0.0.5'
    monkeypatch.setitem(tpl.cluster_managers, 'cl_sum', mgr)
    monkeypatch.setattr(tpl, '_final_image_url', lambda url, probe, check: url)
    monkeypatch.setattr(tpl, '_lookup_template', lambda tid: {
        'id': 'custom-x', 'name': 'x', 'image_url': 'https://mirror.example.org/x.img', 'cores': 2,
        'memory': 2048, 'sha256': sha256})
    from pegaprox.core import ocfs2_fill
    monkeypatch.setattr(ocfs2_fill, 'refusal', lambda *a, **kw: None)
    logged = []
    monkeypatch.setattr(tpl, '_update_dep', lambda dep_id, **kw: logged.append(kw))
    tpl._run_deploy('d1', 'cl_sum', 'pve1', 'custom-x', 'local-lvm', 9301, 'tpl-x')
    return node, logged


def test_a_download_with_another_checksum_is_not_imported(monkeypatch):
    node, logged = _build(monkeypatch, 'b' * 64, SUM)
    assert logged[-1]['status'] == 'failed' and SUM in logged[-1]['error'] and 'b' * 64 in logged[-1]['error']
    assert not any(c.startswith('qm ') for c in node.cmds)
    assert any(c.startswith('rm -rf ') for c in node.cmds)


def test_a_download_with_the_checksum_goes_on_to_the_template(monkeypatch):
    node, logged = _build(monkeypatch, SUM, SUM)
    assert logged[-1]['status'] == 'completed', logged
    assert any(c.startswith('qm template 9301') for c in node.cmds)
    assert any('checksum matches' in (kw.get('log_append') or '') for kw in logged)


def test_an_image_without_a_checksum_is_not_summed(monkeypatch):
    node, logged = _build(monkeypatch, SUM, '')
    assert logged[-1]['status'] == 'completed'
    assert not any(c.startswith('sha256sum') for c in node.cmds)
