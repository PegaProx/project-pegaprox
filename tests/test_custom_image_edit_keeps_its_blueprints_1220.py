"""A custom image of the template library is edited in place, and the blueprints on it keep
working (#1220).

A custom image could only be deleted and added again: a new id, and every blueprint that named
the old one said its image was gone. PUT /api/templates/custom/<id> changes name, URL,
checksum and the rest under the same id, checked as an add is (clean http(s) URL, the SSRF
guard, numbers of at least 1, a SHA-256 of 64 hex digits). Only the one who added it or an
admin changes it, and a new URL or checksum of an image that blueprints of other accounts name
only an admin: the catalog is everyone's, so that would swap what their VMs get unseen. The
catalog shows a login in the URL as ****; sent back like that, the stored URL stays. A checksum
is held against the download before PVE imports it. Add, edit and delete are audited, an edit of
the URL or checksum with the blueprints on the image. The answer counts the templates built from
the image that are still there, each once.

MK Dec 2026
"""
import shlex
import time

import pytest

import pegaprox.api.templates_lib as tpl
import pegaprox.utils.url_security as us
from tests.conftest import make_fake_manager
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
        assert got['code'] == 'IMAGE_IN_USE' and got['blueprints'] == 1 and '1 blueprint' in got['error']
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
