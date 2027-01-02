"""A token in the query of a custom image URL is used, not shown.

test_custom_image_url_login_is_not_shown.py covers a mirror that wants a login in the URL.
Another one takes a token in the query (https://mirror/image.qcow2?private_token=...), and
_shown_url handed that back as stored: GET /api/templates/catalog, one list for every
signed-in account of every tenant, gave it to a viewer of another tenant. The deploy log,
read by the cluster's viewers, had it three more ways: in the wget line, in the name of the
downloaded file (everything after the last /) and, where the mirror redirects to signed
storage, in the redirect target, which the log scrubber did not know.

The stored URL stays as typed and the node is handed it; what is shown ends in ?****.
MK Jan 2027
"""
import shlex
import socket
from urllib.parse import urlsplit

import pytest

import pegaprox.api.templates_lib as tpl
import pegaprox.utils.url_security as us
from tests.conftest import QCOW2_HEAD_OD, make_fake_manager

TOKEN = 'glpat-B7enantOnlyT0ken'
URL = f'https://10.0.0.20/images/erp-golden.qcow2?private_token={TOKEN}'
SHOWN = 'https://10.0.0.20/images/erp-golden.qcow2?****'


@pytest.mark.parametrize('url, shown', [
    (URL, SHOWN),
    ('https://u:pw@10.0.0.20/a.qcow2?t=1', 'https://****@10.0.0.20/a.qcow2?****'),
    ('https://10.0.0.20/a.qcow2?t=1#part', 'https://10.0.0.20/a.qcow2?****'),
    ('https://10.0.0.20/a.qcow2#part', 'https://10.0.0.20/a.qcow2'),
    ('https://10.0.0.20/a.qcow2?', 'https://10.0.0.20/a.qcow2?'),
    # what has nothing to hide reads as before
    ('https://10.0.0.20:8443/a.qcow2', 'https://10.0.0.20:8443/a.qcow2'),
    ('https://u:pw@10.0.0.20/a.qcow2', 'https://****@10.0.0.20/a.qcow2'),
])
def test_what_is_shown_of_a_url(url, shown):
    assert tpl._shown_url(url) == shown


def _add(api, seed, url=URL):
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.post('/api/templates/custom', json={'name': 'erp', 'image_url': url})
    assert r.status_code == 200, r.get_data(as_text=True)
    return admin, r.get_json()['template']


def test_a_viewer_of_another_tenant_reads_no_token_in_the_catalog(api, seed):
    _, created = _add(api, seed)
    assert created['image_url'] == SHOWN
    seed.tenant('other', clusters=['cluster_9'])
    reader = api.as_user(seed.user('someone', role='viewer', tenant_id='other'))
    r = reader.get('/api/templates/catalog')
    assert r.status_code == 200
    assert TOKEN not in r.get_data(as_text=True), 'the catalog handed out the mirror token'
    mine = next(t for t in r.get_json()['templates'] if t['id'] == created['id'])
    assert mine['image_url'] == SHOWN
    # the node still gets the URL as it was typed
    assert tpl._lookup_template(created['id'])['image_url'] == URL


def test_an_edit_that_sends_the_url_back_as_shown_keeps_the_token(api, seed):
    admin, created = _add(api, seed)
    url = f"/api/templates/custom/{created['id']}"
    body = {'name': 'erp renamed', 'image_url': SHOWN}
    r = admin.put(url, json=body)
    assert r.status_code == 200 and r.get_json()['url_changed'] is False, r.get_json()
    assert tpl._lookup_template(created['id'])['image_url'] == URL
    assert TOKEN not in r.get_data(as_text=True)
    # the path edited with the query left as the stars: the stars are not the token
    r = admin.put(url, json=dict(body, image_url=SHOWN.replace('erp-golden', 'erp-2027')))
    assert r.status_code == 400 and r.get_json()['code'] == 'IMAGE_URL_MASKED', r.get_json()
    assert tpl._lookup_template(created['id'])['image_url'] == URL


# ---- the deploy log --------------------------------------------------------------------

HERE = {'mirror.example.net': '198.51.100.9', 'blob.example.net': '198.51.100.10'}


class _Chan:
    def __init__(self, rc):
        self.rc = rc

    def recv_exit_status(self):
        return self.rc


class _Out:
    def __init__(self, text='', rc=0):
        self.text, self.channel = text, _Chan(rc)


class _Node:
    """web maps a URL the server sees (scheme, Host header or host, path, query) to (status,
    Location); anything else is there. A failing download says which URL it could not get,
    as wget does."""

    def __init__(self, web, fail_wget):
        self.web, self.fail_wget, self.cmds, self.downloads = web, fail_wget, [], []

    def exec_command(self, cmd, **kw):
        self.cmds.append(cmd)
        toks = shlex.split(cmd)
        if toks[0] == 'od':
            return None, _Out(QCOW2_HEAD_OD), _Out()
        if 'wget' not in toks:
            return None, _Out(), _Out()
        probe = '2>&1' in toks
        url = toks[-2] if probe else toks[-1]
        heads = [toks[i + 1] for i, t in enumerate(toks[:-1]) if t == '--header']
        host = next((h[6:] for h in heads if h.lower().startswith('host: ')), '')
        p = urlsplit(url)
        seen = f"{p.scheme}://{host or p.netloc.rpartition('@')[2]}{p.path}" + (f'?{p.query}' if p.query else '')
        status, loc = self.web.get(seen, (200, None))
        if probe:
            out = f'  HTTP/1.1 {status} Whatever\n' + (f'  Location: {loc}\n' if loc else '')
            return None, _Out(out, 0 if status < 300 else 8), _Out()
        self.downloads.append((url, toks[toks.index('-O') + 1]))
        if self.fail_wget:
            return None, _Out('', 4), _Out(f'{url}: Connection refused', 4)
        return None, _Out(), _Out()

    def close(self):
        pass


@pytest.fixture
def deploy(monkeypatch):
    def go(url, web=None, fail_wget=False):
        def fake_dns(host, port, *a, **kw):
            ip = HERE.get(host) or (host if host[:1].isdigit() else None)
            if not ip:
                raise socket.gaierror('unknown host')
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, 0))]
        monkeypatch.setattr(us.socket, 'getaddrinfo', fake_dns)
        monkeypatch.setattr(tpl, '_read_capped', lambda f: f.text)
        node = _Node(web or {}, fail_wget)
        mgr = make_fake_manager('cl_tok')
        mgr._ssh_connect.return_value = node
        mgr._get_node_ip.return_value = '10.0.0.5'
        monkeypatch.setitem(tpl.cluster_managers, 'cl_tok', mgr)
        monkeypatch.setattr(tpl, '_lookup_template', lambda tid: {
            'id': 'custom-t', 'name': 'erp', 'image_url': url, 'cores': 2, 'memory': 2048})
        logged = []
        monkeypatch.setattr(tpl, '_update_dep', lambda dep_id, **kw: logged.append(kw))
        tpl._run_deploy('d1', 'cl_tok', 'pve1', 'custom-t', 'local-lvm', 9201, 'tpl-erp')
        return node, ' | '.join(str(v) for kw in logged for v in kw.values()), logged[-1]
    return go


@pytest.mark.parametrize('fail', [False, True], ids=['ran', 'wget failed'])
@pytest.mark.parametrize('url', [
    URL,
    # plain http goes to the address the guard took, so the wget line spells it another way
    f'http://mirror.example.net/images/erp-golden.qcow2?private_token={TOKEN}',
], ids=['https', 'http pinned'])
def test_the_deploy_log_shows_no_token(deploy, url, fail):
    node, text, last = deploy(url, fail_wget=fail)

    assert last['status'] == ('failed' if fail else 'completed'), last
    got, saved_as = node.downloads[0]
    assert TOKEN in got, 'the node has to get the URL with its token'
    # the file is named after the path, the query has no part in it
    assert saved_as.rsplit('/', 1)[-1] == 'erp-golden.qcow2', saved_as
    assert TOKEN not in text, text
    assert 'erp-golden.qcow2?****' in text, text


@pytest.mark.parametrize('signature', ['Sig-9f3c1a77', "Sig-9f3c'1a77"], ids=['plain', 'with a quote'])
@pytest.mark.parametrize('fail', [False, True], ids=['ran', 'wget failed'])
def test_the_deploy_log_shows_no_signature_of_a_redirect_target(deploy, fail, signature):
    start = 'https://10.0.0.20/images/golden.raw'
    signed = f'https://10.0.0.30/blob/golden.raw?Expires=1797080581&Signature={signature}'
    node, text, last = deploy(start, web={start: (302, signed)}, fail_wget=fail)

    assert last['status'] == ('failed' if fail else 'completed'), last
    assert node.downloads[0][0] == signed, 'the node has to get the signed URL as the mirror sent it'
    assert 'Sig-' not in text, text
    assert 'image_url redirects to https://10.0.0.30/blob/golden.raw?****' in text, text


def test_a_redirect_that_adds_to_the_saved_url_is_hidden_whole(deploy):
    # the saved URL is a prefix of the target: replacing it first would leave the rest
    start = f'https://10.0.0.20/images/erp.qcow2?t={TOKEN}'
    node, text, last = deploy(start, web={start: (302, start + 'Extra-Sig-1')})

    assert last['status'] == 'completed', last
    assert TOKEN not in text and 'Extra-Sig-1' not in text, text


@pytest.mark.parametrize('url, name', [
    (f'https://10.0.0.20/dl?token={TOKEN}', 'dl'),
    (f'https://10.0.0.20/images/?token={TOKEN}', 'image'),
    ('https://10.0.0.20/images/base.qcow2#/x/y', 'base.qcow2'),
])
def test_the_file_on_the_node_is_named_after_the_path(deploy, url, name):
    node, text, last = deploy(url)

    assert last['status'] == 'completed', last
    assert node.downloads[0][1].rsplit('/', 1)[-1] == name, node.downloads
    assert TOKEN not in text, text
