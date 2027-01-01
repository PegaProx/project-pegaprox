"""The node fetches a template image from the address the SSRF guard checked.

The deploy checked image_url (and each hop of its redirect chain) here, with this host's DNS,
and then had wget on the node resolve the name again with the node's. A name that answered a
public address to the check and 127.0.0.1 to the node passed and was fetched from the node's
loopback: its answer became a disk the caller (vm.create is enough) can boot and read.

Every wget the deploy runs, the probes of the chain and the download, now gets for plain http
the address the guard took at that moment, with the name in the Host header, so the node does
no lookup of its own. An answer that turns to loopback between two lookups is refused, not
pinned. https keeps the name: wget checks the certificate against it, told so with
--check-certificate. Virtual hosts, a port and a login in the URL still work, and the login
stays out of the log.
MK Dec 2026
"""
import shlex
import socket
import subprocess
import sys
import textwrap
from urllib.parse import urlsplit

import pytest

import pegaprox.api.templates_lib as tpl
import pegaprox.utils.url_security as us
from tests.conftest import QCOW2_HEAD_OD, make_fake_manager

# what this host's resolver answers
HERE = {
    'rebind.example.net': '203.0.113.50',
    'mirror.example.net': '198.51.100.9',
    'cdn.example.net': '198.51.100.10',
    'images.example.org': '203.0.113.7',
    'lan-mirror.example.lan': '10.0.0.30',
}
# what the node's resolver answers for the same names
ON_NODE = {
    'rebind.example.net': '127.0.0.1',
    'mirror.example.net': '127.0.0.1',
    'cdn.example.net': '127.0.0.1',
    'images.example.org': '203.0.113.7',
    'lan-mirror.example.lan': '127.0.0.1',
}


def _ip(text):
    try:
        import ipaddress
        return str(ipaddress.ip_address(text.strip('[]')))
    except ValueError:
        return None


class _Chan:
    def __init__(self, rc):
        self.rc = rc

    def recv_exit_status(self):
        return self.rc


class _Out:
    def __init__(self, text='', rc=0):
        self.text, self.channel = text, _Chan(rc)


class _Node:
    """A node with a resolver of its own. web maps the URL the server sees (scheme, the Host
    header or the URL's host, path) to (status, Location); anything else is a file that is
    there. Each wget is recorded with the address it would connect to."""

    def __init__(self, web, dns):
        self.web, self.dns, self.cmds, self.wgets = web, dns, [], []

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
        host_head = next((h[6:] for h in heads if h.lower().startswith('host: ')), '')
        parts = urlsplit(url)
        addr = _ip(parts.hostname or '') or self.dns.get(parts.hostname)
        seen_host = host_head or parts.netloc.rpartition('@')[2]
        seen = f"{parts.scheme}://{seen_host}{parts.path or '/'}"
        self.wgets.append({'url': url, 'addr': addr, 'host': host_head, 'seen': seen,
                           'probe': probe, 'cert': '--check-certificate' in toks})
        status, loc = self.web.get(seen, (200, None))
        if probe:
            out = f'--2026-12-26 10:00:00--  {url}\nHTTP request sent, awaiting response... \n' \
                  f'  HTTP/1.1 {status} Whatever\n' + (f'  Location: {loc}\n' if loc else '')
            return None, _Out(out, 0 if status < 300 else 8), _Out()
        rc = 0 if status < 300 else 8
        return None, _Out('', rc), _Out('' if rc == 0 else f'ERROR {status}', rc)

    def close(self):
        pass


@pytest.fixture
def deploy(monkeypatch):
    def go(url, web=None, here=None, on_node=None):
        answers = here if callable(here) else (lambda host, n: (here or HERE)[host])
        asked = []

        def fake_dns(host, port, *a, **kw):
            asked.append(host)
            try:
                ip = answers(host, len(asked))
            except KeyError:
                raise socket.gaierror('unknown host')
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, 0))]
        monkeypatch.setattr(us.socket, 'getaddrinfo', fake_dns)
        monkeypatch.setattr(tpl, '_read_capped', lambda f: f.text)
        node = _Node(web or {}, on_node or ON_NODE)
        mgr = make_fake_manager('cl_pin')
        mgr._ssh_connect.return_value = node
        mgr._get_node_ip.return_value = '10.0.0.5'
        monkeypatch.setitem(tpl.cluster_managers, 'cl_pin', mgr)
        monkeypatch.setattr(tpl, '_lookup_template', lambda tid: {
            'id': 'custom-p', 'name': 'p', 'image_url': url, 'cores': 2, 'memory': 2048})
        logged = []
        monkeypatch.setattr(tpl, '_update_dep', lambda dep_id, **kw: logged.append(kw))
        tpl._run_deploy('d1', 'cl_pin', 'pve1', 'custom-p', 'local-lvm', 9311, 'tpl-p')
        return node, logged
    return go


def _download(node):
    return next(w for w in node.wgets if not w['probe'])


def _no_loopback(node):
    hit = [w for w in node.wgets if w['addr'] == '127.0.0.1']
    assert not hit, f"the node fetched from its own loopback: {hit}"


@pytest.mark.parametrize('url,host', [
    ('http://rebind.example.net/base.img', 'rebind.example.net'),
    ('http://lan-mirror.example.lan/images/base.img', 'lan-mirror.example.lan'),
], ids=['public', 'lan mirror'])
def test_a_name_the_node_resolves_to_its_loopback_is_fetched_from_the_address_checked(deploy, url, host):
    node, logged = deploy(url)

    assert logged[-1]['status'] == 'completed', logged[-1]
    _no_loopback(node)
    assert node.wgets and all(w['addr'] == HERE[host] and w['host'] == host for w in node.wgets), node.wgets
    assert _download(node)['seen'] == url, 'the server is asked for the name it hosts'


@pytest.mark.parametrize('turn', [1, 2, 3, 4, 5])
def test_a_name_that_turns_to_loopback_between_lookups_is_refused_not_pinned(deploy, turn):
    """The resolver here answers public for the first lookups and 127.0.0.1 from lookup
    `turn` on: the first check, the check and the pin of the probe, those of the download."""
    def here(host, n):
        return '127.0.0.1' if n >= turn else HERE[host]
    node, logged = deploy('http://rebind.example.net/base.img', here=here)

    _no_loopback(node)
    assert logged[-1]['status'] == 'failed', logged[-1]
    assert 'rejected by SSRF guard' in logged[-1]['error']
    assert not any(c.startswith('qm ') for c in node.cmds)


def test_https_keeps_the_name_and_has_wget_check_the_certificate(deploy):
    url = 'https://images.example.org/base.qcow2'
    node, logged = deploy(url)

    assert logged[-1]['status'] == 'completed', logged[-1]
    assert node.wgets and all(w['url'] == url and not w['host'] and w['cert'] for w in node.wgets), node.wgets


def test_the_host_header_keeps_the_port_and_the_login_stays_out_of_the_log(deploy):
    url = 'http://mirroruser:S3cret-77@mirror.example.net:8080/x.img'
    node, logged = deploy(url)

    assert logged[-1]['status'] == 'completed', logged[-1]
    _no_loopback(node)
    dl = _download(node)
    assert dl['url'] == 'http://mirroruser:S3cret-77@198.51.100.9:8080/x.img', dl
    assert dl['host'] == 'mirror.example.net:8080'
    assert 'S3cret-77' not in repr(logged), 'the login of the image URL reached the log'


def test_a_redirect_to_a_plain_http_name_is_pinned_too(deploy):
    start = 'https://images.example.org/base.qcow2'
    web = {start: (302, 'http://cdn.example.net/pool/base.qcow2')}
    node, logged = deploy(start, web)

    assert logged[-1]['status'] == 'completed', logged[-1]
    _no_loopback(node)
    dl = _download(node)
    assert (dl['addr'], dl['host'], dl['seen']) == (
        '198.51.100.10', 'cdn.example.net', 'http://cdn.example.net/pool/base.qcow2'), dl


def test_a_relative_redirect_is_read_against_the_name_not_the_address(deploy):
    start = 'http://mirror.example.net/a.img'
    web = {start: (302, '/b.img')}
    node, logged = deploy(start, web)

    assert logged[-1]['status'] == 'completed', logged[-1]
    _no_loopback(node)
    assert _download(node)['seen'] == 'http://mirror.example.net/b.img'
    assert any('redirects to http://mirror.example.net/b.img' in (kw.get('log_append') or '')
               for kw in logged), logged


def test_the_pin_takes_no_loopback_address_where_the_check_takes_none(monkeypatch):
    table = {'lan.example': ['10.0.0.7'], 'lo.example': ['127.0.0.1'],
             'both.example': ['127.0.0.1', '10.0.0.7']}

    def fake_dns(host, port, *a, **kw):
        if host not in table:
            raise socket.gaierror('unknown host')
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, 0)) for ip in table[host]]
    monkeypatch.setattr(us.socket, 'getaddrinfo', fake_dns)
    kw = dict(allowed_schemes=('https', 'http'), allow_private=True, tls_verified=True)

    assert us.resolve_and_pin_url('http://lan.example/x', allow_loopback=False, **kw) == 'http://10.0.0.7/x'
    for host in ('lo.example', 'both.example'):
        with pytest.raises(us.SsrfError):
            us.resolve_and_pin_url(f'http://{host}/x', allow_loopback=False, **kw)
    # the other callers, whose targets an admin configured, keep their answer
    assert us.resolve_and_pin_url('http://lo.example/x', **kw) == 'http://127.0.0.1/x'


@pytest.mark.skipif(not __import__('shutil').which('wget'), reason='no wget here')
def test_the_real_wget_sends_the_name_to_the_pinned_address(tmp_path):
    """The command line as the deploy builds it, run by the wget of this machine against a
    server on 127.0.0.1 standing in for the checked address: the server is asked for the
    name and the path, and wget takes --check-certificate."""
    q = tpl._wget_target('http://mirror.example.net:PORT/x.img',
                         lambda u: ('http://127.0.0.1:PORT/x.img', 'mirror.example.net:PORT'))
    script = textwrap.dedent('''
        import http.server, subprocess, sys, threading
        seen = []
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.headers.get('Host'), self.path))
                self.send_response(200); self.send_header('Content-Length', '4'); self.end_headers()
                self.wfile.write(b'disk')
            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(('127.0.0.1', 0), H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        cmd = sys.argv[1].replace('PORT', str(port))
        rc = subprocess.run(cmd, shell=True, timeout=30).returncode
        print(rc, repr(seen), repr(open(sys.argv[2], 'rb').read()), port)
    ''')
    out_file = tmp_path / 'x.img'
    cmd = f"wget -q --max-redirect=0 --check-certificate -O {shlex.quote(str(out_file))} {q}"
    r = subprocess.run([sys.executable, '-I', '-c', script, cmd, str(out_file)],
                       capture_output=True, text=True, timeout=60)
    assert r.stdout.startswith('0 '), (r.stdout, r.stderr)
    port = r.stdout.split()[-1]
    assert f"[('mirror.example.net:{port}', '/x.img')]" in r.stdout, r.stdout
    assert "b'disk'" in r.stdout
