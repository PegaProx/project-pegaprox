"""A refused ACME order or finalize hands back the reason of the CA, not its whole answer,
and the RFC 2136 nameserver is no link-local or metadata address.

"Order failed" and "Finalize failed" put the whole JSON object of a refusal without a
detail into the message. A directory that named an internal url as newOrder or finalize
got that host's error body back through the route, instance names and all. Both say the
detail of a problem document now, else the HTTP status, as the other steps do.

The nameserver and port of the RFC 2136 DNS-01 update went to dns.query.tcp as stored,
with no look at the address. The LAN and this host stay open, as a nameserver sits there
as a rule; link-local, where the cloud metadata services answer, is refused before any
connection is made. MK Jan 2027
"""
import pytest

from pegaprox.core import acme

DOMAIN = 'pp.example.com'
FINALIZE = 'https://ca.example/finalize/1'
INTERNAL = {'error': 'sign in first', 'service': 'billing', 'instance': 'prod-7f3e91c2'}


class _Resp:
    def __init__(self, status, js=None, headers=None):
        self.status_code = status
        self.text = ''
        self._js = js
        self.headers = headers or {}

    def json(self):
        if self._js is None:
            raise ValueError('not json')
        return self._js

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


def _create_order(tmp_path, monkeypatch, order_answer):
    directory = {'newNonce': 'https://ca.example/nonce', 'newAccount': 'https://ca.example/acct',
                 'newOrder': 'https://ca.example/order'}
    answers = {
        'https://ca.example/acct': _Resp(201, headers={'Replay-Nonce': 'n2', 'Location': 'https://ca.example/acct/1'}),
        'https://ca.example/order': order_answer,
    }

    def plain(method, url, json=None, **kw):
        if method == 'GET':
            return _Resp(200, js=directory)
        if method == 'HEAD':
            return _Resp(200, headers={'Replay-Nonce': 'n1'})
        return answers[url]

    monkeypatch.setattr('pegaprox.utils.url_security.sanitize_outbound_url', lambda url, **kw: url)
    monkeypatch.setattr(acme, '_guard_acme_url', lambda url: url)
    monkeypatch.setattr(acme, '_acme_allow_private', lambda: False)
    monkeypatch.setattr(acme, '_acme_request', plain)
    return acme._create_order(DOMAIN, 'ops@example.com', str(tmp_path), directory_url='https://ca.example/dir')


@pytest.mark.parametrize('answer,message', [
    (_Resp(401, js=INTERNAL), 'Order failed: HTTP 401'),
    (_Resp(302, js=INTERNAL), 'Order failed: HTTP 302'),
    (_Resp(400, js={'type': 'urn:ietf:params:acme:error:rejectedIdentifier', 'detail': 'no such name'}),
     'Order failed: no such name (HTTP 400)'),
    (_Resp(503), 'Order failed: HTTP 503'),
])
def test_a_refused_order_says_the_reason_of_the_ca_only(tmp_path, monkeypatch, answer, message):
    res = _create_order(tmp_path, monkeypatch, answer)
    assert res == {'success': False, 'message': message}


@pytest.mark.parametrize('answer,message', [
    (_Resp(500, js=INTERNAL), 'Finalize failed: HTTP 500'),
    (_Resp(403, js={'type': 'urn:ietf:params:acme:error:badCSR', 'detail': 'key too small'}),
     'Finalize failed: key too small (HTTP 403)'),
])
def test_a_refused_finalize_says_the_reason_of_the_ca_only(tmp_path, monkeypatch, answer, message):
    monkeypatch.setattr(acme, '_signed_request', lambda url, *a, **kw: answer)
    res = acme._finalize_order(DOMAIN, str(tmp_path), {'finalize': FINALIZE}, 'https://ca.example/order/1',
                               None, 'n1', 'https://ca.example/acct/1')
    assert res == {'success': False, 'message': message}


RFC2136 = {'zone': 'example.com', 'key_name': 'acme-key', 'secret': 'c2VjcmV0LXRzaWcta2V5',
           'algorithm': 'hmac-sha256', 'port': 53}


@pytest.fixture
def dialled(monkeypatch):
    pytest.importorskip('dns.query')
    import dns.query
    seen = []
    monkeypatch.setattr(dns.query, 'tcp', lambda update, where, port=53, timeout=None: seen.append((where, port)))
    return seen


@pytest.mark.parametrize('nameserver', ['169.254.169.254', 'fe80::1', '::ffff:169.254.169.254'])
def test_a_link_local_nameserver_is_refused_before_it_is_dialled(dialled, nameserver):
    res = acme._rfc2136_update(dict(RFC2136, nameserver=nameserver), '_acme-challenge.pp.example.com', 'v')
    assert res['success'] is False and 'link-local' in res['message'], res
    assert dialled == []


@pytest.mark.parametrize('nameserver', ['10.0.0.53', '192.168.1.1', '127.0.0.1', '9.9.9.9'])
def test_a_nameserver_on_the_lan_or_this_host_is_still_dialled(dialled, nameserver):
    res = acme._rfc2136_update(dict(RFC2136, nameserver=nameserver), '_acme-challenge.pp.example.com', 'v')
    assert res == {'success': True}, res
    assert dialled == [(nameserver, 53)]
