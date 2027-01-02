"""The name check of the cluster routes parses no body of a caller nobody signed in.

refuse_odd_route_arguments looks at the names a cluster route takes from its query and body
(test_request_values_are_names.py), and it runs before require_auth. It parsed the form or
JSON body of anyone: a 10 MB form of five million empty fields held the event loop for 17 s,
a JSON string of lone surrogates for more than one, and only then came the 401, which needs
no body at all. Now a body is read only with an API token or a session that holds, looked up
as require_auth does; the query string is still checked for everyone.
MK Jan 2027
"""
import pytest

from test_request_values_are_names import _context

URL = '/api/clusters/cluster_1/vms/pve-01/qemu/100/migrate'
FORM = 'application/x-www-form-urlencoded'


@pytest.fixture
def quiet(api, monkeypatch):
    monkeypatch.setattr('pegaprox.app._check_api_rate_limit', lambda ip: True)
    api.set_manager('cluster_1', api.make_fake_manager(cluster_id='cluster_1'))


def _parsed(request):
    """Whether the hooks parsed the body of `request`."""
    return 'form' in request.__dict__ or request.__dict__.get('_cached_json', (None, None)) != (None, None)


def _hooks(api, headers=None, **kw):
    with _context(api.app, URL, 'POST', **kw) as request:
        request.environ.update({f"HTTP_{k.upper().replace('-', '_')}": v for k, v in (headers or {}).items()})
        rv = api.app.preprocess_request()
        return (None if rv is None else api.app.make_response(rv).status_code), _parsed(request)


@pytest.mark.parametrize('headers', [
    None,
    {'X-Session-ID': 'made-up-session'},
    {'Cookie': 'session_id=made-up-session'},
    {'Authorization': 'Bearer pgx_made-up-token'},
], ids=['nothing', 'session header', 'session cookie', 'api token'])
@pytest.mark.parametrize('body', [
    {'data': 'target=n2%2Fqemu&' + '%&' * 1000, 'content_type': FORM},
    {'json_body': {'target': 'n2/qemu?'}},
], ids=['form', 'json'])
def test_the_body_of_a_caller_nobody_signed_in_is_not_parsed(api, quiet, headers, body):
    status, parsed = _hooks(api, headers, **body)
    assert not parsed, 'the hook parsed the body of a caller nobody signed in'
    assert status is None


def test_the_caller_gets_the_401_not_the_name_check(api, quiet):
    c = api.anon()
    for r in (c.post(URL, data='target=n2%2Fqemu', content_type=FORM), c.post(URL, json={'target': 'n2/qemu?'})):
        assert r.status_code == 401, r.get_data(as_text=True)
    # the query string is looked at for everyone, as before
    r = c.post(URL + '?node=n1/qemu', json={'target': 'pve-02'})
    assert r.status_code == 400 and r.get_json() == {'error': 'Invalid node name'}


def test_a_session_or_a_token_that_holds_has_its_body_checked(api, seed, quiet):
    from pegaprox.utils.auth import create_api_token
    sid = api.as_user(seed.user('hook_adm', role='admin')).session_id
    token = create_api_token('hook_adm', 'hook-check')['token']
    for headers in ({'X-Session-ID': sid}, {'Cookie': f'session_id={sid}'}, {'Authorization': f'Bearer {token}'}):
        for body in ({'data': 'target=n2%2Fqemu', 'content_type': FORM}, {'json_body': {'target': 'n2/qemu?'}}):
            assert _hooks(api, headers, **body) == (400, True), (headers, body)


def test_every_cluster_route_that_takes_a_body_is_behind_require_auth(api):
    """What the hook leaves unread reaches a route only behind the sign-in check."""
    open_ = []
    for rule in api.app.url_map.iter_rules():
        if not rule.rule.startswith('/api/clusters/<cluster_id>/') or getattr(rule, 'websocket', False):
            continue
        if not (rule.methods - {'GET', 'HEAD', 'OPTIONS'}):
            continue
        view = api.app.view_functions[rule.endpoint]
        if getattr(view, '_pp_auth', None) is None:
            open_.append(rule.rule)
    assert open_ == [], open_
