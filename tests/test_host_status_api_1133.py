"""GET /api/host/status and the host series of the exporter, stage 1 of #1133.

The route (api/host_status.py) hands out what background/host_status.py samples: the newest
sample (now) and the last 24 hours column by column (history; history=0 leaves it out).
Administrators only, and not one whom a tenant or a cluster list limits. Every instance
answers for its own host: a standby's answer is its own and is not forwarded to the active.

/api/metrics gains the same values as the families _HOST_FAMILIES (api/metrics_exporter.py):
the newest sample, one series per value, a value that could not be read has no series. The
gate of the scrape is the one it had, and behind it the host series go to a scraper that
named itself by its token only: an anonymous scrape metrics_public lets in gets none.

MK Dec 2026
"""
import json
import logging
import os
import re
import time

import pytest

import pegaprox.api.metrics_exporter as mx
from pegaprox.cli.gen_openapi import build

try:
    from pegaprox.background import host_status
except ImportError:
    # a tree without the collector: every test then fails at what it checks
    host_status = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = '/api/host/status'
T0 = 1_800_000_000
ANSWER_KEYS = {'interval', 'kept', 'instance', 'now', 'history'}
# every value its own, so that two fields swapped are seen. T0 lies in the future: a
# sample of it has no age, which is its own test. AGED is the same sample, half a minute old.
# the series that are worked out at the scrape and are no field of the sample
WORKED_OUT = {'pegaprox_host_sample_age_seconds'}
SAMPLE = {'ts': T0, 'cpu_percent': 12.5, 'cpu_count': 4, 'load1': 0.5, 'load5': 0.25, 'load15': 0.125,
          'mem_total': 1000, 'mem_available': 600, 'swap_total': 2000, 'swap_free': 1500,
          'disk_total_config': 100, 'disk_free_config': 40, 'disk_total_database': 300,
          'disk_free_database': 120, 'disk_total_logs': 500, 'disk_free_logs': 450,
          'uptime': 9999, 'process_uptime': 99, 'rss': 1234, 'open_fds': 7, 'max_fds': 4096,
          'threads': 3, 'greenlets': 11, 'sse_clients': 2, 'ws_clients': 1, 'db_bytes': 500}
HOST_PREFIXES = ('pegaprox_host_', 'pegaprox_process_', 'pegaprox_streams_active', 'pegaprox_database_bytes')
NOW = time.time()          # set again by the fixture below: a NOW from import time is old late in a suite
DASHES = '\u2010\u2011\u2012\u2013\u2014\u2015\u2212'


def _mod():
    assert host_status is not None, 'pegaprox/background/host_status.py is missing'
    return host_status


@pytest.fixture(autouse=True)
def _fresh_now():
    global NOW
    NOW = time.time()


def _aged(**change):
    """The sample, taken half a minute before the scrape."""
    return dict(SAMPLE, ts=int(NOW) - 30, **change)


@pytest.fixture
def empty(monkeypatch):
    """The history empty and the clock of the collector under the test's hand, where the
    collector is: a tree without it fails in the test that looks for it."""
    clock = [T0]
    if host_status is not None:
        monkeypatch.setattr(host_status, '_now', lambda: clock[0])
        host_status.clear()
    return clock


# --- the route --------------------------------------------------------------------------

def _admin(api, seed, name='root', **kw):
    return api.as_user(seed.user(name, role='admin', **kw))


def test_an_admin_sees_the_host_and_its_history(api, seed, empty, monkeypatch):
    mod = _mod()
    monkeypatch.setattr(mod, 'paths', lambda: {'config': None, 'database': None, 'logs': None})
    monkeypatch.setattr(mod, '_db_bytes', lambda: None)
    sample = mod.record()
    r = _admin(api, seed).get(PATH)
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert set(body) == ANSWER_KEYS
    assert body['interval'] == 60 and body['kept'] == 24 * 60
    assert set(body['instance']) == {'instance_id', 'role'}
    assert body['now'] == sample
    assert sorted(body['now']) == sorted(mod.FIELDS + ('ts',))
    columns = body['history']
    assert sorted(columns) == sorted(mod.FIELDS + ('ts',))
    assert columns['ts'] == [T0] and columns['uptime'] == [sample['uptime']]
    assert columns['disk_free_config'] == [None]
    assert all(len(column) == len(columns['ts']) for column in columns.values())


def test_before_the_first_sample_now_is_null_and_a_request_reads_nothing(api, seed, empty, monkeypatch):
    mod = _mod()

    def never(**_kw):
        raise AssertionError('a request read the host before the loop sampled')
    monkeypatch.setattr(mod, 'read', never)
    body = _admin(api, seed).get(PATH).get_json()
    assert body['now'] is None
    assert body['history']['ts'] == [] and body['history']['rss'] == []



def test_the_history_is_what_the_loop_recorded_oldest_first(api, seed, empty, monkeypatch):
    mod = _mod()
    monkeypatch.setattr(mod, 'paths', lambda: {'config': None, 'database': None, 'logs': None})
    monkeypatch.setattr(mod, '_db_bytes', lambda: None)
    for minute in range(3):
        empty[0] = T0 + 60 * minute
        mod.record()
    columns = _admin(api, seed).get(PATH).get_json()['history']
    assert columns['ts'] == [T0, T0 + 60, T0 + 120]
    samples = mod.history()
    assert columns['uptime'] == [s['uptime'] for s in samples]
    assert columns['disk_free_config'] == [None, None, None]
    assert columns['db_bytes'] == [None, None, None]


def test_history_zero_leaves_the_columns_out(api, seed, empty):
    mod = _mod()
    empty[0] += 60
    sample = mod.record()
    body = _admin(api, seed).get(PATH + '?history=0').get_json()
    assert set(body) == ANSWER_KEYS - {'history'}
    assert body['now'] == sample
    # anything but a plain 0 keeps them
    assert 'history' in _admin(api, seed).get(PATH + '?history=no').get_json()


def test_no_session_is_refused(api, empty):
    r = api.anon().get(PATH)
    assert r.status_code == 401
    assert 'now' not in r.get_data(as_text=True)


def _token(api, seed, **kw):
    """A client on a real API token of the administrator root."""
    from pegaprox.utils.auth import create_api_token
    seed.user('root', role='admin')
    made = create_api_token('root', 'ci', **kw)
    assert made.get('success'), made
    return api.anon(), {'Authorization': f"Bearer {made['token']}"}


@pytest.mark.parametrize('kw, status', [({}, 200), ({'role': 'viewer'}, 403), ({'role': 'user'}, 403),
                                         ({'role': 'viewer', 'permissions': ['metrics.view']}, 403)])
def test_an_api_token_sees_the_host_only_as_an_administrator(api, seed, empty, kw, status):
    """A token of an administrator acts under its own role: one capped to viewer or user,
    with or without metrics.view, is no administrator on this route."""
    client, headers = _token(api, seed, **kw)
    r = client.get(PATH, headers=headers)
    assert r.status_code == status, r.data
    assert ('"instance"' in r.get_data(as_text=True)) == (status == 200)


def test_now_and_history_come_from_one_look(api, seed, empty, monkeypatch):
    """A sample recorded between two looks would make now older than the last point of
    history, or newer than it: the route takes both under one lock."""
    mod = _mod()
    mod.record()
    real, looks = mod._lock, []

    class Counting:
        def __enter__(self):
            looks.append(1)
            return real.__enter__()

        def __exit__(self, *exc):
            return real.__exit__(*exc)
    monkeypatch.setattr(mod, '_lock', Counting())
    body = _admin(api, seed).get(PATH).get_json()
    assert len(looks) == 1, 'now and history came from two looks'
    assert body['now'] == mod.take(False)[0]


def test_a_user_is_refused_however_many_permissions_they_hold(api, seed, empty):
    viewer = api.as_user(seed.user('watcher', role='viewer'))
    ops = api.as_user(seed.user('ops', role='user', permissions=['admin.settings', 'metrics.view']))
    for client in (viewer, ops):
        r = client.get(PATH)
        assert r.status_code == 403, r.data
        # by the role check of the route, not by the gate behind it
        assert r.get_json().get('code') == 'INSUFFICIENT_PERMISSIONS'


@pytest.mark.parametrize('tenant, override', [('globex', {'role': 'user'}), ('default', {'role': 'viewer'})])
def test_an_admin_a_tenant_mapping_lowers_is_refused(api, seed, empty, tenant, override):
    seed.tenant('globex', ['cluster_globex'])
    client = api.as_user(seed.user('lowered', role='admin', tenant_id=tenant,
                                   tenant_permissions={tenant: override}))
    r = client.get(PATH)
    assert r.status_code == 403, r.data
    assert 'now' not in r.get_data(as_text=True)


def test_an_admin_of_a_tenant_that_lowers_them_not_sees_the_host_like_on_the_ha_routes(api, seed, empty):
    seed.tenant('globex', ['cluster_globex'])
    r = api.as_user(seed.user('gx', role='admin', tenant_id='globex')).get(PATH)
    assert r.status_code == 200, r.data


@pytest.mark.parametrize('bar', [False, 'raises'])
def test_the_bar_of_the_ha_routes_gates_the_host_too(api, seed, empty, monkeypatch, caplog, bar):
    """The second gate, behind the role check, where that one let somebody through by
    accident: a caller unconfined_admin refuses gets nothing, also when the question itself
    fails. It stands on its own, not on what the first gate answered."""
    import pegaprox.api.ha as ha_api

    def unconfined(_user, _session):
        if bar == 'raises':
            raise RuntimeError('the tenant table is away')
        return False
    monkeypatch.setattr(ha_api, 'unconfined_admin', unconfined)
    with caplog.at_level('WARNING'):
        r = _admin(api, seed).get(PATH)
    assert r.status_code == 403, r.data
    assert r.get_json().get('code') == 'HOST_STATUS_ADMIN_ONLY'
    assert 'now' not in r.get_data(as_text=True)
    assert ('could not resolve who asks' in caplog.text) == (bar == 'raises')


def test_a_standby_answers_for_its_own_host_and_forwards_nothing(api, seed, empty, monkeypatch):
    from pegaprox.core import ha
    import pegaprox.api.ha as ha_api
    monkeypatch.setattr(ha, 'is_standby', lambda: True)
    monkeypatch.setattr(ha, 'forwards_read', lambda rule, args: True)
    monkeypatch.setattr(ha, 'role', lambda: 'standby')

    def forwarded(**_kw):
        raise AssertionError('the host of a standby was asked from the active')
    monkeypatch.setattr(ha_api, 'forward_to_active', forwarded)
    sample = _mod().record()
    body = _admin(api, seed).get(PATH).get_json()
    assert body['instance']['role'] == 'standby'
    assert body['now'] == sample, 'the host this process runs on'


def test_the_answer_names_no_path(api, seed, empty, monkeypatch, tmp_path):
    mod = _mod()
    marker = tmp_path / 's3cret-place-of-the-config'
    marker.mkdir()
    monkeypatch.setattr(mod, 'paths', lambda: {'config': str(marker), 'database': None, 'logs': None})
    mod.record()
    text = _admin(api, seed).get(PATH).get_data(as_text=True)
    assert 's3cret-place' not in text and str(tmp_path) not in text
    assert json.loads(text)['now']['disk_total_config'] > 0


# --- the API document -------------------------------------------------------------------

def test_the_route_is_in_the_api_document_as_it_is_in_the_code(api):
    paths = {r.rule for r in api.app.url_map.iter_rules()}
    assert PATH in paths, 'the blueprint of the route is not registered'
    with open(os.path.join(ROOT, 'docs', 'openapi.json'), encoding='utf-8') as fh:
        doc = json.load(fh)
    live = build(api.app)[PATH]['get']
    assert PATH in doc['paths'] and set(doc['paths'][PATH]) == {'get'}, 'the committed document lacks the route'
    op = doc['paths'][PATH]['get']
    for field in ('summary', 'description', 'x-pegaprox-auth', 'x-pegaprox-roles', 'operationId'):
        assert op[field] == live[field], f'{field} of the committed document is not what the code says'
    assert op['x-pegaprox-roles'] == ['admin'] and op['x-pegaprox-auth'] == 'decorator'
    assert '\n' not in op['summary'] and len(op['summary']) <= 120
    for word in ('cpu_percent', 'history=0', 'is null, never 0', 'a standby', 'names no path',
                 'background/host_status.py'):
        assert word in op['description'], word


# --- the exporter -----------------------------------------------------------------------

_LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


def _samples(body, name):
    out = []
    for line in body.splitlines():
        if not line or line.startswith('#'):
            continue
        series, value = line.rsplit(' ', 1)
        if series.split('{', 1)[0] != name:
            continue
        labels = dict(_LABEL.findall(series.split('{', 1)[1])) if '{' in series else {}
        out.append((labels, float(value)))
    return out


def _one(body, name, /, **match):
    hits = [(lbl, v) for lbl, v in _samples(body, name) if all(lbl.get(k) == str(w) for k, w in match.items())]
    assert len(hits) == 1, f'{name} {match}: {len(hits)} samples'
    return hits[0][1]


def _scrape(api):
    r = api.anon().get('/api/metrics')
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    return r.get_data(as_text=True)


@pytest.fixture
def reads(monkeypatch):
    """The reads of the scrape at once, the gate as it is."""
    monkeypatch.setattr(mx, '_spawn', lambda fn: fn(), raising=False)
    monkeypatch.setattr(mx, '_repl_reads', {}, raising=False)
    monkeypatch.setattr(mx, '_reads_running', set(), raising=False)
    monkeypatch.setattr(mx, '_pressure_reads', {})
    monkeypatch.setattr(mx, '_pressure_absent', {})


@pytest.fixture
def gate(reads, monkeypatch):
    monkeypatch.setattr(mx, '_auth_ok', lambda: True)


def test_the_scrape_carries_the_newest_sample_of_the_host(api, gate, monkeypatch):
    mod = _mod()
    monkeypatch.setattr(mod, 'latest', _aged)
    body = _scrape(api)
    for name, field in mx._HOST_KEYS.items():
        assert _one(body, name) == float(SAMPLE[field]), f'{name} is not {field}'
    for name, prefix in mx._HOST_PLACES:
        for place in mod.PLACES:
            assert _one(body, name, place=place) == float(SAMPLE[prefix + place])
    assert _one(body, 'pegaprox_streams_active', type='sse') == 2
    assert _one(body, 'pegaprox_streams_active', type='ws') == 1
    # worked out when the scrape comes: how old the newest sample is
    assert abs(_one(body, 'pegaprox_host_sample_age_seconds') - 30) < 5


def test_a_scrape_hands_out_what_the_loop_recorded(api, gate, empty):
    sample = _mod().record()
    body = _scrape(api)
    assert _one(body, 'pegaprox_host_uptime_seconds') == float(sample['uptime'])
    assert _one(body, 'pegaprox_database_bytes') == float(sample['db_bytes'])


def test_a_value_that_could_not_be_read_has_no_series(api, gate, monkeypatch):
    monkeypatch.setattr(_mod(), 'latest', lambda: _aged(**dict.fromkeys(_mod().FIELDS, None)))
    lines = _scrape(api).splitlines()
    samples = [line for line in lines if line and not line.startswith('#') and line.startswith(HOST_PREFIXES)]
    assert len(samples) == 1 and samples[0].startswith('pegaprox_host_sample_age_seconds '), \
        'no series of a value, the age all the same'
    for name, _type, _help in mx._HOST_FAMILIES:
        assert lines.count(f'# TYPE {name} gauge') == 1, name
    monkeypatch.setattr(_mod(), 'latest', lambda: None)     # before the first sample
    assert not [line for line in _scrape(api).splitlines()
                if line and not line.startswith('#') and line.startswith(HOST_PREFIXES)]
    monkeypatch.setattr(_mod(), 'latest', lambda: dict.fromkeys(_mod().FIELDS, None) | {'ts': int(NOW) + 600})
    assert _find_samples(_scrape(api)) == [], 'a sample from the future has no age'


def _find_samples(body):
    return [line for line in body.splitlines()
            if line and not line.startswith('#') and line.startswith(HOST_PREFIXES)]


def test_each_host_series_is_one_group_with_help_and_type_before_it(api, gate, monkeypatch):
    monkeypatch.setattr(_mod(), 'latest', _aged)
    lines = _scrape(api).splitlines()
    series = [line.rsplit(' ', 1)[0] for line in lines if line and not line.startswith('#')]
    assert len(series) == len(set(series)), 'duplicate series'
    for name, _type, _help in mx._HOST_FAMILIES:
        idx = [i for i, line in enumerate(lines) if line.split('{', 1)[0].split(' ', 1)[0] == name]
        assert idx, f'{name} has no samples'
        assert idx == list(range(idx[0], idx[0] + len(idx))), f'{name} is split into several groups'
        assert lines[idx[0] - 1] == f'# TYPE {name} gauge'
        assert lines[idx[0] - 2].startswith(f'# HELP {name} ')
        assert sum(1 for line in lines if line.startswith(f'# TYPE {name} ')) == 1


def test_every_host_family_has_its_field_and_every_field_its_family():
    families = {name for name, _type, _help in getattr(mx, '_HOST_FAMILIES', ())}
    assert families, 'the exporter has no families of the host'
    named = set(getattr(mx, '_HOST_KEYS', None) or {}) | {name for name, _prefix in mx._HOST_PLACES} | \
        {name for name, _a, _b in mx._HOST_STREAMS} | WORKED_OUT
    assert families == named, (families ^ named)
    # the three places and the two streams are all that is labelled
    assert len(mx._HOST_KEYS) == len(families) - len(mx._HOST_PLACES) - len(mx._HOST_STREAMS) - len(WORKED_OUT)


def test_a_scrape_never_reads_the_host_itself(api, gate, monkeypatch):
    def never(**_kw):
        raise AssertionError('the scrape read /proc instead of the last sample')
    monkeypatch.setattr(_mod(), 'read', never)
    monkeypatch.setattr(_mod(), 'latest', _aged)
    assert _one(_scrape(api), 'pegaprox_host_cpu_percent') == 12.5


def test_a_refused_scrape_carries_no_host_series(api, monkeypatch):
    monkeypatch.setattr(mx, '_auth_ok', lambda: False)
    monkeypatch.setattr(_mod(), 'latest', lambda: dict(SAMPLE))
    r = api.anon().get('/api/metrics')
    assert r.status_code == 401
    text = r.get_data(as_text=True)
    assert 'pegaprox_host_' not in text and 'pegaprox_process_' not in text


def _public(monkeypatch, on):
    real = mx.load_server_settings
    monkeypatch.setattr(mx, 'load_server_settings', lambda: dict(real(), metrics_public=on))


def _scraper(api, seed, kind):
    """A client and the header of a real API token: of the administrator root, of an account
    whose role holds nothing but metrics.view (as #818 grants it), or of a viewer, whom the
    gate refuses."""
    from pegaprox.utils import rbac
    from pegaprox.utils.auth import create_api_token
    if kind == 'admin':
        seed.user('root', role='admin')
        made = create_api_token('root', 'ci')
    else:
        if kind == 'metrics.view':
            seed.db.conn.execute("INSERT OR REPLACE INTO custom_roles (name, permissions, description, "
                                 "tenant_id, created_at) VALUES (?,?,?,?,?)",
                                 ('scrape', json.dumps(['metrics.view']), 'scrape', '', '2026-12-01'))
            seed.db.conn.commit()
            rbac.invalidate_roles_cache()
        seed.user('prom', role='scrape' if kind == 'metrics.view' else 'viewer')
        made = create_api_token('prom', 'ci')
    assert made.get('success'), made
    return api.anon(), {'Authorization': f"Bearer {made['token']}"}


@pytest.mark.parametrize('token', [None, 'viewer'], ids=['no token', 'a token that may not scrape'])
def test_an_anonymous_scrape_metrics_public_lets_in_gets_no_host_series(api, seed, reads, monkeypatch, token):
    """metrics_public opens the scrape to anybody who reaches the port. The host series are
    not for them: GET /api/host/status shows the host to an administrator no tenant or
    cluster list limits, and an anonymous scrape is none. They get every other series, and
    the families of the host without a sample."""
    _public(monkeypatch, True)
    monkeypatch.setattr(_mod(), 'latest', _aged)
    client, headers = (api.anon(), {}) if token is None else _scraper(api, seed, token)
    r = client.get('/api/metrics', headers=headers)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    body = r.get_data(as_text=True)
    assert 'pegaprox_info{' in body, 'the other series are there'
    assert _find_samples(body) == [], 'an anonymous scrape got the host'
    for name, _type, _help in mx._HOST_FAMILIES:
        assert f'# TYPE {name} gauge' in body, name


@pytest.mark.parametrize('public', [True, False], ids=['metrics_public on', 'metrics_public off'])
@pytest.mark.parametrize('token', ['admin', 'metrics.view'])
def test_a_scraper_that_names_itself_gets_the_host_series(api, seed, reads, monkeypatch, public, token):
    """An admin token or one with metrics.view: the scrape is theirs, with metrics_public on
    as well, and the host series are in it."""
    _public(monkeypatch, public)
    monkeypatch.setattr(_mod(), 'latest', _aged)
    client, headers = _scraper(api, seed, token)
    r = client.get('/api/metrics', headers=headers)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    body = r.get_data(as_text=True)
    assert _one(body, 'pegaprox_host_cpu_percent') == 12.5
    assert _one(body, 'pegaprox_host_disk_free_bytes', place='database') == 120


@pytest.mark.parametrize('public', [True, False], ids=['metrics_public on', 'metrics_public off'])
def test_a_refused_token_is_said_once_until_its_reason_changes(api, seed, reads, monkeypatch, caplog, public):
    """With metrics_public on the token is looked at first: one whose owner is disabled or no
    longer an admin is refused on every scrape, and the scrape answers all the same. Every 15
    seconds a line would be 5 760 a day, so it is said once for the token and the reason, and
    again when the reason changes or after the token got in between."""
    _public(monkeypatch, public)
    monkeypatch.setattr(_mod(), 'latest', _aged)
    monkeypatch.setattr(mx, '_metrics_refusal_said', {}, raising=False)
    client, headers = _scraper(api, seed, 'admin')

    def scrapes(times, status):
        caplog.clear()
        for _ in range(times):
            r = client.get('/api/metrics', headers=headers)
            assert r.status_code == status, r.get_data(as_text=True)[:300]
        return [rec.getMessage() for rec in caplog.records if rec.getMessage().startswith('[metrics] rejected')]

    refused = 200 if public else 401
    with caplog.at_level(logging.WARNING):
        seed.user('root', role='admin', enabled=False)
        said = scrapes(4, refused)
        assert len(said) == 1 and 'disabled' in said[0], said
        seed.user('root', role='admin')
        assert scrapes(2, 200) == []
        seed.user('root', role='admin', enabled=False)
        said = scrapes(3, refused)
        assert len(said) == 1 and 'disabled' in said[0], 'not said again after the token got in between'
        seed.user('root', role='user')                     # enabled again, but no admin
        said = scrapes(4, refused)
        assert len(said) == 1 and 'no longer admin' in said[0], 'not said again for another reason'


@pytest.mark.parametrize('public', [True, False], ids=['metrics_public on', 'metrics_public off'])
def test_a_metrics_view_token_that_got_in_is_said_again_when_refused_again(api, seed, reads, monkeypatch,
                                                                         caplog, public):
    """A scraper whose role holds nothing but metrics.view has no admin token: it gets in by
    metrics.view, which forgets a refusal in its own place. Refused while its owner is
    disabled, in once the owner is enabled again, then disabled again: the refusal is said
    again."""
    _public(monkeypatch, public)
    monkeypatch.setattr(_mod(), 'latest', _aged)
    monkeypatch.setattr(mx, '_metrics_refusal_said', {}, raising=False)
    client, headers = _scraper(api, seed, 'metrics.view')

    def scrapes(times, status):
        caplog.clear()
        named = []
        for _ in range(times):
            r = client.get('/api/metrics', headers=headers)
            assert r.status_code == status, r.get_data(as_text=True)[:300]
            named.append(bool(_find_samples(r.get_data(as_text=True))))
        return named, [rec.getMessage() for rec in caplog.records if rec.getMessage().startswith('[metrics] rejected')]

    refused = 200 if public else 401
    with caplog.at_level(logging.WARNING):
        seed.user('prom', role='scrape', enabled=False)
        named, said = scrapes(3, refused)
        assert not any(named) and len(said) == 1 and 'disabled' in said[0], said
        seed.user('prom', role='scrape')
        named, said = scrapes(1, 200)
        assert named == [True], 'the scrape did not get in by metrics.view'
        assert said == []
        seed.user('prom', role='scrape', enabled=False)
        named, said = scrapes(2, refused)
        assert not any(named)
        assert len(said) == 1 and 'disabled' in said[0], 'not said again after the token got in by metrics.view'


def _scrape_role(seed, there):
    """The role 'scrape' of the metrics.view scraper, put back or deleted under its token."""
    from pegaprox.utils import rbac
    if there:
        seed.db.conn.execute("INSERT OR REPLACE INTO custom_roles (name, permissions, description, "
                             "tenant_id, created_at) VALUES (?,?,?,?,?)",
                             ('scrape', json.dumps(['metrics.view']), 'scrape', '', '2026-12-01'))
    else:
        seed.db.conn.execute("DELETE FROM custom_roles WHERE name = 'scrape'")
    seed.db.conn.commit()
    rbac.invalidate_roles_cache()


def test_a_token_whose_role_does_not_resolve_is_said_once_too(api, seed, reads, monkeypatch, caplog):
    """validate_api_token refuses a token whose role no longer resolves in its owner's tenant,
    on every use, before the exporter sees it. With metrics_public on the scrape is answered
    all the same, so a scraper whose role was deleted would put that line in the log every 15
    seconds. It is said once, and again after the role resolved in between; the token itself
    is refused on every scrape."""
    from pegaprox.utils import auth
    _public(monkeypatch, True)
    monkeypatch.setattr(_mod(), 'latest', _aged)
    monkeypatch.setattr(auth, '_role_refusal_said', set(), raising=False)
    client, headers = _scraper(api, seed, 'metrics.view')

    def scrapes(times):
        caplog.clear()
        named = []
        for _ in range(times):
            r = client.get('/api/metrics', headers=headers)
            assert r.status_code == 200, r.get_data(as_text=True)[:300]
            named.append(bool(_find_samples(r.get_data(as_text=True))))
        return named, [rec.getMessage() for rec in caplog.records
                       if rec.getMessage().startswith('[APIToken] refused token')]

    with caplog.at_level(logging.WARNING):
        _scrape_role(seed, False)
        named, said = scrapes(4)
        assert named == [False] * 4, 'a token whose role is gone scraped as itself'
        assert len(said) == 1 and 'does not resolve' in said[0], said
        _scrape_role(seed, True)
        named, said = scrapes(2)
        assert named == [True, True] and said == []
        _scrape_role(seed, False)
        named, said = scrapes(3)
        assert named == [False] * 3
        assert len(said) == 1, 'not said again after the role resolved in between'


def test_the_host_series_are_documented_with_the_others():
    with open(os.path.join(ROOT, 'misc', 'grafana', 'README.md'), encoding='utf-8') as fh:
        doc = fh.read()
    families = getattr(mx, '_HOST_FAMILIES', ())
    assert families, 'the exporter has no families of the host'
    for name, _type, _help in families:
        assert f'`{name}`' in doc, name
    assert 'GET /api/host/status' in doc
    # what the series may be read by, and what they say of a container, is written there
    assert 'follow the gate of the scrape' in doc and 'only to a scraper that names itself' in doc
    assert 'A scrape that only `metrics_public` lets in gets every other series and none of these' in doc
    assert 'runs in a container' in doc
    # how a mount that hangs counts, and who evaluates the expressions of the alert
    assert 'each read on a helper thread of its own, and together they are given five seconds' in doc
    assert 'a mount that hangs costs the series of its place' in doc
    assert 'PegaProx does not evaluate these expressions itself and sends no alert from them' in doc
    assert '\u2014' not in doc
