"""A row of power or cost rates gives its note, author and save time to the cluster's operators.

Next to the figures a rates row holds a free-text note, the time of the last save and the
login of the account that made it. The rates list, the single row, the summary and the
per-VM table sent the row as stored, so a viewer of another tenant holding one guest of
the cluster by VM ACL learnt who operates it and what they wrote down, and any account at
all learnt the same of the administrator from the shared '__default__' row. The power host
profiles, with the same three fields, refuse a confined caller (require_unconfined).
helpers.rates_for_caller keeps the figures for everyone costed with them, the three fields
for a caller not confined in the row's cluster, and on the default row for an administrator.

NS Jan 2027
"""
import pytest

import pegaprox.api.costs as costs

from test_power_host_profiles_965 import _cluster, _snap, _vm

AUTHOR = ('notes', 'updated_at', 'updated_by')
BLANK = ('', None, '')
KINDS = {'power': ('power_rates', 'kwh_price', 'power'), 'cost': ('cost_rates', 'cpu_per_core_h', 'costs')}


def _seed_rate(seed, table, figure, cluster_id, by):
    seed.db.execute(
        f"INSERT OR REPLACE INTO {table} (cluster_id, {figure}, notes, updated_at, updated_by) "
        f"VALUES (?, ?, ?, ?, ?)", (cluster_id, 0.21, f'note of {by}', '2026-01-01T00:00:00', by))


def _world(api, seed, kind):
    table, figure, _ = KINDS[kind]
    _seed_rate(seed, table, figure, 'cluster_1', 'greta')
    _seed_rate(seed, table, figure, '__default__', 'root')
    seed.tenant('globex', clusters=['cluster_1'])
    seed.tenant('acme', clusters=[])
    seed.vm_acl('cluster_1', 100, ['alice'])
    api.set_manager('cluster_1', api.make_fake_manager(cluster_id='cluster_1', get_vm_resources=[]))
    return figure


def _author(rates):
    return tuple(rates.get(k) for k in AUTHOR)


def _answers(client, kind):
    """{where: rates} of every answer that carries a rates row; no history is stored."""
    summary = KINDS[kind][2]
    out = {}
    r = client.get(f'/api/{kind}/rates')
    assert r.status_code == 200, r.get_data(as_text=True)
    for row in r.get_json()['rates']:
        out['list ' + row['cluster_id']] = row
    for path in (f'/api/{kind}/rates/cluster_1', f'/api/{kind}/rates/__default__',
                 f'/api/clusters/cluster_1/{summary}/summary', f'/api/clusters/cluster_1/{summary}/per-vm'):
        r = client.get(path)
        assert r.status_code == 200, (path, r.get_data(as_text=True))
        body = r.get_json()
        out[path] = body.get('rates', body)
    return out


@pytest.mark.parametrize('kind', sorted(KINDS))
def test_a_guests_holder_from_another_tenant_reads_the_figures_only(api, seed, kind):
    figure = _world(api, seed, kind)
    alice = seed.user('alice', role='viewer', tenant_id='acme')
    answers = _answers(api.as_user(alice), kind)
    assert 'list cluster_1' not in answers
    for where, rates in answers.items():
        assert _author(rates) == BLANK, (where, rates)
        assert rates[figure] == 0.21, (where, rates)


@pytest.mark.parametrize('kind', sorted(KINDS))
def test_the_clusters_operator_reads_its_own_note_but_not_the_administrators(api, seed, kind):
    _world(api, seed, kind)
    greta = seed.user('greta', role='user', tenant_id='globex')
    for where, rates in _answers(api.as_user(greta), kind).items():
        if rates['cluster_id'] == '__default__':
            assert _author(rates) == BLANK, (where, rates)
        else:
            assert _author(rates) == ('note of greta', '2026-01-01T00:00:00', 'greta'), (where, rates)


@pytest.mark.parametrize('kind', sorted(KINDS))
def test_an_administrator_reads_every_note(api, seed, kind):
    _world(api, seed, kind)
    root = seed.user('root', role='admin', tenant_id='default')
    for where, rates in _answers(api.as_user(root), kind).items():
        by = 'root' if rates['cluster_id'] == '__default__' else 'greta'
        assert _author(rates) == (f'note of {by}', '2026-01-01T00:00:00', by), (where, rates)


@pytest.mark.parametrize('kind', sorted(KINDS))
def test_the_reports_over_a_history_carry_the_rates_the_same_way(api, seed, monkeypatch, kind):
    figure = _world(api, seed, kind)
    history = [_snap(i * 300, {'100': _vm('n1', 50.0), '101': _vm('n1', 0.0)}) for i in range(2)]
    _cluster(api, monkeypatch, snaps=history)
    monkeypatch.setattr(costs, '_load_history', lambda *a, **k: history)
    alice = seed.user('alice', role='viewer', tenant_id='acme')
    greta = seed.user('greta', role='user', tenant_id='globex')
    for user, author in ((alice, BLANK), (greta, ('note of greta', '2026-01-01T00:00:00', 'greta'))):
        for table in ('summary', 'per-vm'):
            r = api.as_user(user).get(f'/api/clusters/cluster_1/{KINDS[kind][2]}/{table}?days=1')
            assert r.status_code == 200, r.get_data(as_text=True)
            body = r.get_json()
            assert body['enough_data'] is True, body
            assert _author(body['rates']) == author, (user['username'], table, body['rates'])
            assert body['rates'][figure] == 0.21, (table, body['rates'])


def test_an_account_with_no_cluster_reads_no_author_on_the_default(api, seed):
    _world(api, seed, 'power')
    seed.tenant('initech', clusters=[])
    ivan = seed.user('ivan', role='viewer', tenant_id='initech')
    for kind in KINDS:
        table, figure, _ = KINDS[kind]
        _seed_rate(seed, table, figure, '__default__', 'root')
        rows = api.as_user(ivan).get(f'/api/{kind}/rates').get_json()['rates']
        assert [(r['cluster_id'], _author(r)) for r in rows] == [('__default__', BLANK)]
        r = api.as_user(ivan).get(f'/api/{kind}/rates/__default__')
        assert r.status_code == 200 and _author(r.get_json()) == BLANK
        assert r.get_json()[figure] == 0.21
        assert api.as_user(ivan).get(f'/api/{kind}/rates/cluster_1').status_code == 403
