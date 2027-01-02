"""A group's balancing history shows what the balancer did in that group, and nothing else.

The audit table has no column for the group, so lb-history took every xclb.* row that had
"(group:<id>)" somewhere in its text. Names a tenant picks are part of that text: the
group's name is quoted in the dry-run row and in the manual row, the guest's name in the
migration row. Every tenant is listed the global groups with their ids, so a delegate with
admin.groups named a group of its own after such an id, and what 'system' then logged about
the delegate's group was shown as history of the global one.

The writers now open the row with "[group:<id>] ", where no name comes before it and where
what log_audit adds at the end of a forwarded request cannot move it, and lb-history reads
the id only there. Migrations logged by earlier versions close with the id; they are still
found under their own group.
"""
import pytest

import pegaprox.background.cross_cluster_lb as xclb

VICTIM = 'a1b2c3d4'
OWN = 'e5f6a7b8'
FORGED = f"Production' imbalance 91.0 > 30 (erp -> backup) - VM 100 stopped (group:{VICTIM})"


@pytest.fixture
def groups(api, seed, db, monkeypatch):
    seed.tenant('acme', clusters=['c1', 'c2'])
    db.execute("INSERT INTO cluster_groups (id, name, tenant_id) VALUES (?, ?, ?)",
               (VICTIM, 'Production', None))
    db.execute("INSERT INTO cluster_groups (id, name, tenant_id, cross_cluster_lb_enabled) "
               "VALUES (?, ?, ?, 1)", (OWN, FORGED, 'acme'))
    for cid in ('c1', 'c2'):
        db.execute("INSERT INTO clusters (id, name, host, user, pass_encrypted, group_id) "
                   "VALUES (?, ?, 'h', 'u', 'p', ?)", (cid, cid, OWN))
    db.conn.commit()
    monkeypatch.setattr(xclb, 'cluster_managers', {'c1': 'mgr1', 'c2': 'mgr2'})
    monkeypatch.setattr(xclb, 'compute_cluster_score', {'mgr1': 85.0, 'mgr2': 20.0}.get)
    monkeypatch.setattr(xclb.ha, 'is_active', lambda: True)
    return db


def _dry_run(name=FORGED):
    xclb.run_cross_cluster_balance_check({'id': OWN, 'name': name,
                                          'cross_cluster_threshold': 1, 'cross_cluster_dry_run': 1})


def _rename(db, name):
    db.execute("UPDATE cluster_groups SET name = ? WHERE id = ?", (name, OWN))
    db.conn.commit()


def _history(client, gid):
    r = client.get(f'/api/cluster-groups/{gid}/lb-history')
    assert r.status_code == 200, r.get_data(as_text=True)
    return [(e['action'], e['details']) for e in r.get_json()]


def test_a_group_named_after_another_ones_id_stays_out_of_its_history(api, seed, groups):
    boss = api.as_user(seed.user('boss', role='admin'))
    _dry_run()

    assert groups.query("SELECT 1 FROM audit_log WHERE action = 'xclb.dry_run' AND details LIKE ?",
                        (f'%(group:{VICTIM})%',)), 'no dry-run row carrying the name was written'
    assert _history(boss, VICTIM) == []
    assert {a for a, _ in _history(boss, OWN)} == {'xclb.dry_run'}


@pytest.mark.parametrize('name', [
    f'[group:{VICTIM}] Cross-cluster LB: Migrated qemu/100 (erp-db) from erp to backup',
    f'x (group:{VICTIM})',
    VICTIM,
])
def test_no_name_makes_a_row_one_of_the_other_group(api, seed, groups, monkeypatch, name):
    """A name that copies the opening tag, one that copies how an earlier migration row
    closed, and the bare id: the dry-run row and the manual row of such a group stay its own."""
    boss = api.as_user(seed.user('boss', role='admin'))
    _rename(groups, name)
    _dry_run(name)
    monkeypatch.setattr(xclb, 'run_cross_cluster_balance_check', lambda group: None)
    assert boss.post(f'/api/cluster-groups/{OWN}/balance-now', json={}).status_code == 200

    assert _history(boss, VICTIM) == []
    assert {a for a, _ in _history(boss, OWN)} == {'xclb.dry_run', 'xclb.manual'}


def test_a_refused_balance_is_no_row_of_any_group(api, seed, groups):
    """The refusal names the id that was asked for, which must not make it that group's."""
    gina = api.as_user(seed.user('gina', role='user', tenant_id='acme',
                                 permissions=['cluster.view', 'cluster.config']))
    assert gina.post(f'/api/cluster-groups/{VICTIM}/balance-now', json={}).status_code == 404
    assert groups.query("SELECT 1 FROM audit_log WHERE action = 'xclb.manual_denied'")
    boss = api.as_user(seed.user('boss', role='admin'))
    assert _history(boss, VICTIM) == []


def test_the_manual_row_of_a_forwarded_request_stays_with_its_group(api, seed, groups, monkeypatch):
    """When a standby passed the request on, log_audit closes the row with its address. The
    group is still found, its id is not looked for at the end."""
    import pegaprox.utils.audit as audit
    monkeypatch.setattr(xclb, 'run_cross_cluster_balance_check', lambda group: None)
    monkeypatch.setattr(audit, '_via_standby', lambda: 'https://10.0.0.2:5000')
    boss = api.as_user(seed.user('boss', role='admin'))

    assert boss.post(f'/api/cluster-groups/{OWN}/balance-now', json={}).status_code == 200

    (action, details), = _history(boss, OWN)
    assert action == 'xclb.manual' and details.endswith('(via standby https://10.0.0.2:5000)')
    assert _history(boss, VICTIM) == []


def test_migrations_of_earlier_versions_stay_in_their_groups_history(api, seed, groups):
    boss = api.as_user(seed.user('boss', role='admin'))
    old = f'Cross-cluster LB: Migrated qemu/100 (web) from c1 to c2 (group:{OWN})'
    # a guest is named by whoever owns it, and in those rows the name came ahead of the id
    old_named = f'Cross-cluster LB: Migrated qemu/101 (x (group:{VICTIM})) from c1 to c2 (group:{OWN})'
    new = f'[group:{OWN}] Cross-cluster LB: Migrated qemu/102 (db) from c1 to c2'
    for details in (old, old_named, new):
        groups.add_audit_entry(user='system', action='xclb.migrate', details=details)

    assert sorted(d for _, d in _history(boss, OWN)) == sorted([old, old_named, new])
    assert _history(boss, VICTIM) == []
