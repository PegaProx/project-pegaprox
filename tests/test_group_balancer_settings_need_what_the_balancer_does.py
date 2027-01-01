"""admin.groups alone does not set the cross-cluster balancer of a group.

PUT /api/cluster-groups/<id> was open to admin.groups (the name and color of a folder,
which clusters sit in it) and wrote the cross_cluster_* columns in the same statement.
Those columns drive a background loop that has no caller: with the clusters' own
credentials it migrates a running guest of one member to another cluster and deletes it
at the source, every interval. Asked for directly that move is vm.migrate and vm.delete
(POST /api/cross-cluster-migrate); one run of the balancer, and the balancer of a single
cluster, are cluster.config. A viewer with admin.groups turned it on and had the guests
of a shared cluster carried over to a cluster only its own tenant has.

Changing a balancer setting now takes all three, and so does adding a cluster to a group
whose balancer is live; a caller confined to some guests of a member does not, whatever
it holds. The dialogs post every field on each save, so a save that leaves the balancer
as it was, or only switches it off, is still admin.groups'. Its numbers are checked.
MK Jan 2027
"""
import pytest

_MOVES = ['cluster.config', 'vm.migrate', 'vm.delete']
_LIVE = {'cross_cluster_lb_enabled': True, 'cross_cluster_dry_run': False}


@pytest.fixture
def estate(api, seed):
    seed.tenant('tenant_a', clusters=['cluster_1', 'cluster_2'])
    db = seed.db
    for cid in ('cluster_1', 'cluster_2'):
        api.set_manager(cid, api.make_fake_manager(cid))
        db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                      VALUES (?, ?, '10.0.0.1', 'root@pam', 'x')''', (cid, cid))
    db.execute('''INSERT INTO cluster_groups (id, name, description, color, tenant_id,
                  sort_order, created_at, updated_at)
                  VALUES ('g_a', 'Tenant A', '', '#fff', 'tenant_a', 0, '2026-01-01', '2026-01-01')''')
    db.execute("UPDATE clusters SET group_id = 'g_a' WHERE id = 'cluster_1'")
    return db


def _group(db):
    return dict(db.query_one("SELECT * FROM cluster_groups WHERE id = 'g_a'"))


def _folders(seed):
    return seed.user('fay', role='viewer', tenant_id='tenant_a', permissions=['admin.groups'])


def _operator(seed):
    return seed.user('oz', role='viewer', tenant_id='tenant_a', permissions=['admin.groups'] + _MOVES)


def _save(api, user, body):
    return api.as_user(user).put('/api/cluster-groups/g_a', json=body)


@pytest.mark.parametrize('setting', [
    {'cross_cluster_lb_enabled': True},
    {'cross_cluster_dry_run': False},
    {'cross_cluster_threshold': 5},
    {'cross_cluster_interval': 120},
    {'cross_cluster_target_storage': 'ceph'},
    {'cross_cluster_target_bridge': 'vmbr9'},
    {'cross_cluster_max_migrations': 9},
    {'cross_cluster_include_containers': True},
    {'cross_cluster_threshold': -5},
    {'cross_cluster_interval': 'soon'},
])
def test_admin_groups_alone_changes_no_balancer_setting(api, seed, estate, setting):
    before = _group(estate)
    r = _save(api, _folders(seed), dict(setting, name='renamed'))

    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'MISSING_PERMISSION'
    assert _group(estate) == before, 'the refused save was stored'


@pytest.mark.parametrize('held', [_MOVES[:1], _MOVES[:2], _MOVES[1:]])
def test_each_of_the_three_is_asked(api, seed, estate, held):
    user = seed.user('pat', role='viewer', tenant_id='tenant_a', permissions=['admin.groups'] + held)
    r = _save(api, user, _LIVE)

    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json()['required'] in _MOVES and r.get_json()['required'] not in held
    assert not _group(estate)['cross_cluster_lb_enabled']


def test_the_refusal_is_audited(api, seed, estate):
    _save(api, _folders(seed), _LIVE)
    assert estate.query("SELECT id FROM audit_log WHERE action = 'cluster_group.update_denied'")


def test_the_dialog_still_saves_the_folder_with_admin_groups(api, seed, estate):
    """The whole row sent back as the dialog's form holds it, with a new name and color."""
    g = _group(estate)
    body = {'name': 'renamed', 'color': '#123456',
            'cross_cluster_lb_enabled': bool(g['cross_cluster_lb_enabled']),
            'cross_cluster_threshold': str(g['cross_cluster_threshold']),
            'cross_cluster_interval': g['cross_cluster_interval'],
            'cross_cluster_dry_run': bool(g['cross_cluster_dry_run']),
            'cross_cluster_target_storage': g['cross_cluster_target_storage'],
            'cross_cluster_target_bridge': g['cross_cluster_target_bridge'],
            'cross_cluster_max_migrations': g['cross_cluster_max_migrations'],
            'cross_cluster_include_containers': bool(g['cross_cluster_include_containers'])}
    r = _save(api, _folders(seed), body)

    assert r.status_code == 200, r.get_data(as_text=True)
    after = _group(estate)
    assert (after['name'], after['color']) == ('renamed', '#123456')
    assert {k: v for k, v in after.items() if k.startswith('cross_cluster_')} == \
           {k: v for k, v in g.items() if k.startswith('cross_cluster_')}


def test_admin_groups_alone_switches_a_live_balancer_off(api, seed, estate):
    assert _save(api, _operator(seed), _LIVE).status_code == 200
    assert _save(api, _folders(seed), {'cross_cluster_dry_run': True}).status_code == 200
    assert _group(estate)['cross_cluster_dry_run'] == 1
    assert _save(api, _folders(seed), {'cross_cluster_lb_enabled': False}).status_code == 200
    assert _group(estate)['cross_cluster_lb_enabled'] == 0
    # off together with another change is a change all the same
    r = _save(api, _folders(seed), {'cross_cluster_lb_enabled': False, 'cross_cluster_threshold': 5})
    assert r.status_code == 403


def test_who_may_move_the_guests_sets_the_balancer(api, seed, estate):
    r = _save(api, _operator(seed), dict(_LIVE, cross_cluster_target_storage='ceph'))

    assert r.status_code == 200, r.get_data(as_text=True)
    g = _group(estate)
    assert (g['cross_cluster_lb_enabled'], g['cross_cluster_dry_run'], g['cross_cluster_target_storage']) == \
           (1, 0, 'ceph')


def test_confined_in_a_member_sets_no_balancer(api, seed, estate):
    """Holds all three, but reaches one guest of the member only: the balancer takes any of them."""
    cora = seed.user('cora', role='viewer', tenant_id='tenant_a', permissions=['admin.groups'] + _MOVES)
    seed.vm_acl('cluster_1', 100, ['cora'])
    before = _group(estate)
    r = _save(api, cora, dict(_LIVE, name='renamed'))

    assert r.status_code == 403, r.get_data(as_text=True)
    assert _group(estate) == before, 'the refused save was stored'
    # renaming the folder is untouched by this: that much is admin.groups
    assert _save(api, cora, {'name': 'renamed'}).status_code == 200
    assert _group(estate)['name'] == 'renamed'


@pytest.mark.parametrize('body, field', [
    ({'cross_cluster_threshold': -1}, 'cross_cluster_threshold'),
    ({'cross_cluster_threshold': 101}, 'cross_cluster_threshold'),
    ({'cross_cluster_interval': 0}, 'cross_cluster_interval'),
    ({'cross_cluster_interval': 30.5}, 'cross_cluster_interval'),
    ({'cross_cluster_max_migrations': 0}, 'cross_cluster_max_migrations'),
    ({'cross_cluster_max_migrations': 'many'}, 'cross_cluster_max_migrations'),
])
def test_a_number_out_of_range_is_a_400(api, seed, estate, body, field):
    before = _group(estate)
    r = _save(api, _operator(seed), body)

    assert r.status_code == 400, r.get_data(as_text=True)
    assert r.get_json()['field'] == field
    assert _group(estate) == before


def test_a_number_stored_from_before_does_not_stop_a_rename(api, seed, estate):
    estate.execute("UPDATE cluster_groups SET cross_cluster_interval = 10 WHERE id = 'g_a'")
    g = _group(estate)
    r = _save(api, _folders(seed), {'name': 'renamed', 'cross_cluster_interval': g['cross_cluster_interval']})
    assert r.status_code == 200, r.get_data(as_text=True)


def _assign(api, user, cid='cluster_2'):
    return api.as_user(user).put(f'/api/clusters/{cid}/group', json={'group_id': 'g_a'})


def _group_of(db, cid='cluster_2'):
    return db.query_one("SELECT group_id FROM clusters WHERE id = ?", (cid,))['group_id']


def test_admin_groups_alone_adds_no_cluster_to_a_live_balancer(api, seed, estate):
    assert _save(api, _operator(seed), _LIVE).status_code == 200
    r = _assign(api, _folders(seed))

    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'MISSING_PERMISSION'
    assert _group_of(estate) is None, 'the cluster joined the live group: its guests can be moved now'
    assert estate.query("SELECT id FROM audit_log WHERE action = 'cluster.group_assign_denied'")
    assert _assign(api, _operator(seed)).status_code == 200
    assert _group_of(estate) == 'g_a'


def test_confined_on_a_member_joins_no_cluster_to_a_live_balancer(api, seed, estate):
    """The joining cluster is whole to the caller, a member it holds one guest of is not:
    the balancer would pull that member's guests onto the cluster it adds."""
    cora = seed.user('cora', role='viewer', tenant_id='tenant_a', permissions=['admin.groups'] + _MOVES)
    seed.vm_acl('cluster_1', 100, ['cora'])
    assert _save(api, _operator(seed), _LIVE).status_code == 200

    r = _assign(api, cora)
    assert r.status_code == 403, r.get_data(as_text=True)
    assert _group_of(estate) is None


@pytest.mark.parametrize('balancer', [{}, {'cross_cluster_lb_enabled': True, 'cross_cluster_dry_run': True}])
def test_a_folder_that_moves_nothing_takes_clusters_as_before(api, seed, estate, balancer):
    assert _save(api, _operator(seed), balancer).status_code == 200
    r = _assign(api, _folders(seed))

    assert r.status_code == 200, r.get_data(as_text=True)
    assert _group_of(estate) == 'g_a'


def test_another_tenants_group_is_still_missing(api, seed, estate):
    seed.tenant('tenant_b', clusters=[])
    bo = seed.user('bo', role='viewer', tenant_id='tenant_b', permissions=['admin.groups'] + _MOVES)
    assert _save(api, bo, _LIVE).status_code == 404
