"""GET /api/clusters gives a caller held to a pool or to single guests the short record.

A row of the list comes in two shapes: eight or so fields for an account without
cluster.view (#248), and the cluster's whole configuration otherwise. The choice asked
cluster.view alone, which both built-in roles carry, so an account confined on the
cluster by a pool grant or a VM ACL row read its management address, the fallback hosts,
the nodes kept out of balancing and the transfer network in the list, while
require_unconfined refused it the same values on .../fallback-hosts, .../excluded-nodes
and .../transfer-network.

The confined caller keeps the cluster in its list, with the short record. The admin and an
account of the owning tenant without a grant of its own keep the full one. The console
opens no Proxmox VE page when the record has no host, and "Paused" is shown only for a
cluster that says it is disabled.
MK Jan 2027
"""
import types

import pytest

CLUSTER = 'cluster_1'

SHORT = {'id', 'name', 'display_name', 'group_id', 'sort_order', 'status', 'connected',
         'cluster_type', 'paused'}
# what only the full record tells: the address, a fallback host, an excluded node, the
# transfer network, a connection error naming the address
TOLD = ('10.0.0.1', '10.66.0.12', 'db-node', '10.77.0.0/24', 'timed out')


@pytest.fixture
def listed(api):
    fake = api.make_fake_manager(cluster_id=CLUSTER)
    fake.config = types.SimpleNamespace(
        name='lab-cluster', host='10.0.0.1', migration_threshold=80, check_interval=60,
        auto_migrate=False, dry_run=True, enabled=True, ha_enabled=False,
        fallback_hosts=['10.66.0.12', '10.66.0.13'], excluded_nodes=['db-node'],
        transfer_network='10.77.0.0/24')
    fake.running = True
    fake.is_connected = True
    fake.connection_error = 'Connection to 10.0.0.1 timed out'
    fake.last_run = None
    fake._original_host = '10.0.0.1'
    fake._using_api_token = False
    api.set_manager(CLUSTER, fake)

    def row(user):
        r = api.as_user(user).get('/api/clusters')
        assert r.status_code == 200, r.get_data(as_text=True)
        rows = [c for c in r.get_json() if c['id'] == CLUSTER]
        return (rows[0] if rows else None), r.get_data(as_text=True)
    return row


def _pool_viewer_of_another_tenant(seed):
    seed.tenant('acme', clusters=['cluster_2'])
    seed.tenant('globex', clusters=[CLUSTER])
    seed.pool(CLUSTER, 'shared', 'carol', ['pool.view'])
    return seed.user('carol', role='viewer', tenant_id='acme')


def _acl_user_of_the_owning_tenant(seed):
    seed.tenant('globex', clusters=[CLUSTER])
    seed.vm_acl(CLUSTER, 100, users=['portal'])
    return seed.user('portal', role='user', tenant_id='globex')


def _pool_viewer_of_the_owning_tenant(seed):
    seed.tenant('globex', clusters=[CLUSTER])
    seed.pool(CLUSTER, 'shared', 'tina', ['pool.view', 'vm.view'])
    return seed.user('tina', role='viewer', tenant_id='globex')


def _acl_viewer_of_the_default_tenant(seed):
    seed.vm_acl(CLUSTER, 100, users=['dora'])
    return seed.user('dora', role='viewer')


CONFINED = {'pool viewer of another tenant': _pool_viewer_of_another_tenant,
            'ACL user of the owning tenant': _acl_user_of_the_owning_tenant,
            'pool viewer of the owning tenant': _pool_viewer_of_the_owning_tenant,
            'ACL viewer of the default tenant': _acl_viewer_of_the_default_tenant}


@pytest.mark.parametrize('who', sorted(CONFINED))
def test_a_confined_caller_gets_the_short_record(api, seed, listed, who):
    u = CONFINED[who](seed)
    for setting in ('fallback-hosts', 'excluded-nodes'):
        r = api.as_user(u).get(f'/api/clusters/{CLUSTER}/{setting}')
        assert r.status_code == 403, (setting, r.get_data(as_text=True))

    row, body = listed(u)
    assert row is not None, 'the cluster is no longer listed'
    assert set(row) == SHORT, sorted(set(row) - SHORT)
    assert row['name'] == 'lab-cluster' and row['status'] == 'running'
    for t in TOLD:
        assert t not in body, f'the list told {t!r}'


def test_the_admin_and_the_owning_tenant_keep_the_full_record(api, seed, listed):
    seed.tenant('globex', clusters=[CLUSTER])
    # grants of somebody else on the cluster change nothing for them
    seed.pool(CLUSTER, 'shared', 'carol', ['pool.view'])
    seed.vm_acl(CLUSTER, 100, users=['portal'])
    for u in (seed.user('root', role='admin'),
              seed.user('vic', role='viewer', tenant_id='globex'),
              seed.user('ops', role='user', tenant_id='globex')):
        row, _ = listed(u)
        assert row is not None, u['username']
        assert row['host'] == '10.0.0.1'
        assert row['fallback_hosts'] == ['10.66.0.12', '10.66.0.13']
        assert row['excluded_nodes'] == ['db-node']
        assert row['transfer_network'] == '10.77.0.0/24'
        assert row['enabled'] is True


# ---------------------------------------------------------------------------
# the UI reading the short record
# ---------------------------------------------------------------------------

def _src(name):
    return open('web/src/' + name, encoding='utf-8').read()


def test_the_console_opens_no_proxmox_page_without_a_host():
    modals = _src('node_modals.js')
    body = modals[modals.index('const openInProxmox = () => {'):]
    body = body[:body.index('\n            };\n')]
    assert 'if (!proxmoxHost) return;' in body
    assert "const proxmoxHost = consoleInfo?.host || '';" in modals
    # every button that calls it is shown only with a host
    calls = [m for m in range(len(modals)) if modals.startswith('onClick={openInProxmox}', m)]
    assert len(calls) == 3
    for at in calls:
        assert '{proxmoxHost && (' in modals[at - 300:at], modals[at - 300:at]


def test_paused_is_shown_for_a_disabled_cluster_only():
    dash = _src('dashboard.js')
    assert '{cluster.enabled === false && (' in dash
    assert '{!cluster.enabled && (' not in dash
