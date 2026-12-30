"""The central gate of an Incus cluster (core/incus_routes.py, app.refuse_odd_route_arguments):
every route of /api/clusters/<cluster_id> that is not in INCUS_ENDPOINTS answers 400
NOT_ON_INCUS before it runs, the listed ones run and never end in a 500.

Walked over the url_map of the real app with a real IncusManager on the protocol fake. The
walk is checked first against a regression planted on purpose: a PVE route let through the
gate has to show up as a failure, or the walk proves nothing.

Phase 2 lists the writes: with the empty bodies of the walk none of them may reach Incus.
The template list reads the catalogue of the image remote, which the walk puts in place
instead of reading images.linuxcontainers.org; the terminal socket runs with a page that
says nothing (the test client has no socket to hand flask-sock).

Phase 3a lists the moves, maintenance, a member's update over SSH, the rolling run and
backups. The cluster row of the walk has no SSH key: nothing is dialled, and a dial would
fail the walk. The rolling run is the one route that starts something with an empty body:
it is walked on its own, its worker waited for and cancelled.

Phase 3b lists the projects as pools with their grants and limits, the healing status and
its threshold, the balancer with its excluded members and guests, and the SPICE console.
The excluded members are a column of the cluster's own row: walked with the entry. Balance
Now runs a check on the walk's one member, which finds nothing to move; the SPICE socket
refuses the walk's session id before Incus is asked.

Phase 4a lists the two moves of storage inside the cluster: Move Disk of a guest's root disk
and the move of a custom volume. With the walk's empty bodies both are refused by their Incus
arm before anything is read; the moves to other clusters are global routes the gate does not
cover.

Phase 4b lists the administration of profiles, projects and their limits, the rotation of
PegaProx's client certificate, a member's hardware, and the parity routes: costs, a guest's
migration history, topology, the SSH re-pin, drift and the read-only compliance check and CVE
scan. The empty bodies and the names x1 of the walk are refused before anything is written;
the re-pin drops the pins of the walk's member from a known_hosts file of the test, and the
compliance check and the CVE scan of the member find no SSH key and dial nothing.

Phase 4c lists the DNS, the hosts file and the timezone of a member over SSH. The walk's
member has no SSH key: the reads answer 409 INCUS_NO_SSH_KEY and dial nothing, and the
changes with the empty body are refused before that (no server, no digest). The network
config of a member stays refused by the gate.

MK Dec 2026 (#542)
"""
import contextlib
import json
import re
import time
from unittest import mock

import flask_sock
import paramiko
import pytest
import simple_websocket

import pegaprox.globals as ppglobals
from _incus_env import stop_incus_managers, store, trusted_identity, manager_from_db
from _incus_fake import IncusFake
from pegaprox.core import incus_catalog, incus_routes, rolling_runs
from pegaprox.core.config import save_config
from pegaprox.utils import ssh_security
from test_ha_api import _admin

CID = 'inc0gate'
_ARG = re.compile(r'<(?:(\w+)(?:\([^)]*\))?:)?(\w+)>')
# the arguments a route takes, as a request of the UI would fill them
_VALUES = {'cluster_id': CID, 'node': 'incus1', 'node_name': 'incus1', 'vm_type': 'qemu', 'target': 'incus1'}


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_instance('web1')
    yield f
    f.stop()


@pytest.fixture
def gate(api, seed, db, fake):
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    # one pass of the loop: the reads answer from what it read
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    admin = _admin(api, seed)
    yield api, admin, mgr
    stop_incus_managers(ppglobals.cluster_managers)


def _url(rule):
    def fill(m):
        conv, name = m.group(1), m.group(2)
        if name in _VALUES:
            return _VALUES[name]
        return '100' if conv == 'int' else ('1.5' if conv == 'float' else 'x1')
    return _ARG.sub(fill, rule)


def _routes(app):
    """(rule, method, endpoint, websocket) of every route the gate covers."""
    out = []
    for rule in app.url_map.iter_rules():
        if not incus_routes.gated(rule.rule):
            continue
        for method in sorted((rule.methods or set()) - {'HEAD', 'OPTIONS'}):
            out.append((rule.rule, method, rule.endpoint, bool(getattr(rule, 'websocket', False))))
    return out


# a WebSocket route (flask-sock) is matched only by an upgrade; a plain GET finds no route
_UPGRADE = {'Upgrade': 'websocket', 'Connection': 'Upgrade', 'Sec-WebSocket-Version': '13',
            'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ=='}


class _Page:
    """The page's end of a WebSocket route. flask-sock takes the socket from the WSGI
    environment, which the test client has none of ('Cannot obtain socket from WSGI
    environment.'): the route runs with this one, which says nothing and is gone at once,
    and keeps what the route sent it."""
    mode = 'werkzeug'           # flask-sock answers with a plain response then
    connected = False

    def __init__(self, *_a, **_kw):
        self.sent, self.closed = [], None

    def send(self, data):
        self.sent.append(data)

    def receive(self, timeout=None):
        # MK Dec 2026 - gone, as simple_websocket says it: a None reads as "nothing yet", and
        # the node shell waited its five minutes for a login in reads of that
        raise simple_websocket.ConnectionClosed()

    def close(self, reason=None, message=None):
        # flask-sock closes it once more after the route
        self.closed = self.closed or (reason, message)


class _ServerStub:
    """simple_websocket.Server as flask-sock takes it: called (before 1.0) or through
    Server.accept() (1.0 and on); each hands the route a new _Page."""

    def __init__(self, pages):
        self.pages = pages

    def __call__(self, *_a, **_kw):
        self.pages.append(_Page())
        return self.pages[-1]

    accept = __call__


def _hit(client, rule, method, websocket=False):
    """The status a route answers with, or what it raised (TESTING lets an exception out).
    A WebSocket route signs in with the walk's session (?session=, as the legacy page did)
    and answers what it sent the page: {'sent': [...], 'closed': (code, text)}."""
    kw = {} if method == 'GET' else {'json': {}}
    url = _url(rule)
    pages = []
    socket = contextlib.nullcontext()
    if websocket:
        kw['headers'] = dict(_UPGRADE)
        if getattr(client, 'session_id', None):
            url += f'?session={client.session_id}'
        socket = mock.patch.object(flask_sock, 'Server', _ServerStub(pages))
    try:
        with socket:
            r = getattr(client, method.lower())(url, **kw)
    except Exception as e:
        return f'raised {type(e).__name__}', None
    if websocket and pages:
        return r.status_code, {'sent': pages[0].sent, 'closed': pages[0].closed}
    return r.status_code, r.get_json(silent=True)


@pytest.fixture
def no_dial(monkeypatch):
    """Every SSH connect of the test, refused and noted: the walk's cluster has no key, and
    nothing may knock on a port of this machine in its name."""
    dials = []

    def connect(self, hostname=None, port=22, *a, **kw):
        dials.append((hostname, port))
        raise paramiko.SSHException('the walk dials nothing')
    monkeypatch.setattr(paramiko.SSHClient, 'connect', connect)
    return dials


def _walk(client, routes):
    """(refused as NOT_ON_INCUS, let through, failures) over `routes`."""
    refused, through, failures = [], [], []
    for rule, method, endpoint, websocket in routes:
        status, body = _hit(client, rule, method, websocket)
        if not isinstance(status, int) or status >= 500:
            failures.append((method, rule, endpoint, status))
        elif status == 400 and isinstance(body, dict) and body.get('code') == 'NOT_ON_INCUS':
            refused.append((method, rule, endpoint))
        else:
            through.append((method, rule, endpoint, status))
    return refused, through, failures


# a PVE route that reads what only a PVE manager has: on an Incus manager it raises
PLANTED = 'clusters.get_predictive_analysis'


def test_the_walk_sees_a_route_let_through_by_mistake(gate, monkeypatch):
    api, admin, _mgr = gate
    routes = [r for r in _routes(api.app) if r[2] == PLANTED]
    assert routes, f'{PLANTED} is no route any more - plant another one'
    refused, through, failures = _walk(admin, routes)
    assert refused and not through and not failures

    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | {PLANTED})
    refused, through, failures = _walk(admin, routes)
    assert not refused and failures, (through, failures)


def test_every_route_is_refused_unless_it_is_listed_and_none_ends_in_a_500(gate, fake, monkeypatch, no_dial, tmp_path):
    api, admin, mgr = gate
    # MK Dec 2026 - phase 4b: the re-pin runs with the walk's empty body and drops the pin of the
    # member's address, from this file only; the pin of a host of no cluster stays
    known_hosts = tmp_path / 'known_hosts'
    pinned, other = f'{mgr.member_node_ip("incus1")} {_HOST_KEY}\n', f'203.0.113.9 {_HOST_KEY}\n'
    known_hosts.write_text(pinned + other)
    monkeypatch.setattr(ssh_security, '_KNOWN_HOSTS', str(known_hosts))
    fetched = []
    monkeypatch.setattr(incus_catalog, 'fetch_catalogue', lambda remote: fetched.append(remote['url']) or [_IMAGE])
    routes = _routes(api.app)
    endpoints = {r[2] for r in routes}
    # the walk has to see what it is meant to see
    assert len(routes) > 500 and {'clusters.delete_cluster', 'vms.vm_action_api'} <= endpoints
    assert not incus_routes.INCUS_ENDPOINTS - endpoints, 'listed but no route of a cluster'

    fake.clear_calls()
    others = [r for r in routes if r[2] not in incus_routes.INCUS_ENDPOINTS]
    refused, through, failures = _walk(admin, others)
    assert not failures and not through, (failures[:5], through[:5])
    assert len(refused) == len(others)
    # refused before the route ran: nothing reached the cluster
    assert fake.calls == []

    # the listed ones run; the reads first, while the cluster is connected, then the writes
    # of the guests, pools and networks. Their bodies are empty: none of them reaches Incus
    listed = sorted((r for r in routes if r[2] in incus_routes.INCUS_ENDPOINTS
                     and r[2] not in _ENTRY_WRITES and r[2] not in _RUNS),
                    key=lambda r: r[1] != 'GET')
    refused, through, failures = _walk(admin, listed)
    assert not failures and not refused, (failures, refused)
    assert [(c.method, c.path) for c in fake.calls if c.method != 'GET'] == []
    # and what they read is Incus' API, nothing of Proxmox VE's
    assert fake.calls and all(c.path == '/1.0' or c.path.startswith('/1.0/') for c in fake.calls), \
        sorted({c.path for c in fake.calls})[:10]
    statuses = {e: s for _m, _r, e, s in through}
    assert statuses['storage.get_available_templates'] == 200
    assert fetched == ['https://images.linuxcontainers.org'], 'the catalogue the walk put in place'
    # MK Dec 2026 - phase 3a: the member's SSH side answers that no key is stored, and dials nothing
    assert statuses['groups.refresh_node_apt_api'] == 409 and statuses['vms.start_node_update'] == 400
    assert no_dial == []
    # MK Dec 2026 - phase 3b: the projects, the healing status and the balancer answer from what
    # was read; the walk's empty bodies and its project x1 are refused before anything is written
    read = ('users.get_cluster_pools', 'incus_projects.get_create_projects', 'clusters.get_ha_status_detailed',
            'nodes.get_pool_ha_api', 'clusters.trigger_balance_now', 'history.get_balance_history')
    assert {e: statuses[e] for e in read} == dict.fromkeys(read, 200)
    assert statuses['incus_cluster.set_healing'] == 400 and statuses['users.add_pool_permission_api'] == 400
    assert statuses['users.get_pool_details'] == 404 and statuses['incus_projects.get_project_limits'] == 404
    # MK Dec 2026 - phase 4a: both moves want a target pool, which the empty body does not name
    assert statuses['vms.move_disk_api'] == 400 and statuses['incus_infra.move_volume'] == 400
    # MK Dec 2026 - phase 4b: the profile and project writes refuse the empty bodies (a change
    # without an ETag is 428) and the names x1 before anything is sent; the parity reads answer
    # from Incus and our own tables, and the member's SSH side finds no key
    walked = {e: statuses[e] for e in sorted(PHASE4B - _ENTRY_WRITES)}
    assert walked == PHASE4B_WALKED, walked
    assert known_hosts.read_text() == other
    # MK Dec 2026 - phase 4c: the reads find no SSH key, the changes want a server or a digest first
    assert {e: statuses.get(e) for e in sorted(PHASE4C)} == PHASE4C_WALKED
    assert no_dial == []

    # the rolling run starts with the walk's empty body: its worker pauses at the member it
    # cannot evacuate (the last one) and is cancelled, and nothing but reads went to Incus
    [start] = [r for r in routes if r[2] in _RUNS]
    status, body = _hit(admin, *start[:2])
    assert status == 200 and body['nodes'] == ['incus1'], body
    _until(lambda: (rolling_runs.view(mgr) or {}).get('status') == 'paused')
    assert admin.delete(f'/api/clusters/{CID}/updates/rolling').status_code == 200
    _until(lambda: not rolling_runs.worker_here(CID, mgr))
    assert (rolling_runs.view(mgr) or {}).get('status') == 'cancelled'
    assert [(c.method, c.path) for c in fake.calls if c.method != 'GET'] == [] and no_dial == []

    # then the entry itself (a re-configure enrols anew, a pause disconnects it, and a read
    # answers 503 offline then), delete last
    entry = sorted((r for r in routes if r[2] in _ENTRY_WRITES), key=lambda r: r[2] == 'clusters.delete_cluster')
    assert {r[2] for r in entry} == _ENTRY_WRITES
    refused, through, failures = _walk(admin, entry)
    assert not failures and not refused, (failures, refused)
    assert ppglobals.cluster_managers.get(CID) is None
    # MK Dec 2026 - phase 4b: the rotation wants the cluster's name typed, which the empty body is not
    assert {e: s for _m, _r, e, s in through}['incus_cluster.rotate_identity'] == 400


# MK Dec 2026 - what phase 2 lists (#542): the gate is the only thing between these routes and
# their Proxmox VE code, so one that drops out of INCUS_ENDPOINTS is refused again, never let
# through by mistake; this keeps it from dropping out unnoticed
PHASE2 = frozenset((
    'vms.update_vm_config_api', 'vms.resize_vm_disk_api', 'vms.add_disk_api', 'vms.remove_disk_api',
    'vms.set_cdrom_api', 'vms.add_network_api', 'vms.update_network_api', 'vms.remove_network_api',
    'vms.create_vm_api', 'vms.create_container_api', 'vms.clone_vm_api', 'vms.delete_vm_api',
    'vms.check_snapshot_capability_api', 'vms.get_snapshots_api', 'vms.create_snapshot_api',
    'vms.delete_snapshot_api', 'vms.rollback_snapshot_api',
    'vms.get_templates_api', 'storage.get_available_templates', 'storage.download_template',
    'incus_catalog.get_catalog', 'incus_catalog.get_catalog_remotes', 'incus_catalog.pull_catalog_image',
    'incus_catalog.get_catalog_pulls',
    'vms.get_storage_list_api', 'vms.get_storage_list', 'vms.get_datastores', 'vms.get_datastore_content',
    'vms.delete_datastore_content', 'vms.upload_to_datastore', 'vms.get_iso_list_api',
    'datacenter.get_node_disks_api', 'incus_infra.pool_options', 'incus_infra.create_pool', 'incus_infra.delete_pool',
    'vms.get_network_list_api', 'nodes.get_cluster_networks_api', 'incus_infra.create_network',
    'incus_infra.delete_network', 'incus_infra.connection_check',
    '__flask_sock.vm_terminal_websocket_proxy',
))


def test_the_routes_of_phase_2_are_listed():
    assert not PHASE2 - incus_routes.INCUS_ENDPOINTS, sorted(PHASE2 - incus_routes.INCUS_ENDPOINTS)
    # the image remotes are the installation's, outside /api/clusters/<id>: the gate does not cover them
    assert not {'incus_catalog.get_image_remotes', 'incus_catalog.set_image_remotes'} & incus_routes.INCUS_ENDPOINTS


# MK Dec 2026 - phase 3a: what the gate lets through for the moves, maintenance, a member's
# update and journal over SSH, the rolling run and its schedule, the member shell and backups
PHASE3A = frozenset((
    'vms.migrate_vm_api', 'vms.migrate_check_api', 'vms.bulk_migrate_api',
    'vms.set_maintenance_mode', 'vms.get_maintenance_status', 'vms.exit_maintenance_mode_api',
    'vms.acknowledge_maintenance_warning', 'vms.maintenance_capacity_preview_api', 'vms.maintenance_evacuation_plan',
    'vms.get_node_progress', 'vms.start_node_update', 'vms.get_update_status', 'vms.clear_update_status_api',
    'groups.get_node_apt_updates_api', 'groups.refresh_node_apt_api',
    'settings.check_cluster_updates', 'settings.get_cluster_update_status', 'settings.start_rolling_update',
    'settings.cancel_rolling_update', 'settings.resume_rolling_update', 'settings.clear_rolling_update_status',
    'settings.get_rolling_update_history', 'settings.get_rolling_update_plan',
    'schedules.get_update_schedule', 'schedules.set_update_schedule', 'schedules.delete_update_schedule',
    'nodes.get_node_syslog_api', 'nodes.get_node_ip_api', '__flask_sock.node_shell_websocket_proxy',
    'vms.get_vm_backups', 'vms.create_vm_backup', 'vms.delete_vm_backup',
    'incus_backups.export_backup', 'incus_backups.import_backup',
))
# what 3a leaves out: a restore over the guest (Incus has no such verb), a file of a backup,
# the PVE migration preflight, the node's bulk actions. MK Dec 2026 - the disk moved on its own
# came with phase 4a (PHASE4A)
NOT_IN_3A = frozenset(('vms.restore_vm_backup', 'vms.restore_backup_file', 'vms.migration_preflight_api',
                       'vms.node_guests_action_api'))


def test_the_routes_of_phase_3a_are_listed_and_what_it_leaves_out_is_not(gate):
    api, _admin_client, _mgr = gate
    assert not PHASE3A - incus_routes.INCUS_ENDPOINTS, sorted(PHASE3A - incus_routes.INCUS_ENDPOINTS)
    endpoints = {r[2] for r in _routes(api.app)}
    assert NOT_IN_3A <= endpoints, sorted(NOT_IN_3A - endpoints)
    assert not NOT_IN_3A & incus_routes.INCUS_ENDPOINTS
    assert _RUNS <= PHASE3A


# MK Dec 2026 - phase 3b: the projects as pools (their grants, the limits read only, where a
# create may go), the healing of Incus, the balancer and the graphical console
PHASE3B = frozenset((
    'users.get_cluster_pools', 'users.get_pool_details', 'users.get_pool_permissions_api',
    'users.add_pool_permission_api', 'users.delete_pool_permission_api', 'users.get_all_pool_permissions_api',
    'users.refresh_pool_cache_api', 'incus_projects.get_project_limits', 'incus_projects.get_create_projects',
    'clusters.get_ha_status', 'clusters.get_ha_status_detailed', 'nodes.get_pool_ha_api', 'incus_cluster.set_healing',
    'clusters.trigger_balance_now', 'clusters.get_excluded_nodes', 'clusters.set_excluded_nodes',
    'clusters.add_excluded_node', 'clusters.remove_excluded_node', 'clusters.get_excluded_vms',
    'clusters.add_excluded_vm', 'clusters.remove_excluded_vm', 'history.get_balance_history',
    'clusters.get_migration_log',
    'incus_spice.open_session', '__flask_sock.incus_spice_channel',
))
# what 3b leaves out: the HA of Proxmox VE (Incus heals by itself), a project made, changed
# or removed (phase 4) and a pool's members set by hand, the pools the balancer skips (a
# pool is a project here) and the scores of the predictive balancer and the ProxLB pins
NOT_IN_3B = frozenset((
    'clusters.enable_ha', 'clusters.disable_ha', 'clusters.update_ha_config', 'clusters.set_ha_status',
    'nodes.enable_pool_ha_api', 'nodes.disable_pool_ha_api', 'vms.get_ha_manager_status',
    'users.create_pool_api', 'users.update_pool_api', 'users.rm_pool', 'static_files.create_pool',
    'static_files.add_pool_member', 'static_files.remove_pool_member',
    'clusters.get_excluded_pools', 'clusters.exclude_pool', 'clusters.include_pool',
    'clusters.get_proxlb_pin_violations', 'clusters.reconcile_proxlb_pins_api', PLANTED,
))


def test_the_routes_of_phase_3b_are_listed_and_what_it_leaves_out_is_not(gate):
    api, _admin_client, _mgr = gate
    assert not PHASE3B - incus_routes.INCUS_ENDPOINTS, sorted(PHASE3B - incus_routes.INCUS_ENDPOINTS)
    endpoints = {r[2] for r in _routes(api.app)}
    assert PHASE3B <= endpoints, sorted(PHASE3B - endpoints)
    assert NOT_IN_3B <= endpoints, sorted(NOT_IN_3B - endpoints)
    assert not NOT_IN_3B & incus_routes.INCUS_ENDPOINTS, sorted(NOT_IN_3B & incus_routes.INCUS_ENDPOINTS)
    # the two rules of GET .../ha answer alike, so neither is let through without the other
    assert {'clusters.get_ha_status', 'nodes.get_pool_ha_api'} <= incus_routes.INCUS_ENDPOINTS


# MK Dec 2026 - phase 4a: storage moved inside the cluster, cold, the root disk of a guest and a
# custom volume. What 4a leaves out: the remote migration of Proxmox VE (an Incus guest moves to
# another cluster with Hypervisor Migration, a global route), the storage balancer's moves and
# the transfer network, which names a second cluster
PHASE4A = frozenset(('vms.move_disk_api', 'incus_infra.move_volume'))
NOT_IN_4A = frozenset(('vms.remote_migrate_vm_api', 'storage.execute_storage_migration',
                       'clusters.check_transfer_network'))


def test_the_moves_of_phase_4a_are_listed_and_reach_their_incus_arm(gate, fake):
    """Both moves go through the gate to the manager, which refuses what it is sent here before
    anything is written: web1's root disk is on local already, a pool the cluster lacks is not
    found. The route that came out of NOT_IN_3A answers from Incus, not with NOT_ON_INCUS."""
    api, admin, mgr = gate
    assert not PHASE4A - incus_routes.INCUS_ENDPOINTS, sorted(PHASE4A - incus_routes.INCUS_ENDPOINTS)
    endpoints = {r[2] for r in _routes(api.app)}
    assert PHASE4A <= endpoints and NOT_IN_4A <= endpoints, sorted((PHASE4A | NOT_IN_4A) - endpoints)
    assert not NOT_IN_4A & incus_routes.INCUS_ENDPOINTS
    vmid = mgr.get_vm_resources()[0]['vmid']
    fake.clear_calls()
    r = admin.post(f'/api/clusters/{CID}/vms/incus1/lxc/{vmid}/disks/root/move', json={'storage': 'local'})
    assert (r.status_code, r.get_json().get('code')) == (400, 'INCUS_SAME_POOL'), r.get_json()
    r = admin.post(f'/api/clusters/{CID}/incus/storage-pools/local/volumes/nosuch/move', json={'target_pool': 'x1'})
    assert r.status_code == 404 and r.get_json().get('code') == 'INCUS_NO_POOL', r.get_json()
    assert [c for c in fake.calls if c.method != 'GET'] == []


# MK Dec 2026 - phase 4b: the administration of profiles, projects and limits, the certificate
# rotation and a member's hardware, and the parity routes with their Incus arms
PHASE4B = frozenset((
    'incus_profiles.list_profiles', 'incus_profiles.get_profile', 'incus_profiles.create_profile',
    'incus_profiles.update_profile', 'incus_profiles.rename_profile', 'incus_profiles.delete_profile',
    'incus_projects.get_project', 'incus_projects.create_project', 'incus_projects.update_project',
    'incus_projects.rename_project', 'incus_projects.delete_project', 'incus_projects.set_project_limits',
    'incus_cluster.rotate_identity', 'incus_cluster.clear_old_certificate', 'incus_cluster.member_hardware',
    'costs.cluster_summary', 'costs.per_vm', 'history.get_vm_migration_history', 'topology.topology',
    'clusters.repin_cluster_host_keys',
    'drift.drift_status', 'drift.list_events', 'drift.manual_scan', 'drift.reset_baseline', 'drift.get_policy',
    'drift.set_policy',
    'reports.check_hardening', 'reports.scan_single_node_cves', 'reports.scan_all_nodes_cves',
    'reports.get_cluster_report_summary',
))
# what the walk's empty bodies and names get from each (the rotation is walked with the entry)
PHASE4B_WALKED = {
    'clusters.repin_cluster_host_keys': 200,
    'costs.cluster_summary': 200, 'costs.per_vm': 200,
    'drift.drift_status': 200, 'drift.get_policy': 200, 'drift.list_events': 200, 'drift.manual_scan': 200,
    'drift.reset_baseline': 200, 'drift.set_policy': 400,
    'history.get_vm_migration_history': 200,
    'incus_cluster.member_hardware': 404, 'incus_cluster.clear_old_certificate': 404,
    'incus_profiles.create_profile': 400, 'incus_profiles.delete_profile': 404, 'incus_profiles.get_profile': 404,
    'incus_profiles.list_profiles': 200, 'incus_profiles.rename_profile': 400, 'incus_profiles.update_profile': 428,
    'incus_projects.create_project': 400, 'incus_projects.delete_project': 404, 'incus_projects.get_project': 404,
    'incus_projects.rename_project': 400, 'incus_projects.set_project_limits': 428,
    'incus_projects.update_project': 428,
    'reports.check_hardening': 409, 'reports.get_cluster_report_summary': 200,
    'reports.scan_all_nodes_cves': 200, 'reports.scan_single_node_cves': 409,
    'topology.topology': 200,
}
# a host key line of known_hosts, whose key nobody holds
_HOST_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'
# what 4b leaves out: applying and rolling back the hardening of Proxmox VE, installing debsecan
# on a member and the compensations of a control (D21). MK Dec 2026 - a member's DNS, hosts and
# time came with phase 4c (PHASE4C)
NOT_IN_4B = frozenset((
    'reports.apply_hardening', 'reports.rollback_hardening', 'reports.install_debsecan',
    'reports.list_compensations', 'reports.compensation_history', 'reports.mark_compensation',
    'reports.withdraw_compensation',
))


def test_the_routes_of_phase_4b_are_listed_and_what_it_leaves_out_is_not(gate, fake, monkeypatch, tmp_path):
    """Each 4b route reaches its Incus arm: the profiles of default are read from Incus, the
    drift policy of an Incus cluster is refused with its own code, the check of a member asks
    its SSH side, which has no key here, and the re-pin names the members it does not dial.
    Applying the hardening, a rollback, the debsecan install and a compensation stay refused by
    the gate, before they run."""
    api, admin, _mgr = gate
    monkeypatch.setattr(ssh_security, '_KNOWN_HOSTS', str(tmp_path / 'known_hosts'))
    assert not PHASE4B - incus_routes.INCUS_ENDPOINTS, sorted(PHASE4B - incus_routes.INCUS_ENDPOINTS)
    assert set(PHASE4B_WALKED) == PHASE4B - _ENTRY_WRITES
    endpoints = {r[2] for r in _routes(api.app)}
    assert PHASE4B <= endpoints and NOT_IN_4B <= endpoints, sorted((PHASE4B | NOT_IN_4B) - endpoints)
    assert not NOT_IN_4B & incus_routes.INCUS_ENDPOINTS, sorted(NOT_IN_4B & incus_routes.INCUS_ENDPOINTS)
    fake.clear_calls()
    r = admin.get(f'/api/clusters/{CID}/incus/profiles?project=default')
    assert r.status_code == 200 and 'default' in {p['name'] for p in r.get_json()['profiles']}, r.get_json()
    r = admin.put(f'/api/clusters/{CID}/drift/policy', json={'checks': []})
    assert (r.status_code, r.get_json().get('code')) == (400, 'INCUS_NO_POLICY'), r.get_json()
    r = admin.get(f'/api/clusters/{CID}/nodes/incus1/hardening')
    assert r.status_code == 409 and r.get_json().get('code') != 'NOT_ON_INCUS', r.get_json()
    r = admin.post(f'/api/clusters/{CID}/ssh/repin-host-keys', json={})
    assert r.status_code == 200 and r.get_json().get('skipped') == [], r.get_json()
    for method, path in (('post', 'nodes/incus1/hardening'), ('post', 'nodes/incus1/hardening/rollback'),
                         ('post', 'reports/install-debsecan'), ('get', 'compliance/compensations')):
        r = getattr(admin, method)(f'/api/clusters/{CID}/{path}', **({} if method == 'get' else {'json': {}}))
        assert (r.status_code, r.get_json().get('code')) == (400, 'NOT_ON_INCUS'), (path, r.get_json())
    assert [c for c in fake.calls if c.method != 'GET'] == []


# MK Dec 2026 - phase 4c: the DNS, the hosts file and the timezone of a member over SSH
PHASE4C = frozenset((
    'nodes.get_node_dns_api', 'nodes.update_node_dns_api', 'nodes.get_node_hosts_api', 'nodes.update_node_hosts_api',
    'nodes.get_node_time_api', 'nodes.update_node_time_api',
))
# what the walk's empty bodies get: the reads find no SSH key stored (nothing dialled), a DNS
# change names no server, a change of the hosts file or the timezone has no digest
PHASE4C_WALKED = {
    'nodes.get_node_dns_api': 409, 'nodes.get_node_hosts_api': 409, 'nodes.get_node_time_api': 409,
    'nodes.update_node_dns_api': 400, 'nodes.update_node_hosts_api': 400, 'nodes.update_node_time_api': 400,
}
# what 4c leaves out: the network config of a member (its bridges and NICs carry the traffic of
# the cluster) and the certificates of a node
NOT_IN_4C = frozenset((
    'nodes.update_node_network_api', 'nodes.create_node_network_api', 'nodes.delete_node_network_api',
    'nodes.apply_node_network_api', 'nodes.revert_node_network_api', 'nodes.get_node_certificates_api',
))
_DIGEST = 'a' * 64


def test_the_member_settings_of_phase_4c_are_listed_and_reach_their_incus_arm(gate, fake, no_dial):
    """Each of the six reaches its Incus arm: with no SSH key stored a read answers 409
    INCUS_NO_SSH_KEY, and so does a change that passed its checks; a change without the digest of
    a read, a zone that is no Area/City and a DNS change without a server are refused first. None
    of them dials, none reaches Incus. The network config of a member stays refused by the gate."""
    api, admin, _mgr = gate
    assert not PHASE4C - incus_routes.INCUS_ENDPOINTS, sorted(PHASE4C - incus_routes.INCUS_ENDPOINTS)
    assert set(PHASE4C_WALKED) == PHASE4C and not PHASE4C & _ENTRY_WRITES
    endpoints = {r[2] for r in _routes(api.app)}
    assert PHASE4C <= endpoints and NOT_IN_4C <= endpoints, sorted((PHASE4C | NOT_IN_4C) - endpoints)
    assert not NOT_IN_4C & incus_routes.INCUS_ENDPOINTS, sorted(NOT_IN_4C & incus_routes.INCUS_ENDPOINTS)
    base = f'/api/clusters/{CID}/nodes/incus1'
    fake.clear_calls()

    def code(r):
        return r.status_code, (r.get_json() or {}).get('code')
    for what in ('dns', 'hosts', 'time'):
        assert code(admin.get(f'{base}/{what}')) == (409, 'INCUS_NO_SSH_KEY'), what
    assert code(admin.put(f'{base}/dns', json={})) == (400, 'INCUS_BAD_REQUEST')
    assert code(admin.put(f'{base}/dns', json={'dns1': '192.0.2.53'})) == (400, 'INCUS_DIGEST_REQUIRED')
    assert code(admin.put(f'{base}/dns', json={'dns1': '192.0.2.53', 'digest': _DIGEST})) == (409, 'INCUS_NO_SSH_KEY')
    assert code(admin.post(f'{base}/hosts', json={'data': '127.0.0.1 localhost\n'})) == (400, 'INCUS_DIGEST_REQUIRED')
    assert code(admin.post(f'{base}/hosts', json={'data': '127.0.0.1 localhost\n', 'digest': _DIGEST})) \
        == (409, 'INCUS_NO_SSH_KEY')
    assert code(admin.put(f'{base}/time', json={'timezone': 'Europe/Vienna'})) == (400, 'INCUS_DIGEST_REQUIRED')
    r = admin.put(f'{base}/time', json={'timezone': '../../etc/shadow', 'digest': _DIGEST})
    assert code(r) == (400, 'INCUS_BAD_REQUEST') and r.get_json().get('field') == 'timezone', r.get_json()
    assert code(admin.put(f'{base}/time', json={'timezone': 'Europe/Vienna', 'digest': _DIGEST})) \
        == (409, 'INCUS_NO_SSH_KEY')
    for method, path in (('put', 'network'), ('post', 'network'), ('put', 'network/eth0'), ('delete', 'network')):
        r = getattr(admin, method)(f'{base}/{path}', **({} if method == 'delete' else {'json': {}}))
        assert code(r) == (400, 'NOT_ON_INCUS'), (method, path, r.get_json())
    assert no_dial == [] and fake.calls == []


def _until(cond, timeout=20.0):
    end = time.monotonic() + timeout
    while not cond():
        assert time.monotonic() < end, 'not within the time'
        time.sleep(0.05)


# what starts a run with the walk's empty body, walked on its own after the other listed ones
_RUNS = {'settings.start_rolling_update'}
# what changes the entry of the cluster, walked after the rest. MK Dec 2026 - phase 3b: the
# members the balancer leaves out are a column of that row (clusters.excluded_nodes). Phase 4b:
# the rotation stores the client certificate of the entry
_ENTRY_WRITES = {'clusters.update_cluster_config', 'clusters.update_cluster_config_live', 'clusters.reconfigure_cluster',
                 'clusters.pause_cluster', 'clusters.resume_cluster', 'clusters.delete_cluster',
                 'clusters.set_excluded_nodes', 'clusters.add_excluded_node', 'clusters.remove_excluded_node',
                 'incus_cluster.rotate_identity'}
# one image of the remote's catalogue, as incus_catalog.parse_products keeps it
_IMAGE = {'alias': 'debian/13', 'aliases': ['debian/13'], 'os': 'Debian', 'release': '13', 'variant': 'default',
          'arch': 'amd64', 'architecture': 'x86_64', 'version': '20261220_05:24', 'type': 'container', 'size': 1}


def test_the_terminal_socket_is_walked_to_the_relay(gate, fake):
    """The walk of the terminal socket goes past flask-sock and the route into the Incus
    relay, whose manager refuses a vmid that is no guest of the cluster (the walk's 100)
    before it opens anything."""
    api, admin, _mgr = gate
    [route] = [r for r in _routes(api.app) if r[2] == '__flask_sock.vm_terminal_websocket_proxy']
    assert route[3], 'a WebSocket route'
    fake.clear_calls()
    status, page = _hit(admin, *route[:2], websocket=True)
    assert status == 200, status
    assert [json.loads(s) for s in page['sent']] == [{'status': 'error', 'message': 'VM 100 is no qemu guest'}], page
    assert page['closed'][0] == 1008, page
    assert [c for c in fake.calls if c.method != 'GET'] == []


def test_the_spice_socket_is_walked_to_the_relay_and_refuses_a_session_it_never_made(gate, fake):
    """MK Dec 2026 - phase 3b: the walk of the SPICE socket goes past flask-sock into the relay,
    which refuses a session id it did not hand out (the walk's x1) with 1008, before it reads
    a byte of the page and before anything goes to Incus."""
    api, admin, _mgr = gate
    [route] = [r for r in _routes(api.app) if r[2] == '__flask_sock.incus_spice_channel']
    assert route[3], 'a WebSocket route'
    fake.clear_calls()
    status, page = _hit(admin, *route[:2], websocket=True)
    assert status == 200, status
    assert page['sent'] == [] and page['closed'][0] == 1008, page
    assert 'unknown' in page['closed'][1], page
    assert fake.calls == []


def test_the_node_shell_socket_asks_for_the_login_at_the_members_address_and_dials_nothing(gate, fake, no_dial):
    """MK Dec 2026 - phase 3a: the member shell runs the node shell of Proxmox VE as it is. It
    names the member's own address and waits for the login the operator types; a page that
    is gone ends it at once, and nothing is dialled. A name that is no member gets no address
    and no login is asked."""
    api, admin, mgr = gate
    [route] = [r for r in _routes(api.app) if r[2] == '__flask_sock.node_shell_websocket_proxy']
    assert route[3], 'a WebSocket route'
    fake.clear_calls()
    status, page = _hit(admin, *route[:2], websocket=True)
    assert status == 200, status
    sent = [json.loads(s) for s in page['sent']]
    ip = mgr.member_node_ip('incus1')
    assert ip and sent[0] == {'status': 'need_credentials', 'node': 'incus1', 'ip': ip}, sent
    assert sent[-1] == {'status': 'error', 'message': 'Failed to receive credentials'}, sent
    status, page = _hit(admin, route[0].replace('<node>', 'nosuch'), route[1], websocket=True)
    assert [json.loads(s) for s in page['sent']] == [
        {'status': 'error', 'message': 'Could not find the address of node nosuch'}], page
    assert no_dial == [] and [c for c in fake.calls if c.method != 'GET'] == []


def test_the_gate_tells_nobody_who_is_not_signed_in_which_cluster_is_incus(gate):
    """A caller who is not signed in gets the 401 of any other cluster id, known or not; the
    400 NOT_ON_INCUS only once signed in."""
    api, admin, _mgr = gate
    api.set_manager('pve0gate', api.make_fake_manager('pve0gate'))
    anon = api.anon()
    seen = set()
    for cid in (CID, 'pve0gate', 'nosuch'):
        r = anon.get(f'/api/clusters/{cid}/ceph/mirror/overview')
        assert r.status_code == 401, (cid, r.status_code, r.data)
        seen.add(r.get_data(as_text=True))
    assert len(seen) == 1, seen
    # a write the same way
    assert anon.post(f'/api/clusters/{CID}/nodes/incus1/guests/stopall', json={}).status_code == 401
    r = admin.get(f'/api/clusters/{CID}/ceph/mirror/overview')
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'


def test_the_gate_tells_a_caller_the_cluster_is_not_for_nothing_about_it(gate, seed):
    """MK Dec 2026 - signed in, but the cluster is not one of theirs: the 403 of the cluster
    check, the answer any other id gives them, not that this one is an Incus cluster. One it
    is for still gets NOT_ON_INCUS."""
    api, _admin_client, _mgr = gate
    api.set_manager('pve0gate', api.make_fake_manager('pve0gate'))
    seed.tenant('t-other', clusters=['pve1other'])
    seed.tenant('t-incus', clusters=[CID])
    outside = api.as_user(seed.user('outsider', role='user', tenant_id='t-other'))
    seen = set()
    for cid in (CID, 'pve0gate', 'nosuch'):
        for method, path in (('get', 'ceph/mirror/overview'), ('post', 'nodes/incus1/guests/stopall')):
            r = getattr(outside, method)(f'/api/clusters/{cid}/{path}', **({} if method == 'get' else {'json': {}}))
            assert r.status_code == 403, (cid, path, r.status_code, r.data)
            seen.add((path, r.get_data(as_text=True)))
    assert len(seen) == 2, seen
    inside = api.as_user(seed.user('insider', role='user', tenant_id='t-incus'))
    r = inside.get(f'/api/clusters/{CID}/ceph/mirror/overview')
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS', r.data


def test_a_node_name_stays_checked_as_strictly_as_on_proxmox(gate):
    """Unlike an XCP-ng pool, whose hosts are named freely, an Incus member is a host name:
    an odd one is refused on a listed route too."""
    _api, admin, mgr = gate
    r = admin.put(f'/api/clusters/{CID}/sort-order', json={'sort_order': 1, 'node': 'a/../b'})
    assert r.status_code == 400 and r.get_json()['error'] == 'Invalid node name', r.data
    r = admin.put(f'/api/clusters/{CID}/sort-order', json={'sort_order': 1})
    assert r.status_code == 200, r.data


def test_other_clusters_are_not_gated_and_their_registry_is_not_asked(gate, monkeypatch):
    """Only an id an Incus manager was built for is looked up: a standby answers its
    console routes before anything asks the registry (tests/test_ha_v2_surface.py)."""
    api, admin, _mgr = gate
    api.set_manager('pve0gate', api.make_fake_manager('pve0gate'))

    class _Lookups(dict):
        def __init__(self, *a):
            super().__init__(*a)
            self.asked = []

        def get(self, key, default=None):
            self.asked.append(key)
            return super().get(key, default)
    reg = _Lookups(ppglobals.cluster_managers)
    monkeypatch.setattr(ppglobals, 'cluster_managers', reg)
    r = admin.put('/api/clusters/pve0gate/sort-order', json={'sort_order': 2})
    assert r.status_code == 200, r.data
    assert admin.put('/api/clusters/nosuch/sort-order', json={'sort_order': 2}).status_code == 404
    assert reg.asked == []
    # counterproof: the Incus cluster is looked up, and refused
    r = admin.get(f'/api/clusters/{CID}/ceph/mirror/overview')
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'
    assert reg.asked == [CID]
    assert not incus_routes.may_be_incus('pve0gate') and not incus_routes.may_be_incus(None)


def test_the_power_and_task_routes_are_let_through_and_act(gate, fake):
    """Phase 1 lists the power route and the task routes: a stop goes to Incus through the
    gate and its task is listed, while the PVE routes next to them that act on guests stay
    refused before they run (the node's bulk actions, a restore over the guest and a file of a
    backup, which phase 3a leaves out). MK Dec 2026 - a migration to a name that is no member
    is refused by its Incus arm, before anything goes out; the move of a disk is phase 4a's."""
    _api, admin, mgr = gate
    vmid = mgr.get_vm_resources()[0]['vmid']
    fake.clear_calls()
    for path, body in (('/nodes/incus1/guests/stopall', {'vmids': [vmid]}),
                       (f'/vms/incus1/lxc/{vmid}/backups/restore', {'archive': 'x'}),
                       (f'/vms/incus1/lxc/{vmid}/backups/file-restore', {'archive': 'x'})):
        r = admin.post(f'/api/clusters/{CID}{path}', json=body)
        assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS', path
    r = admin.post(f'/api/clusters/{CID}/vms/incus1/lxc/{vmid}/migrate', json={'target': 'incus2'})
    assert (r.status_code, r.get_json()['code']) == (400, 'INCUS_NOT_A_MEMBER'), r.get_json()
    assert [c for c in fake.calls if c.method != 'GET'] == []
    fake.clear_calls()

    r = admin.post(f'/api/clusters/{CID}/vms/incus1/lxc/{vmid}/stop', json={})
    assert r.status_code == 200, r.data
    upid = r.get_json()['data']
    assert [c.path for c in fake.calls if c.method == 'PUT'] == ['/1.0/instances/web1/state']
    assert upid in {t['upid'] for t in admin.get(f'/api/clusters/{CID}/tasks').get_json()}
    for path in ('/nodes/incus1/tasks', f'/nodes/incus1/tasks/{upid}/log', f'/nodes/incus1/tasks/{upid}/status'):
        assert admin.get(f'/api/clusters/{CID}{path}').status_code == 200, path
    assert {'vms.vm_action_api', 'clusters.get_cluster_tasks', 'clusters.cancel_task', 'nodes.get_node_tasks_api',
            'nodes.get_node_task_log_api', 'nodes.get_node_task_status_api'} <= incus_routes.INCUS_ENDPOINTS


def test_the_vm_acl_rows_of_a_guest_are_let_through_and_kept(gate, fake):
    """Lab, Incus 7.0.2: the VM ACL routes answered NOT_ON_INCUS, so no row could name an Incus guest
    and vm.exec reached no one but an admin. They are rows of our own database: written, read
    and dropped through the gate, and nothing goes to Incus."""
    _api, admin, mgr = gate
    vmid = mgr.get_vm_resources()[0]['vmid']
    fake.clear_calls()
    url = f'/api/clusters/{CID}/vm-acls/{vmid}'
    r = admin.put(url, json={'users': ['admin'], 'permissions': ['vm.console', 'vm.exec'], 'inherit_role': False})
    assert r.status_code == 200, r.data
    row = admin.get(url).get_json()
    assert row['exists'] and row['permissions'] == ['vm.console', 'vm.exec'], row
    assert [a['vmid'] for a in admin.get(f'/api/clusters/{CID}/vm-acls').get_json()] == [vmid]
    assert admin.delete(url).status_code == 200
    assert admin.get(url).get_json()['exists'] is False
    assert fake.calls == []
