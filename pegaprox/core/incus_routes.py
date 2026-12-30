# -*- coding: utf-8 -*-
"""
Incus route gate - Layer 5
Which routes of a cluster an Incus cluster answers.

MK Dec 2026 - Incus support (#542). The routes under /api/clusters/<cluster_id> were
written for Proxmox VE and reach into its REST API; on an Incus manager they would end in
a 500 or do something else than they say. XCP-ng got a guard in each route after each
500 (#781 and others). Here it is the other way round: app.refuse_odd_route_arguments
answers every route of an Incus cluster that is not listed below with 400 NOT_ON_INCUS,
before the route runs. Listed by endpoint (blueprint.function): a route that is renamed
or moves falls out of the list and is refused, not let through. Each phase adds what it
implements; the url_map walk in tests/test_incus_route_gate.py holds the rest.
"""

import threading
import weakref

NOT_ON_INCUS = {'error': 'Not available on an Incus cluster', 'code': 'NOT_ON_INCUS'}

INCUS_ENDPOINTS = frozenset((
    # the entry itself: its settings, re-configure (and re-enrol), pause, delete
    'clusters.update_cluster_config',           # PUT /api/clusters/<id>
    'clusters.update_cluster_config_live',      # PATCH .../config
    'clusters.delete_cluster',
    'clusters.export_cluster_config',
    'clusters.reconfigure_cluster',
    'clusters.pause_cluster',
    'clusters.resume_cluster',
    # where it sits in the lists and on the map, rows of our own database
    'clusters.update_cluster_sort_order',
    'clusters.update_cluster_location',
    'groups.rename_cluster',
    'groups.assign_cluster_to_group',
    # the read path: members, guests, their load and history, from the manager's cache
    'clusters.get_cluster_metrics',             # GET .../metrics, the node status map
    'clusters.get_cluster_resources',           # GET .../resources
    'clusters.get_cluster_nodes',               # GET .../nodes
    'vms.get_cluster_vms_list',                 # GET .../vms
    'vms.get_cluster_nodes_status_api',         # GET .../nodes-status
    'vms.get_datacenter_status',
    'nodes.get_node_summary_api',
    'nodes.get_node_rrddata_api',
    'nodes.get_node_metrics_history_api',
    'vms.get_vm_rrd_api',
    'vms.get_vm_metrics_history_api',
    # what the caller may do on each guest (ACLs, pools, roles of our own database), for the
    # power buttons of a caller who holds them on a guest only
    'clusters.get_guest_permissions',
    # MK Dec 2026 - the VM ACL rows of a guest, rows of our own database only. A non-admin
    # gets vm.exec through such a row and nothing else, and a delete drops the row
    'users.get_cluster_vm_acls',
    'users.get_vm_acl',
    'users.set_vm_acl',
    'users.delete_vm_acl',
    # one guest, read from Incus with its uuid checked
    'vms.get_vm_config_api',
    'vms.get_vm_config_by_id_api',
    'vms.get_vm_guest_info_api',
    # its power actions, and the operations of the cluster as tasks (core/incus_tasks.py)
    'vms.vm_action_api',                        # POST .../vms/<node>/<type>/<vmid>/<action>
    'clusters.get_cluster_tasks',
    'clusters.cancel_task',                     # DELETE .../nodes/<node>/tasks/<upid>
    'nodes.get_node_tasks_api',
    'nodes.get_node_task_log_api',
    'nodes.get_node_task_status_api',
    # MK Dec 2026 - the alerts of the cluster and its top guests: rows of our own database
    # (rules, firing incidents, mutes, channels) and the guest list of the cache, so the
    # alerts the background engine raises for an Incus cluster are seen, set and muted
    # like any other cluster's. The affinity rules are the balancer's and stay out
    'alerts.get_cluster_alerts',
    'alerts.create_cluster_alert',
    'alerts.update_cluster_alert',
    'alerts.delete_cluster_alert',
    'alerts.get_active_alerts',
    'alerts.ack_active_alert',
    'alerts.list_alert_mutes',
    'alerts.create_alert_mute',
    'alerts.delete_alert_mute',
    'alerts.list_cluster_alert_channels',
    'alerts.get_cluster_top_vms',

    # MK Dec 2026 - phase 2. Each of these has an Incus arm that runs after the route's own
    # checks and before anything of Proxmox VE; a write passes the caller it checked
    # (incus_policy.caller_of) and the manager refuses one without it.
    # a guest's config and devices, one PUT with If-Match through incus_policy
    'vms.update_vm_config_api',
    'vms.resize_vm_disk_api',
    'vms.add_disk_api',
    'vms.remove_disk_api',
    'vms.set_cdrom_api',
    'vms.add_network_api',
    'vms.update_network_api',
    'vms.remove_network_api',
    # create, clone and delete; the vmid comes once the guest exists, a delete retires it
    'vms.create_vm_api',
    'vms.create_container_api',
    'vms.clone_vm_api',
    'vms.delete_vm_api',
    # snapshots
    'vms.check_snapshot_capability_api',
    'vms.get_snapshots_api',
    'vms.create_snapshot_api',
    'vms.delete_snapshot_api',
    'vms.rollback_snapshot_api',
    # images: the local ones, the remote's catalogue and the pull through the Incus server
    'vms.get_templates_api',
    'storage.get_available_templates',
    'storage.download_template',
    'incus_catalog.get_catalog',
    'incus_catalog.get_catalog_remotes',
    'incus_catalog.pull_catalog_image',
    'incus_catalog.get_catalog_pulls',
    # pools, volumes and the ISO upload (streamed, capped before the body is parsed)
    'vms.get_storage_list_api',
    'vms.get_storage_list',                     # GET .../datacenter/storage
    'vms.get_datastores',
    'vms.get_datastore_content',
    'vms.delete_datastore_content',
    'vms.upload_to_datastore',
    'vms.get_iso_list_api',
    'datacenter.get_node_disks_api',
    'incus_infra.pool_options',
    'incus_infra.create_pool',
    'incus_infra.delete_pool',
    # networks
    'vms.get_network_list_api',
    'nodes.get_cluster_networks_api',
    'nodes.get_node_network_api',               # the Network tab of a member, host interfaces too
    'incus_infra.create_network',
    'incus_infra.delete_network',
    # the connection check, reads only
    'incus_infra.connection_check',
    # the text console and the exec shell (vm.exec), no termproxy ticket
    '__flask_sock.vm_terminal_websocket_proxy',

    # MK Dec 2026 - phase 3a. The Incus arms run after each route's own checks; a member route
    # refuses a name that is no member before anything is dialled (helpers.incus_member_refusal),
    # and the moves and backups pass the caller they checked.
    # moves: cold, live with migration.stateful, or stop, move and start with restart
    'vms.migrate_vm_api',
    'vms.migrate_check_api',
    'vms.bulk_migrate_api',
    # maintenance is an Incus evacuation and restore; it takes no caller, as on PVE
    'vms.set_maintenance_mode',
    'vms.get_maintenance_status',
    'vms.exit_maintenance_mode_api',
    'vms.acknowledge_maintenance_warning',
    'vms.maintenance_capacity_preview_api',
    'vms.maintenance_evacuation_plan',          # {'supported': False} off PVE
    'vms.get_node_progress',
    # a member's apt and its update over SSH (core/incus_ssh.py), the rolling run and its schedule
    'vms.start_node_update',
    'vms.get_update_status',
    'vms.clear_update_status_api',
    'groups.get_node_apt_updates_api',
    'groups.refresh_node_apt_api',
    'settings.check_cluster_updates',
    'settings.get_cluster_update_status',
    'settings.start_rolling_update',
    'settings.cancel_rolling_update',
    'settings.resume_rolling_update',
    'settings.clear_rolling_update_status',
    'settings.get_rolling_update_history',
    'settings.get_rolling_update_plan',         # {'supported': False} off PVE
    'schedules.get_update_schedule',
    'schedules.set_update_schedule',
    'schedules.delete_update_schedule',
    # a member's journal, and its shell with the login the operator types
    'nodes.get_node_syslog_api',
    'nodes.get_node_ip_api',
    '__flask_sock.node_shell_websocket_proxy',
    # backups: list, create and delete; export and import (admins only) streamed, never held whole
    'vms.get_vm_backups',
    'vms.create_vm_backup',
    'vms.delete_vm_backup',
    'incus_backups.export_backup',
    'incus_backups.import_backup',

    # MK Dec 2026 - phase 3b. A project is the pool of a grant (core/incus_projects.py); the
    # pools are read from the guest cache, and one not read is a 503, never an empty pool.
    # Making, changing and removing a project (the pool CRUD) is not here
    'users.get_cluster_pools',
    'users.get_pool_details',
    'users.get_pool_permissions_api',
    'users.add_pool_permission_api',            # the project has to exist (404 INCUS_NO_PROJECT)
    'users.delete_pool_permission_api',
    'users.get_all_pool_permissions_api',
    'users.refresh_pool_cache_api',
    # the limits Incus keeps per project (read only), and where a create may go
    'incus_projects.get_project_limits',
    'incus_projects.get_create_projects',
    # the healing of Incus: the status read from /1.0 and the volume lists, the threshold an
    # admin sets (PATCH /1.0 with If-Match). PVE HA (enable, disable, its config) stays out
    'clusters.get_ha_status',
    'clusters.get_ha_status_detailed',
    'nodes.get_pool_ha_api',                    # the same rule as clusters.get_ha_status, shadowed by it
    'incus_cluster.set_healing',
    # the balancer: live moves of stateful VMs, dry run until it is switched off; the excluded
    # members and guests are rows of our own database, the history and the log are too
    'clusters.trigger_balance_now',
    'clusters.get_excluded_nodes',
    'clusters.set_excluded_nodes',
    'clusters.add_excluded_node',
    'clusters.remove_excluded_node',
    'clusters.get_excluded_vms',
    'clusters.add_excluded_vm',
    'clusters.remove_excluded_vm',
    'history.get_balance_history',
    'clusters.get_migration_log',
    # the graphical console of a VM: a session id of our own, then one relayed socket a channel
    'incus_spice.open_session',
    '__flask_sock.incus_spice_channel',

    # MK Dec 2026 - phase 4a. Storage moved inside the cluster, cold, with the caller each
    # route checked. A move to or from another cluster is Hypervisor Migration: global routes
    # (api/xhm.py) that check the cluster types themselves, so the gate does not see them.
    # the root disk of a guest to another pool (move_root_pool). Incus deletes the guest's
    # backups with the move, so a guest with backups moves only with drop_backups
    'vms.move_disk_api',
    # a custom volume to another pool, refused while a running guest uses it
    'incus_infra.move_volume',

    # MK Dec 2026 - phase 4b. Administration: profiles, projects and their limits are an
    # admin's who is limited to no tenant (refuse_confined), each change sent with If-Match of
    # the ETag the editor showed and a lost answer read back, never sent again. A tenant reads
    # the profiles and limits of its granted projects and changes none of them.
    'incus_profiles.list_profiles',
    'incus_profiles.get_profile',
    'incus_profiles.create_profile',
    'incus_profiles.update_profile',
    'incus_profiles.rename_profile',
    'incus_profiles.delete_profile',
    'incus_projects.get_project',               # the editor's read, with the ETag a change goes with
    'incus_projects.create_project',
    'incus_projects.update_project',            # a PUT of the whole project: 7.0.2's PATCH drops what it is not sent
    'incus_projects.rename_project',            # only empty and ungranted, the operation waited for
    'incus_projects.delete_project',            # only empty and ungranted, never with force
    'incus_projects.set_project_limits',
    # the certificate PegaProx signs in with, replaced (typed confirm), an old one a rotation
    # could not see removed taken off its list, and one member's hardware
    'incus_cluster.rotate_identity',
    'incus_cluster.clear_old_certificate',
    'incus_cluster.member_hardware',
    # parity: each has an Incus arm after the route's own checks and reads one list of the
    # cluster (never one call per guest or member); an unread list is an error, not zeros
    'costs.cluster_summary',
    'costs.per_vm',
    'history.get_vm_migration_history',         # rows of our own database, an unread table is a 503
    'topology.topology',
    'clusters.repin_cluster_host_keys',         # the hosts and ports PegaProx dials the members at
    # drift: one list per kind (core/incus_drift.py), a kind not read keeps its baseline; no policy checks yet
    'drift.drift_status',
    'drift.list_events',
    'drift.manual_scan',
    'drift.reset_baseline',
    'drift.get_policy',
    'drift.set_policy',                         # 400 INCUS_NO_POLICY, nothing written
    # compliance, read only: the check of a member over SSH (not checked is None, never FAIL) and
    # the CVE scan where debsecan is installed. Apply, rollback, the debsecan install and the
    # compensations stay out
    'reports.check_hardening',                  # GET only; apply and rollback are endpoints of their own
    'reports.scan_single_node_cves',
    'reports.scan_all_nodes_cves',
    'reports.get_cluster_report_summary',

    # MK Dec 2026 - phase 4c. DNS, hosts and timezone of a member over SSH
    # (core/incus_member_system.py), each arm right after the route's own checks and refused to a
    # confined caller. A change goes with the digest of the read it was made on, compared on the
    # member in the command that writes; a lost answer is read back, never sent again.
    # resolv.conf is written only where no manager owns it, a network config never, nor the clock
    'nodes.get_node_dns_api',
    'nodes.update_node_dns_api',                # 409 INCUS_DNS_MANAGED where a manager owns resolv.conf
    'nodes.get_node_hosts_api',
    'nodes.update_node_hosts_api',              # atomic replace as root, a link refused
    'nodes.get_node_time_api',                  # require_unconfined here too, PVE keeps require_guest_node
    'nodes.update_node_time_api',               # timedatectl set-timezone, a zone the member has
))

# cluster id -> the IncusManagers built for it that are still alive. The gate asks the
# cluster registry only about these ids: a standby answers its console routes before
# anything looks a cluster up (tests/test_ha_v2_surface.py), so the request of any other
# cluster may not ask either. Every manager, not the newest: a re-configure that is
# refused drops the manager it built, and the one in the registry has to keep the id.
_built = {}
_built_lock = threading.Lock()


def note_manager(mgr):
    with _built_lock:
        for cid in [c for c, alive in _built.items() if not alive]:
            del _built[cid]
        _built.setdefault(mgr.id, weakref.WeakSet()).add(mgr)


def may_be_incus(cluster_id):
    """False when no Incus manager built for this id is alive. True only says: ask the
    registry."""
    return isinstance(cluster_id, str) and bool(_built.get(cluster_id))


def gated(rule):
    return rule == '/api/clusters/<cluster_id>' or rule.startswith('/api/clusters/<cluster_id>/')


def refusal(mgr, rule, endpoint):
    """NOT_ON_INCUS for a route of an Incus cluster that is not in INCUS_ENDPOINTS,
    None for any other route and any other cluster."""
    if getattr(mgr, 'cluster_type', None) != 'incus' or not gated(rule):
        return None
    if endpoint in INCUS_ENDPOINTS:
        return None
    return dict(NOT_ON_INCUS)
