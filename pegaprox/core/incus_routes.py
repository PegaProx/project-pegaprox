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
