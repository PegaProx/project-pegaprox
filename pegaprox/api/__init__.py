# -*- coding: utf-8 -*-
"""
PegaProx API Blueprint Registration
"""
import logging


def register_blueprints(app):
    """Register all API blueprints with the Flask app."""
    # MK Dec 2026 (#1133) - the greenlets of the process are counted from the import of
    # the collector of the host: first here, so those of the loops that start below are
    # in the count
    from pegaprox.background import host_status as _host_status  # noqa: F401
    from pegaprox.api.auth import bp as auth_bp
    from pegaprox.api.users import bp as users_bp
    from pegaprox.api.clusters import bp as clusters_bp
    from pegaprox.api.vms import bp as vms_bp
    from pegaprox.api.nodes import bp as nodes_bp
    from pegaprox.api.pbs import bp as pbs_bp
    from pegaprox.api.storage import bp as storage_bp
    from pegaprox.api.datacenter import bp as datacenter_bp
    from pegaprox.api.vmware import bp as vmware_bp
    from pegaprox.api.schedules import bp as schedules_bp
    from pegaprox.api.reports import bp as reports_bp
    from pegaprox.api.settings import bp as settings_bp
    from pegaprox.api.alerts import bp as alerts_bp
    from pegaprox.api.realtime import bp as realtime_bp
    from pegaprox.api.search import bp as search_bp
    from pegaprox.api.static_files import bp as static_files_bp
    from pegaprox.api.history import bp as history_bp
    from pegaprox.api.groups import bp as groups_bp
    from pegaprox.api.ceph import bp as ceph_bp
    from pegaprox.api.xhm import bp as xhm_bp
    from pegaprox.api.site_recovery import bp as site_recovery_bp
    from pegaprox.api.plugins import bp as plugins_bp
    from pegaprox.api.webauthn import bp as webauthn_bp
    from pegaprox.api.metrics_exporter import bp as metrics_exporter_bp
    from pegaprox.api.insights import bp as insights_bp
    from pegaprox.api.templates_lib import bp as templates_lib_bp
    from pegaprox.api.blueprints import bp as blueprints_bp
    from pegaprox.api.oci_catalog import bp as oci_catalog_bp
    from pegaprox.api.push import bp as push_bp, register_alert_handler
    from pegaprox.api.costs import bp as costs_bp
    from pegaprox.api.drift import bp as drift_bp, start_scanner as start_drift_scanner
    from pegaprox.api.audit_search import bp as audit_search_bp
    from pegaprox.api.siem import bp as siem_bp, start_worker as start_siem_worker
    from pegaprox.api.snapshots import bp as snapshots_bp, start_scheduler as start_snap_scheduler
    from pegaprox.api.topology import bp as topology_bp
    from pegaprox.api.power import bp as power_bp
    from pegaprox.api.dr_drill import bp as dr_drill_bp
    from pegaprox.api.multi_sdn import bp as multi_sdn_bp, start_scanner as start_multi_sdn_scanner
    from pegaprox.api.multi_sdn_checks import bp as multi_sdn_checks_bp, start_watch as start_evpn_watch
    # MK Dec 2026 (#1194) - a fabric that exists already: discovered and adopted
    from pegaprox.api.multi_sdn_adopt import bp as multi_sdn_adopt_bp
    from pegaprox.api.auto_install import bp as auto_install_bp
    from pegaprox.api.ha import bp as ha_bp
    from pegaprox.api.federation import bp as federation_bp
    from pegaprox.api.federation_relay import bp as federation_relay_bp
    from pegaprox.api.banners import bp as banners_bp
    from pegaprox.api.whatif import bp as whatif_bp
    from pegaprox.api.timeline import bp as timeline_bp
    from pegaprox.api.changes import bp as changes_bp
    from pegaprox.api.qnetd import bp as qnetd_bp
    from pegaprox.api.ocfs2 import bp as ocfs2_bp
    # MK Dec 2026 - the cetrafs storage plugin, highly experimental (docs/cetrafs.md)
    from pegaprox.api.cetrafs import bp as cetrafs_bp
    from pegaprox.api.host_status import bp as host_status_bp
    # MK Dec 2026 - Incus phase 2 (#542): pools, networks and the connection check, and the
    # image catalogue of the remotes; the guest routes stay in vms, storage and nodes
    from pegaprox.api.incus_infra_api import bp as incus_infra_bp
    from pegaprox.api.incus_catalog_api import bp as incus_catalog_bp
    # MK Dec 2026 - phase 3a: the export and the import of backups
    from pegaprox.api.incus_backups_api import bp as incus_backups_bp
    # phase 3b: the limits of a project, the healing threshold of Incus and the SPICE
    # console (its socket goes on the sock of realtime, so this import is before init_app)
    from pegaprox.api.incus_projects_api import bp as incus_projects_bp
    from pegaprox.api.incus_cluster_api import bp as incus_cluster_bp
    from pegaprox.api.incus_spice_api import bp as incus_spice_bp
    # phase 4b: the profiles of a project (the writes of a project go on incus_projects)
    from pegaprox.api.incus_profiles_api import bp as incus_profiles_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(clusters_bp)
    app.register_blueprint(vms_bp)
    app.register_blueprint(nodes_bp)
    app.register_blueprint(pbs_bp)
    app.register_blueprint(storage_bp)
    app.register_blueprint(datacenter_bp)
    app.register_blueprint(vmware_bp)
    app.register_blueprint(schedules_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(settings_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(realtime_bp)
    app.register_blueprint(search_bp)
    app.register_blueprint(static_files_bp)
    app.register_blueprint(history_bp)
    app.register_blueprint(groups_bp)
    app.register_blueprint(ceph_bp)
    app.register_blueprint(xhm_bp)
    app.register_blueprint(site_recovery_bp)
    app.register_blueprint(plugins_bp)
    app.register_blueprint(webauthn_bp)
    app.register_blueprint(metrics_exporter_bp)
    app.register_blueprint(insights_bp)
    app.register_blueprint(templates_lib_bp)
    app.register_blueprint(blueprints_bp)
    app.register_blueprint(oci_catalog_bp)
    app.register_blueprint(push_bp)
    app.register_blueprint(costs_bp)
    app.register_blueprint(drift_bp)
    app.register_blueprint(audit_search_bp)
    app.register_blueprint(siem_bp)
    app.register_blueprint(snapshots_bp)
    app.register_blueprint(topology_bp)
    app.register_blueprint(power_bp)
    app.register_blueprint(dr_drill_bp)
    app.register_blueprint(multi_sdn_bp)
    app.register_blueprint(multi_sdn_checks_bp)
    app.register_blueprint(multi_sdn_adopt_bp)
    app.register_blueprint(auto_install_bp)
    app.register_blueprint(ha_bp)
    app.register_blueprint(federation_bp)
    app.register_blueprint(federation_relay_bp)
    app.register_blueprint(banners_bp)
    app.register_blueprint(whatif_bp)
    app.register_blueprint(timeline_bp)
    app.register_blueprint(changes_bp)
    app.register_blueprint(qnetd_bp)
    app.register_blueprint(ocfs2_bp)
    app.register_blueprint(cetrafs_bp)
    app.register_blueprint(host_status_bp)
    app.register_blueprint(incus_infra_bp)
    app.register_blueprint(incus_catalog_bp)
    app.register_blueprint(incus_backups_bp)
    app.register_blueprint(incus_projects_bp)
    app.register_blueprint(incus_cluster_bp)
    app.register_blueprint(incus_spice_bp)
    app.register_blueprint(incus_profiles_bp)

    # Initialize WebSocket support for realtime blueprint
    # MK Nov 2026 - a ping from our side on every socket, as the console ports sent every
    # 30 s: a proxy with nginx's default 60 s read timeout keeps an idle console, and a
    # browser that went away (laptop lid, NAT drop) is noticed instead of holding its
    # console until the session ends. simple-websocket hangs up when the pong is not back
    # by the next ping, so the interval is also how long a stalled hub may take.
    # max_message_size: a message is put together in memory before a route sees it, and the
    # console ports took 1 MiB (1009 above it), so one console could fill the memory.
    # receive_bytes: with a ping interval simple-websocket asks select() before each read,
    # which does not see what OpenSSL already decrypted - with 4 KiB a paste over that stayed
    # in OpenSSL until the next ping. One read takes a whole TLS record (16 KiB).
    app.config.setdefault('SOCK_SERVER_OPTIONS', {'ping_interval': 40,
                                                  'max_message_size': 1 << 20,
                                                  'receive_bytes': 65536})
    from pegaprox.api.realtime import sock
    sock.init_app(app)

    # MK May 2026 — wire push handler into the alerts pipeline
    try:
        register_alert_handler()
    except Exception:
        pass

    # NS May 2026 — drift scanner thread (6h cadence; harmless if mgrs not yet up)
    try:
        start_drift_scanner()
    except Exception as e:
        logging.warning(f"drift scanner start failed: {e}")

    # MK Jul 2026 — #612 Phase 2: cross-cluster EVPN drift scanner (6h cadence,
    # detect-only unless multi_sdn_drift_reconcile is opted in)
    try:
        start_multi_sdn_scanner()
    except Exception as e:
        logging.warning(f"multi_sdn scanner start failed: {e}")

    # MK Dec 2026 - the BGP sessions of the cross-cluster spans verified once, read again
    # every 15 min on the active, an alert when one that was up goes down (#1154)
    try:
        start_evpn_watch()
    except Exception as e:
        logging.warning(f"EVPN peer watch start failed: {e}")

    # MK May 2026 — SIEM forwarder worker
    try:
        start_siem_worker()
    except Exception as e:
        logging.warning(f"siem worker start failed: {e}")

    # NS May 2026 — snapshot scheduler (60s tick, idempotent)
    try:
        start_snap_scheduler()
    except Exception as e:
        logging.warning(f"snapshot scheduler start failed: {e}")

    # MK Nov 2026 - the federation's sync and lease workers, only when the federation is
    # switched on (off by default). A switch later on starts them without a restart
    try:
        from pegaprox.core import federation as _fed_core
        # an inherited identity whose drop failed earlier goes first; until it is gone the
        # federation stays off here
        _fed_core.retry_forget()
        if _fed_core.enabled():
            _fed_core.start_workers()
    except Exception as e:
        logging.warning(f"federation worker start failed: {e}")
