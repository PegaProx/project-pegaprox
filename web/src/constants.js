        // ═══════════════════════════════════════════════════════════
        // React Setup - LW
        // Using production build for performance
        // Babel transpiles on-the-fly (fine for our use case)
        // ═══════════════════════════════════════════════════════════
        const { useState, useEffect, useRef, useCallback, useMemo, createContext, useContext } = React;
        
        // NS: API runs on same origin, Flask serves both frontend and API
        // This makes deployment super easy - just one process
        const API_URL = window.location.origin + '/api';
        // const API_URL = 'http://localhost:5000/api';  // local dev
        // const API_URL = 'https://pegaprox.internal/api' // old staging
        
        // NS: Central version constant - keep in sync with backend PEGAPROX_VERSION
        const PEGAPROX_VERSION = "1.6.0";
        const DEBUG = false; // set true for verbose logging

        // Human-readable cluster label. Rename only writes display_name; name is
        // the value typed at add time and is not unique across clusters.
        const clusterLabel = (c) => (c && (c.display_name || c.name || c.id)) || '';

        // LW Dec 2026 - the kind of a cluster entry: proxmox, xcpng, esxi or incus (#542). What only
        // Proxmox VE has asks isPveCluster(), so a kind added later starts without it
        const clusterKind = (c) => (c ? (c.cluster_type || 'proxmox') : '');
        const isPveCluster = (c) => clusterKind(c) === 'proxmox';
        const CLUSTER_KIND_LABELS = { proxmox: 'Proxmox', xcpng: 'XCP-ng', esxi: 'ESXi', incus: 'Incus' };
        const clusterKindLabel = (c) => CLUSTER_KIND_LABELS[clusterKind(c)] || clusterKind(c);
        // LW Dec 2026 - what an Incus cluster offers beyond the read path and power (#542), one entry a
        // feature with the routes (blueprint.function) it needs. The server's gate (core/incus_routes.py)
        // answers every other route of an Incus cluster with NOT_ON_INCUS, so a feature is listed here
        // only while all of its routes are listed there (tests/test_incus_ui_flags_match_the_gate.py)
        const INCUS_FEATURES = {
            // the create wizard: a guest from a local image, on a member or where Incus places it
            create: ['vms.create_vm_api', 'vms.create_container_api', 'vms.get_templates_api', 'vms.get_storage_list_api',
                     'vms.get_network_list_api', 'vms.get_cluster_nodes_status_api', 'nodes.get_node_task_status_api',
                     'nodes.get_node_task_log_api'],
            // an empty VM that boots an ISO volume of a pool
            iso: ['vms.get_iso_list_api'],
            // the images of the remotes, pulled through the Incus server before the create
            catalog: ['incus_catalog.get_catalog_remotes', 'incus_catalog.get_catalog', 'incus_catalog.pull_catalog_image',
                      'incus_catalog.get_catalog_pulls'],
            // the pools and what is in them, an ISO upload, a volume taken away
            storage: ['vms.get_storage_list', 'vms.get_datastores', 'vms.get_datastore_content', 'vms.delete_datastore_content',
                      'vms.upload_to_datastore'],
            // a pool made on every member from the disks they have free, and taken down again
            pools: ['incus_infra.pool_options', 'incus_infra.create_pool', 'incus_infra.delete_pool', 'datacenter.get_node_disks_api'],
            // the networks of the cluster, a bridge made on every member and taken down again, and what a member has
            networks: ['nodes.get_cluster_networks_api', 'incus_infra.create_network', 'incus_infra.delete_network', 'nodes.get_node_network_api'],
            // whether every member answers
            check: ['incus_infra.connection_check'],
            // of one guest: settings, disks, NICs and the CD-ROM (core/incus_policy.py decides per caller)
            config: ['vms.update_vm_config_api', 'vms.resize_vm_disk_api', 'vms.add_disk_api', 'vms.remove_disk_api',
                     'vms.set_cdrom_api', 'vms.add_network_api', 'vms.update_network_api', 'vms.remove_network_api'],
            snapshots: ['vms.get_snapshots_api', 'vms.create_snapshot_api', 'vms.delete_snapshot_api', 'vms.rollback_snapshot_api',
                        'vms.check_snapshot_capability_api'],
            clone: ['vms.clone_vm_api'],
            delete: ['vms.delete_vm_api'],
            // the text console, and the shell for whoever holds vm.exec on the guest
            console: ['__flask_sock.vm_terminal_websocket_proxy'],
            // LW Dec 2026 - phase 3a: a guest moved to another member (cold, live, or stopped and started
            // again), one or several at a time; a move between clusters stays Proxmox VE's
            migrate: ['vms.migrate_vm_api', 'vms.migrate_check_api', 'vms.bulk_migrate_api'],
            // a member evacuated and restored by Incus (cluster.evacuate and its restore)
            maintenance: ['vms.set_maintenance_mode', 'vms.get_maintenance_status', 'vms.exit_maintenance_mode_api',
                          'vms.acknowledge_maintenance_warning', 'vms.maintenance_capacity_preview_api',
                          'vms.get_node_progress'],
            // the apt updates of the members over SSH, one member or all of them in a rolling run
            updates: ['vms.start_node_update', 'vms.get_update_status', 'vms.clear_update_status_api',
                      'groups.get_node_apt_updates_api', 'groups.refresh_node_apt_api', 'settings.check_cluster_updates',
                      'settings.get_cluster_update_status', 'settings.start_rolling_update', 'settings.cancel_rolling_update',
                      'settings.resume_rolling_update', 'settings.clear_rolling_update_status',
                      'settings.get_rolling_update_history', 'settings.get_rolling_update_plan',
                      'schedules.get_update_schedule', 'schedules.set_update_schedule', 'schedules.delete_update_schedule'],
            // the backups Incus keeps with a guest; the export and the import are an admin's
            backups: ['vms.get_vm_backups', 'vms.create_vm_backup', 'vms.delete_vm_backup', 'incus_backups.export_backup',
                      'incus_backups.import_backup'],
            // the shell of a member over SSH, with the login the operator types, and the address it logs in at
            nodeShell: ['__flask_sock.node_shell_websocket_proxy', 'nodes.get_node_ip_api'],
            // the journal of a member over SSH
            syslog: ['nodes.get_node_syslog_api'],
            // LW Dec 2026 - phase 3b: the projects of the cluster as its pools, the grants on them, the limits Incus
            // keeps per project (read only) and those a create may go to. A project is neither made nor removed here
            projects: ['users.get_cluster_pools', 'users.get_pool_details', 'users.get_pool_permissions_api',
                       'users.add_pool_permission_api', 'users.delete_pool_permission_api',
                       'users.get_all_pool_permissions_api', 'users.refresh_pool_cache_api',
                       'incus_projects.get_project_limits', 'incus_projects.get_create_projects'],
            // the healing Incus does itself when a member is gone, and the threshold an administrator sets
            healing: ['clusters.get_ha_status', 'clusters.get_ha_status_detailed', 'incus_cluster.set_healing'],
            // the balancer of PegaProx: running VMs that move live, never a container; dry run until it is switched off
            balancer: ['clusters.trigger_balance_now', 'clusters.get_excluded_nodes', 'clusters.set_excluded_nodes',
                       'clusters.add_excluded_node', 'clusters.remove_excluded_node', 'clusters.get_excluded_vms',
                       'clusters.add_excluded_vm', 'clusters.remove_excluded_vm'],
            // the graphical console of a VM: SPICE, one socket a channel through the relay of the server
            spice: ['incus_spice.open_session', '__flask_sock.incus_spice_channel'],
            // LW Dec 2026 - phase 4a: the root disk of a guest to another pool, cold (a running guest with restart);
            // Incus deletes the guest's backups with it, so the dialog names them first
            moveDisk: ['vms.move_disk_api'],
            // LW Dec 2026 - phase 4b: the profiles of a project, read by whoever sees the project, changed by an
            // admin limited to no tenant, each change with the ETag of the read it was made on
            profiles: ['incus_profiles.list_profiles', 'incus_profiles.get_profile', 'incus_profiles.create_profile',
                       'incus_profiles.update_profile', 'incus_profiles.rename_profile', 'incus_profiles.delete_profile'],
            // a project made, renamed and removed (only empty, never with force) and its limits set, an admin's
            projectAdmin: ['incus_projects.get_project', 'incus_projects.create_project', 'incus_projects.update_project',
                           'incus_projects.rename_project', 'incus_projects.delete_project', 'incus_projects.set_project_limits'],
            // the client certificate PegaProx signs in with, replaced, in the Connection check
            identity: ['incus_cluster.rotate_identity'],
            // the SSH host keys of the members dropped, so the next connect pins them anew
            repin: ['clusters.repin_cluster_host_keys'],
            // what a member is built of, read when the tab opens
            hardware: ['incus_cluster.member_hardware'],
            // the reports: costs, topology, the summary, the CVE scan of the members that have debsecan
            costs: ['costs.cluster_summary', 'costs.per_vm'],
            topology: ['topology.topology'],
            reportSummary: ['reports.get_cluster_report_summary'],
            cveScan: ['reports.scan_all_nodes_cves', 'reports.scan_single_node_cves'],
            // the moves of one guest the balancer recorded
            migrationHistory: ['history.get_vm_migration_history'],
            // drift of the instances, profiles, projects, networks and pools against a baseline (no policy checks yet)
            drift: ['drift.drift_status', 'drift.list_events', 'drift.manual_scan', 'drift.reset_baseline',
                    'drift.get_policy', 'drift.set_policy'],
            // the read-only check of a member against incus-debian-cis; nothing is applied or rolled back
            compliance: ['reports.check_hardening'],
            // LW Dec 2026 - phase 4c: the System tab of a member, its DNS, hosts file and timezone over SSH. A change
            // goes with the digest of the read it was made on; resolv.conf only where no manager owns it, never the clock
            nodeSystem: ['nodes.get_node_dns_api', 'nodes.update_node_dns_api', 'nodes.get_node_hosts_api',
                         'nodes.update_node_hosts_api', 'nodes.get_node_time_api', 'nodes.update_node_time_api'],
            // LW Dec 2026 - the alert rules of the cluster, what fired and the mutes: rows of our own database, the
            // Alerts sub tab of Automation (incus_admin.js INCUS_VIEWS)
            alerts: ['alerts.get_cluster_alerts', 'alerts.create_cluster_alert', 'alerts.update_cluster_alert',
                     'alerts.delete_cluster_alert', 'alerts.get_active_alerts', 'alerts.ack_active_alert',
                     'alerts.list_alert_mutes', 'alerts.create_alert_mute', 'alerts.delete_alert_mute',
                     'alerts.list_cluster_alert_channels'],
        };
        const incusCan = (c, what) => clusterKind(c) === 'incus' && Object.prototype.hasOwnProperty.call(INCUS_FEATURES, what);
        // the kinds the create entries were there for, and an Incus cluster while its wizard is served
        const clusterCreatesGuests = (c) => ['proxmox', 'xcpng', 'esxi'].includes(clusterKind(c)) || incusCan(c, 'create');
        // and the kinds that do more with a guest or a node than read it and switch it on and off:
        // console, settings, migrate, clone, delete, snapshots, tags, maintenance, updates, reboot.
        // An Incus cluster is none of them: what it has of these is asked one by one with incusCan()
        // (since phase 3a its moves, maintenance, updates, backups, member shell and journal too, since 3b its
        // projects, its healing, the balancer and the graphical console)
        const clusterHasTools = (c) => ['proxmox', 'xcpng', 'esxi'].includes(clusterKind(c));

        // LW Nov 2026 (#1228) - a drag that starts in a dialog (selecting what was typed in a
        // field) and ends on its backdrop makes the browser click the nearest element holding
        // both ends, the backdrop, and the backdrops close their dialogs on click, with all
        // that was typed. That click is dropped before React sees it: it lands on an element
        // around where the press began, and the press was in a field one drags in (text, a
        // slider) or selected text. A click on the backdrop itself, a button pressed on its
        // icon and let go on its label, or a checkbox let go on its label, goes through.
        const DRAG_FIELDS = 'textarea, select, [contenteditable="true"], input:not([type="checkbox"]):not([type="radio"])'
            + ':not([type="button"]):not([type="submit"]):not([type="reset"]):not([type="image"])';
        if (typeof document !== 'undefined' && !window.__ppDragClickGuard) {
            window.__ppDragClickGuard = true;
            let pressedOn = null;
            document.addEventListener('mousedown', (e) => { pressedOn = e.target; }, true);
            document.addEventListener('click', (e) => {
                const from = pressedOn;
                pressedOn = null;
                const to = e.target;
                if (!from || from === to || !(to instanceof Node) || !(from instanceof Node) || !to.contains(from)) return;
                const typing = from instanceof Element && from.closest(DRAG_FIELDS);
                const sel = window.getSelection ? window.getSelection() : null;
                if (typing || (sel && !sel.isCollapsed)) e.stopPropagation();
            }, true);
        }

        // NS: global time formatting — reads user pref from localStorage
        // NS Jul 2026 (perf): fmtDate/fmtTime are called thousands of times per render
        // (every task/log/VM/taskbar timestamp). Each call used dt.toLocaleString(...)
        // which internally CONSTRUCTS a fresh Intl.DateTimeFormat every time — one of
        // the slowest common JS ops. A live Chrome trace (config-modal typing) showed
        // fmtDate alone eating ~1.5s of a few seconds. Cache the formatter per
        // (kind, 12h, options) key and reuse it via .format() — ~100x cheaper, same
        // output. h12 is still read per call so a 12h/24h toggle takes effect at once.
        const _dtfCache = {};
        function _dtf(kind, h12, opts) {
            const key = kind + (h12 ? '1' : '0') + '|' + JSON.stringify(opts || {});
            let f = _dtfCache[key];
            if (!f) {
                const base = kind === 'T'
                    ? { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: h12 }
                    : kind === 'M'
                        ? { hour: '2-digit', minute: '2-digit', hour12: h12 }
                        : { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: h12 };
                try { f = new Intl.DateTimeFormat(undefined, { ...base, ...(opts || {}) }); }
                catch (_) { f = new Intl.DateTimeFormat(); }
                _dtfCache[key] = f;
            }
            return f;
        }
        function fmtDate(d, opts = {}) {
            if (!d) return '';
            const dt = d instanceof Date ? d : new Date(typeof d === 'number' && d < 1e12 ? d * 1000 : d);
            if (isNaN(dt)) return '';
            const h12 = localStorage.getItem('pegaprox-time-format') === '12h';
            return _dtf('D', h12, opts).format(dt);
        }
        function fmtTime(d) {
            if (!d) return '';
            const dt = d instanceof Date ? d : new Date(typeof d === 'number' && d < 1e12 ? d * 1000 : d);
            if (isNaN(dt)) return '';
            const h12 = localStorage.getItem('pegaprox-time-format') === '12h';
            return _dtf('T', h12, null).format(dt);
        }
        // LW Oct 2026 - hour and minute in browser time on the same 12h/24h setting, for
        // chart axes where seconds are noise; opts add parts (month, day, second)
        function fmtClock(d, opts) {
            if (!d) return '';
            const dt = d instanceof Date ? d : new Date(typeof d === 'number' && d < 1e12 ? d * 1000 : d);
            if (isNaN(dt)) return '';
            const h12 = localStorage.getItem('pegaprox-time-format') === '12h';
            return _dtf('M', h12, opts || null).format(dt);
        }

        // NS: timezone list for node time config (matches backend get_timezones)
        const TIMEZONES = [
            'UTC', 'Europe/Berlin', 'Europe/Vienna', 'Europe/Zurich', 'Europe/London',
            'Europe/Paris', 'Europe/Amsterdam', 'Europe/Brussels', 'Europe/Rome',
            'Europe/Madrid', 'Europe/Warsaw', 'Europe/Prague', 'Europe/Budapest',
            'Europe/Stockholm', 'Europe/Helsinki', 'Europe/Athens', 'Europe/Moscow',
            'America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles',
            'America/Toronto', 'America/Vancouver', 'America/Sao_Paulo', 'America/Mexico_City',
            'Asia/Tokyo', 'Asia/Shanghai', 'Asia/Hong_Kong', 'Asia/Singapore', 'Asia/Seoul',
            'Asia/Dubai', 'Asia/Kolkata', 'Asia/Bangkok', 'Asia/Jakarta',
            'Australia/Sydney', 'Australia/Melbourne', 'Australia/Perth',
            'Pacific/Auckland', 'Pacific/Fiji',
            'Africa/Cairo', 'Africa/Johannesburg', 'Africa/Lagos',
        ];


        // MK Sep 2026 (#642) - a plugin can be limited to certain clusters.
        // Both layouts build their own plugin list, so the rule lives here once.
        // No scope at all means every cluster: that is where every plugin starts and
        // what every installation had before the column existed. Getting this the
        // wrong way round would hide all of them.
        function pluginAppliesToCluster(plugin, clusterId) {
            const scope = (plugin && plugin.clusters) || [];
            if (!scope.length) return true;
            return !!clusterId && scope.indexOf(clusterId) >= 0;
        }

        // LW Oct 2026 (#1159) - the storage figure of a cluster is the room for VM and CT disks.
        // A PBS datastore or a share for backups, ISOs and templates only would blow it up, so
        // only a storage whose content names images or rootdir counts. Same rule as the server.
        function holdsGuestDisks(ds) {
            const c = ds && ds.content;
            const list = Array.isArray(c) ? c : (typeof c === 'string' ? c.split(',') : []);
            return list.some(x => { const v = String(x).trim(); return v === 'images' || v === 'rootdir'; });
        }

        // used/total over a /datastores answer ({shared, local: {node: [...]}}): a shared
        // storage once, a local one per node
        function guestStorageTotals(datastores) {
            const shared = (datastores && datastores.shared) || [];
            const seen = new Set(shared.map(d => d.storage));
            const all = [...shared];
            Object.values((datastores && datastores.local) || {}).forEach(list => {
                (list || []).forEach(d => { if (!seen.has(d.storage)) all.push(d); });
            });
            let used = 0, total = 0;
            all.filter(holdsGuestDisks).forEach(d => { used += d.used || 0; total += d.total || 0; });
            return { used, total };
        }


        // =====================================================
        // TRANSLATION SYSTEM
        // LW: German first because thats what we started with
        // English added later. Some keys might still be missing
        // TODO: Maybe add French/Spanish someday?
        // FIXME: some keys are definitely duplicated, cleanup needed
        // =====================================================
