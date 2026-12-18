        // ═══════════════════════════════════════════════════════════
        // The migration of one ESXi guest to Proxmox VE: the form - LW Dec 2026
        // Modern's wizard (dashboard.js) and the one of Corporate Redesigned (cr_esxi_migrate.js) fill the
        // same form, build the same request from it and ask the same routes: the plan of the guest, a dry
        // run of the request (the review, and without the maps the bridges and storages of the target
        // node) and the start. A choice added here reaches both wizards. The ESXi password and the
        // Windows login stay in the form of the wizard that holds it and go with the start only.
        // ═══════════════════════════════════════════════════════════

        // a new form; the review and the inventory are dry runs of it
        function v2pFormStart() {
            return {
                target_cluster: '', target_node: '', target_storage: '', esxi_user: 'root', esxi_password: '',
                network_bridge: 'vmbr0', net_vlan_tag: '',
                start_after: true, remove_source: false, transfer_mode: 'vmkfstools_clone', bios: 'auto', preserve_mac: true,
                // #562 - hold before the final switchover until the operator confirms
                wait_for_confirmation: false,
                // hardware overrides (#222)
                ostype: 'auto', scsihw: 'auto', disk_bus: 'auto', vga: 'std', net_driver: 'auto',
                sockets: 0, cores_per_socket: 0, memory: 0, cpu_type: 'host',
                // advanced
                disk_format: 'raw', disk_cache: 'none', disk_iothread: true, disk_discard: 'on', disk_ssd: false, aio_mode: '',
                secure_boot: null, tpm_enabled: null, tpm_version: 'v2.0', numa: false,
                hotplug: 'disk,network', agent: true, balloon: 0, onboot: false, protection: false, tags: '', description: '',
                // NS Apr 2026 - the Open Collective note: Start stays off until it is ticked, in every run of a wizard.
                // The page keeps it, the request never carries it
                oc_acknowledge: false,
                // LW Nov 2026 - VirtIO drivers: null leaves it to the server (a Windows guest is prepared
                // automatically after the copy), false turns that off
                install_virtio_drivers: null, virtio_iso_path: '',
                // LW Nov 2026 (#1252) - off: nothing is installed on the target node
                allow_package_install: true,
                // LW Nov 2026 - two-stage boot: null = on for Windows guests, false = off. The Windows login of
                // the optional preparation in the guest lives for one wizard only
                two_stage_boot: null, guest_prep: false, guest_user: '', guest_password: '',
                // empty: the default of the mode and the guest (v2pVerifyFor)
                verify: '',
            };
        }

        // verify: full by default for a cold migration (offline copy, or a VM that is off) where the
        // mode can do it, the spot check otherwise; a pick wins
        function v2pVerifyFor(form, plan) {
            const fullOk = form.transfer_mode !== 'sshfs_boot';
            const cold = form.transfer_mode === 'offline' || (plan && plan.source && plan.source.power_state) === 'POWERED_OFF';
            return form.verify || (cold && fullOk ? 'full' : 'sample');
        }

        // a row per NIC and per disk of the source, in the order nic_map and disk_map count them
        function v2pPlanRows(plan) {
            const src = (plan && plan.source) || {};
            return {
                nics: (src.nics || []).map((n, i) => ({ index: i, bridge: '', vlan: '', skip: false })),
                disks: (src.disks || []).map((d, i) => ({ index: i, storage: '', skip: false })),
            };
        }

        // the clusters of the plan the caller may migrate to, and the storages for disks a node of one has
        const v2pTarget = (plan, cluster) => (((plan && plan.targets) || []).find(tg => tg.cluster_id === cluster) || null);
        function v2pNodeStorages(plan, cluster, node) {
            const tg = v2pTarget(plan, cluster);
            return (tg && tg.storages && tg.storages[node]) || [];
        }

        // The request: the form with the verify mode it means, a row per NIC and per disk, the Windows
        // login with the preparation in the guest only. The dry run of the review leaves out both
        // passwords and the support note; Start sends what the review checked plus the passwords.
        function v2pMigrateBody(form, plan, nicRows, diskRows, dryRun) {
            const body = { ...form, verify: v2pVerifyFor(form, plan) };
            // the support note is the page's business; ticking it must not make a review stale
            delete body.oc_acknowledge;
            if (nicRows.length) body.nic_map = nicRows.map(r => {
                const row = { index: r.index, skip: !!r.skip };
                // a NIC left behind takes nothing along: the server checks a VLAN typed before it was skipped
                if (row.skip) return row;
                if (r.bridge) row.bridge = r.bridge;
                // no vlan key = the default tag above; the server checks the value
                if (String(r.vlan ?? '').trim() !== '') row.vlan = String(r.vlan).trim();
                return row;
            });
            if (diskRows.length) body.disk_map = diskRows.map(r => {
                const row = { index: r.index, skip: r.index === 0 ? false : !!r.skip };
                if (r.storage) row.storage = r.storage;
                return row;
            });
            // the ISO as its field shows it: trimmed, and empty while no preparation mounts it
            body.virtio_iso_path = v2pIsoOn(form) ? String(form.virtio_iso_path ?? '').trim() : '';
            // the Windows login goes along only with the preparation in the guest,
            // and its password only with the real start (as the ESXi password)
            if (!body.guest_prep) {
                delete body.guest_user;
                delete body.guest_password;
            }
            if (dryRun) {
                body.dry_run = true;
                delete body.esxi_password;
                delete body.guest_password;
            }
            return body;
        }

        // the preparation in the guest turned on or off; the login goes with it. Live Clone copies what the
        // preparation writes in the downtime: Auto takes Snapshot-Iterative for it, and Live Clone where that
        // cannot run, so turning it on picks Auto over Live Clone (a mode picked by hand stays)
        function v2pGuestPrepPatch(form, on) {
            return { guest_prep: on, ...(on ? {} : { guest_user: '', guest_password: '' }),
                     ...(on && form.transfer_mode === 'vmkfstools_clone' ? { transfer_mode: 'auto' } : {}) };
        }

        // the VirtIO ISO is mounted by the automatic preparation (not with Live Mirror) or by the one in
        // the guest; otherwise its field is hidden and a path typed before goes nowhere
        const v2pIsoOn = (form) => (form.install_virtio_drivers !== false && form.transfer_mode !== 'sshfs_boot') || !!form.guest_prep;

        // the preparation in the guest is asked for and its login is not complete
        const v2pLoginMissing = (form) => !!form.guest_prep && (!form.guest_user || !form.guest_password);

        // --- the routes ------------------------------------------------------------------------------

        const v2pGuestUrl = (sid, vmId, what) => `${API_URL}/vmware/${encodeURIComponent(sid)}/vms/${encodeURIComponent(vmId)}/${what}`;

        // the plan of a guest: its disks, NICs and hardware, and the clusters the caller may migrate to.
        // A refusal says the server's words (error), a request that did not come back its status 0
        async function v2pReadPlan(authFetch, sid, vmId) {
            try {
                const resp = await authFetch(v2pGuestUrl(sid, vmId, 'migration-plan'));
                const data = resp ? await resp.json().catch(() => ({})) : {};
                if (resp && resp.ok) return { ok: true, data };
                return { ok: false, error: (data && data.error) || '', status: resp ? resp.status : 0 };
            } catch (e) {
                return { ok: false, error: e.message, status: 0 };
            }
        }

        // the bridges and storages the target node offers, for the NIC and disk rows: a dry run without
        // maps answers with them (the list the server checks against) and with what it says of the
        // guest (windows_prep). The package check belongs to the review, not to every target change (#1252)
        async function v2pReadInventory(authFetch, sid, vmId, form) {
            try {
                const resp = await authFetch(v2pGuestUrl(sid, vmId, 'migrate'), {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ target_cluster: form.target_cluster, target_node: form.target_node,
                                           target_storage: form.target_storage, dry_run: true, check_packages: false }),
                });
                return resp && resp.ok ? await resp.json().catch(() => null) : null;
            } catch (e) {
                return null;
            }
        }

        // the review: a dry run of the request (key, without the passwords). A refusal and a request that
        // failed come back as a review that does not fit, with the reason
        async function v2pCheck(authFetch, sid, vmId, key, t) {
            const failed = (why) => ({ ok: false, errors: [why], warnings: [], nics: [], disks: [], storages: [] });
            try {
                const resp = await authFetch(v2pGuestUrl(sid, vmId, 'migrate'), {
                    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: key,
                });
                const data = (resp ? await resp.json().catch(() => ({})) : null) || {};
                if (resp && resp.ok) return data;
                return failed(data.error || t('v2pReviewError'));
            } catch (e) {
                return failed(`${t('v2pReviewError')}: ${e.message}`);
            }
        }

        // the start, with the request the review checked and the passwords
        async function v2pStart(authFetch, sid, vmId, body) {
            try {
                const resp = await authFetch(v2pGuestUrl(sid, vmId, 'migrate'), {
                    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
                });
                const data = resp ? await resp.json().catch(() => ({})) : {};
                if (resp && resp.ok) return { ok: true, data };
                return { ok: false, error: (data && data.error) || '', status: resp ? resp.status : 0 };
            } catch (e) {
                return { ok: false, error: e.message, status: 0 };
            }
        }
