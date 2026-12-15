        // ═══════════════════════════════════════════════════════════
        // Corporate Redesigned: the sections of an OCFS2 domain - LW Dec 2026
        // What CrOcDomain (cr_ocfs2.js) mounts for a domain PegaProx manages: the heartbeat regions,
        // the nodes, the heartbeat timing, the cluster network, the kernels, the guest disk hints
        // and the guest disk timeouts, each taking {clusterId, d, gate, full, onChanged}. Plus the
        // dialogs a datastore row and the domain header open (grow, rescan, slots, fsck, lock waits,
        // the disks of a datastore, support bundle, add node), which CrOcOpsDialog hands out by kind.
        // What a section shows is the status the panel read (d); nothing here reads on a timer but
        // a support bundle while it is collected. The lock waits are read live on Explain only, the
        // LUNs, the cluster nodes, the guests and the kernel list when their dialog or section
        // opens, the disks of a datastore from the status cache when theirs opens, the disk
        // timeouts inside the guests on a click. Every change of the nodes goes
        // through CrOcFlow: planned first, then started with the digest of the plan on screen. The
        // array of a LUN is a field of the database and the tested kernels a list of the server:
        // both are written directly, the kernels and the guest timeouts with the password again.
        // LW Dec 2026: a kernel nobody checked on this cluster gets a check per node (planned like
        // every node change; its job shows the run through CrOcKqRun), and the pin guard of the
        // domain is switched directly with the password, as the tested kernels are.
        // ═══════════════════════════════════════════════════════════

        const CR_OCS_TARGETS = [3, 4, 5];
        const CR_OCS_TARGET_WORD = { 3: 'ocfs2RegionTarget3', 4: 'ocfs2RegionTarget4', 5: 'ocfs2RegionTarget5' };
        // on two arrays an even count gets one region more or one fewer (ocfs2_regions.region_plan)
        const crOcsTargetWord = (n, arrays) => (arrays === 2 && n === 4 ? 'ocfs2RegionTarget4Two' : CR_OCS_TARGET_WORD[n]);
        const CR_OCS_TARGET_DEFAULT = 4;
        const CR_OCS_RELEASE_MAX = 5;
        const CR_OCS_FIX_MAX = 100;
        const CR_OCS_BUNDLE_POLL = 3000;
        const CR_OCS_BUNDLE_RE = /^[0-9a-f]{16}$/;
        const CR_OCS_SHA_RE = /^[0-9a-f]{64}$/;
        // ocfs2_state.KERNEL_RE and KERNEL_NOTE_MAX; the server checks again
        const CR_OCS_KERNEL_RE = /^[0-9][A-Za-z0-9.+_~-]{0,63}$/;
        const CR_OCS_NOTE_MAX = 200;
        // the heartbeat warns at a quarter of the dead time and is critical at half of it, the
        // point where the kernel starts its timeout negotiation
        const CR_OCS_HB_WARN = 25;
        const CR_OCS_HB_CRIT = 50;
        const CR_OCS_LOCK_WARN_MS = 10000;
        const CR_OCS_LOCK_CRIT_MS = 30000;
        // the placement verdict in a word, for the badge of the regions; the sentence is its title
        const CR_OCS_VERDICT_SHORT = { spread: 'ocfs2VerdictShortSpread', one_array: 'ocfs2VerdictShortOneArray', single: 'ocfs2VerdictShortSingle' };
        const crOcsVerdictShort = (v) => CR_OCS_VERDICT_SHORT[v] || (String(v || '').startsWith('half_on') ? 'ocfs2VerdictShortHalf' : 'ocfs2StateUnknown');
        const CR_OCS_REGION_STATE = { live: ['1', 'ocfs2RegionLive'], failed: ['0', 'ocfs2RegionFailed'],
                                      missing: ['0', 'ocfs2RegionMissing'], not_started: ['0', 'ocfs2RegionNotStarted'] };
        // the lock types the waiters name, by their letter or by word
        const CR_OCS_LOCK_TYPE = { M: 'ocfs2LockTypeInode', inode: 'ocfs2LockTypeInode', W: 'ocfs2LockTypeRw', rw: 'ocfs2LockTypeRw',
                                   'read/write': 'ocfs2LockTypeRw', O: 'ocfs2LockTypeOpen', open: 'ocfs2LockTypeOpen' };
        // guests-recover takes at most this many VMs in one run (ocfs2_datapath.RECOVER_MAX)
        const CR_OCS_RECOVER_MAX = 20;
        // the guest disk timeouts: the guests one check reads through their agent, and one fix sets
        const CR_OCS_TIMEOUT_MAX = 50;
        const CR_OCS_OS_WORD = { linux: 'ocfs2GuestOsLinux', windows: 'ocfs2GuestOsWindows' };
        // why a guest was not read or not set, in the UI's words; the server's sentence follows
        const CR_OCS_GUEST_CODES = {
            not_on_datastore: 'ocfs2GuestCodeNotOnDatastore', not_running: 'ocfs2GuestCodeNotRunning',
            over_limit: 'ocfs2GuestCodeOverLimit', no_time: 'ocfs2GuestCodeNoTime', unreadable: 'ocfs2GuestCodeUnreadable',
            agent_off: 'ocfs2GuestCodeAgentOff', agent_silent: 'ocfs2GuestCodeAgentSilent', agent_error: 'ocfs2GuestCodeAgentError',
            exec_blocked: 'ocfs2GuestCodeExecBlocked', no_disks: 'ocfs2GuestCodeNoDisks', os_unknown: 'ocfs2GuestCodeOsUnknown',
            write_failed: 'ocfs2GuestCodeWriteFailed', not_taken: 'ocfs2GuestCodeNotTaken', unconfirmed: 'ocfs2GuestCodeUnconfirmed',
        };
        // the guest disk hints of the look: one item per datastore and code, cache=unsafe once per disk
        const CR_OCS_HINTS = ['disk_cache_unsafe', 'disk_error_policy', 'datastore_disks_without_discard', 'disk_cache_buffered',
                              'disk_controller_shared', 'disk_no_iothread', 'disk_emulated_bus'];
        // the hints the drive fix answers, and what it sets
        const CR_OCS_FIXES = { datastore_disks_without_discard: 'discard', disk_error_policy: 'error_policy' };
        // the items that offer Repair regions; taking the nodes' set into the database only fits
        // a node that runs another set than the database holds. A failed bit a removed region
        // left offers Add heartbeat LUN on its own line too: a new region may take its number. A
        // node only a failed region keeps live goes once Repair removes that region; region
        // numbers that differ offer it where the item says cluster.conf has another order
        const CR_OCS_REPAIR = ['heartbeat_region_set_differs', 'heartbeat_conf_stale', 'region_conf_stale', 'heartbeat_lun_missing',
                               'heartbeat_region_missing', 'heartbeat_region_failed', 'heartbeat_failed_bit_stale',
                               'heartbeat_node_held'];
        // what GET /luns refuses of a former heartbeat LUN of the domain only because it still
        // carries that region; the plan lets these pass (ocfs2_regions.FORMER_ACCEPTS)
        const CR_OCS_FORMER_ACCEPTS = ['lun_has_ocfs2', 'deep_head_not_zero', 'deep_tail_not_zero', 'deep_samples_not_zero', 'deep_signature'];

        // what each write of this file hands CrOcFlow as its form: the fields of the plan's query and
        // of the route's body, under their own names (digest, password and typed come from the flow).
        // Flags are booleans, lists are arrays; an empty array or fsck node means PegaProx picks. A
        // recovery always names its target
        const CR_OCS_FORMS = {
            'heartbeat-add': ['wwid', 'array', 'placement_ack'],
            'heartbeat-release': ['wwids', 'placement_ack'],
            'regions-apply': ['region_target', 'primary_array', 'placement_ack', 'adopt', 'absent_ok', 'offline'],
            'node-add': ['node', 'packages'],
            'datastore-rescan': ['storeid'],
            'datastore-grow': ['storeid'],
            'datastore-slots': ['storeid', 'slots', 'stop_guests'],
            'datastore-fsck': ['storeid', 'mode', 'node', 'remount'],
            'guests-recover': ['guests', 'target'],
            'kernel-qualify': ['node', 'kernel', 'soak_minutes', 'return_guests'],
        };

        function crOcsForm(op, values) {
            const v = values && typeof values === 'object' ? values : {};
            const out = {};
            (CR_OCS_FORMS[op] || []).forEach(k => { if (v[k] !== undefined) out[k] = v[k]; });
            return out;
        }

        const crOcsObj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : null);
        const crOcsStr = (v) => (typeof v === 'string' ? v : '');
        const crOcsNum = (v) => (Number.isFinite(v) ? v : null);

        // what this account may do here, on top of the panel's gate: the region routes and the node
        // routes take the Admin role (gate.domain), the array of a LUN, slots and fsck storage.config,
        // a guest recovery vm.migrate, vm.stop and vm.start (it stops each guest and starts it on the
        // target), the kernel list the Admin role on an instance that acts. grow
        // is the gate's own word, it knows the online-grow switch. A kernel check takes a node out
        // and reboots it: the Admin role with the switch on, as the node routes
        function crOcsCan(gate, user) {
            const g = gate && typeof gate === 'object' ? gate : {};
            const perms = Array.isArray(user && user.permissions) ? user.permissions : [];
            const role = !!user && user.role === 'admin';
            const has = (p) => role || perms.includes(p);
            const config = g.write === true && has('storage.config');
            return {
                regions: g.domain === true, nodes: g.domain === true, qualify: g.domain === true, lun: config, config,
                grow: config && g.grow === true, fix: g.write === true, rejoin: g.write === true,
                recover: g.write === true && has('vm.migrate') && has('vm.stop') && has('vm.start'),
                kernels: role && g.admin === true && g.live === true,
                live: g.admin === true && g.live === true,
                // the guest agent takes vm.config, as its own routes do; setting a timeout writes
                // inside the guests as root, a console's worth, and not while the switch is off
                timeouts: g.admin === true && g.live === true && has('vm.config'),
                timeoutsFix: g.write === true && has('vm.config') && has('vm.console'),
            };
        }

        // --- what the status says -----------------------------------------------------------------

        // the item module whose view carries a part: the watch keeps four under their names, the
        // regions view is the part itself
        const CR_OCS_PART_OF = { heartbeat: 'ocfs2_watch', locks: 'ocfs2_watch', network: 'ocfs2_watch', kernels: 'ocfs2_watch' };

        // a part of the look by name: at the top of the domain, in the view of the module that keeps
        // it, as one key of another item module's view (views.<module>.<part>), or as the view of the
        // module named after it (views.ocfs2_<part>). The module that keeps it goes first: the grow
        // view is keyed by storeid, and a datastore may be called locks. A part none of them carries
        // is null, which every section shows as not reported
        function crOcsPart(d, part) {
            const top = crOcsObj(d && d[part]);
            if (top) return top;
            const views = crOcsObj(d && d.views) || {};
            const own = crOcsObj(views[CR_OCS_PART_OF[part]]);
            if (own && crOcsObj(own[part])) return own[part];
            if (part === 'regions' && crOcsObj(views.ocfs2_regions)) return views.ocfs2_regions;
            const holder = Object.keys(views).sort().find(k => crOcsObj(views[k]) && crOcsObj(views[k][part]));
            if (holder) return views[holder][part];
            return crOcsObj(views[part]) || crOcsObj(views[`ocfs2_${part}`]);
        }

        // the regions of the look in o2cb's order, with the arrays they and the candidates sit on
        function crOcsRegions(d) {
            const r = crOcsPart(d, 'regions');
            if (!r) return null;
            const pos = (x) => (Number.isFinite(x.position) ? x.position : Number.MAX_SAFE_INTEGER);
            const list = crOcList(r.list).filter(x => crOcsStr(x.wwid)).slice().sort((a, b) => pos(a) - pos(b));
            const candidates = crOcList(r.candidates).filter(x => crOcsStr(x.wwid));
            const per = crOcsObj(r.per_array) || {};
            const arrays = [...new Set([...Object.keys(per), ...list.map(x => crOcsStr(x.array)), ...candidates.map(x => crOcsStr(x.array))]
                .filter(Boolean))].sort(crCompare);
            const verdict = crOcsStr(r.verdict);
            const primary = crOcsStr(r.primary_array);
            return {
                count: crOcsNum(r.count) !== null ? r.count : list.length, max: crOcsNum(r.max) || 32,
                target: CR_OCS_TARGETS.includes(r.target) ? r.target : null,
                tolerance: crOcsNum(r.tolerance), design: crOcsNum(r.tolerance_design), perArray: per, arrays, verdict,
                halves: verdict.startsWith('half_on:') ? [verdict.slice(8)] : verdict === 'half_on' ? crOcsHalves(r.half_on, per, primary) : [],
                primary, acked: r.acked === true, asPlanned: r.as_planned !== false,
                list, candidates,
            };
        }

        // the arrays a half_on verdict names: the view's half_on list, both arrays of an even split
        // over two. A view without it says only the verdict, so they come from the counts as
        // ocfs2_regions works them out: each array at half or more, the primary one first
        function crOcsHalves(listed, per, primary) {
            const own = (Array.isArray(listed) ? listed : []).filter(a => crOcsStr(a));
            if (own.length) return own.slice(0, 2);
            const keys = Object.keys(per).filter(a => Number.isFinite(per[a]) && per[a] > 0);
            const total = keys.reduce((n, a) => n + per[a], 0);
            if (keys.length < 2) return [];
            return keys.filter(a => 2 * per[a] >= total).sort((a, b) => ((a !== primary) - (b !== primary)) || crCompare(a, b));
        }

        function crOcsRepair(d) {
            const items = crOcList(d && d.items);
            return { repair: items.some(i => CR_OCS_REPAIR.includes(i.code) || (i.code === 'heartbeat_region_numbers_differ' && i.repair === true)),
                     differs: items.some(i => i.code === 'heartbeat_region_set_differs') };
        }

        // the regions whose o2hb number differs between the nodes: {severity, repair, regions:
        // [{uuid, numbers {node: number}}]}, null without the item. Info while a region change runs
        function crOcsNumbers(d) {
            const it = crOcList(d && d.items).find(i => i.code === 'heartbeat_region_numbers_differ');
            if (!it) return null;
            const regions = crOcList(it.regions).filter(x => crOcsStr(x.uuid)).map(x => {
                const per = crOcsObj(x.numbers) || {};
                return { uuid: x.uuid, numbers: Object.keys(per).filter(n => CR_OC_NODE_RE.test(n) && Number.isInteger(per[n]))
                    .sort(crCompare).map(n => [n, per[n]]) };
            });
            return { severity: CR_OC_SEV[it.severity] && it.severity !== 'refusal' ? it.severity : 'warning',
                     repair: it.repair === true, regions };
        }

        // the nodes that still count a removed region as failed: the failed bits, and how many
        // more regions the node may lose (null where the item does not say). Info while a
        // region change runs
        function crOcsStaleBits(d) {
            const out = [];
            crOcList(d && d.items).forEach(i => {
                const n = crOcsStr(i.node);
                if (i.code !== 'heartbeat_failed_bit_stale' || !CR_OC_NODE_RE.test(n) || out.some(x => x.node === n)) return;
                out.push({ node: n, bits: (Array.isArray(i.numbers) ? i.numbers : []).filter(Number.isInteger),
                           margin: Number.isInteger(i.tolerance) ? Math.max(0, i.tolerance) : null,
                           severity: CR_OC_SEV[i.severity] && i.severity !== 'refusal' ? i.severity : 'warning' });
            });
            return out.sort((a, b) => crCompare(a.node, b.node));
        }

        // the arrays whose outage an acknowledgement accepts: the ones the look found at half or
        // more (both of an even split), else the primary one picked
        const crOcsAckArrays = (r, primary) => (r && r.halves.length ? r.halves : [primary || (r && r.primary) || ''].filter(Boolean));

        function crOcsRole(t, x) {
            if (x.role === 'datastore') return crFill(t('ocfs2RegionRoleDatastore'), { storeid: crOcsStr(x.storeid) || '?' });
            if (crOcsStr(x.former_storeid)) return crFill(t('ocfs2RegionRoleKept'), { storeid: x.former_storeid });
            return t('ocfs2RegionRoleHeartbeat');
        }

        // a heartbeat LUN this domain had before (Repair regions dropped it): Add heartbeat LUN
        // takes it back as it is, without formatting. One of another domain is none
        function crOcsFormer(lun, domain) {
            const f = crOcsObj(lun && lun.former_region);
            if (!f || !crOcsStr(f.uuid) || !crOcsStr(domain) || f.domain !== domain) return null;
            return { uuid: f.uuid, label: crOcsStr(f.label) || f.uuid };
        }

        // the refusals of a former heartbeat LUN that still count; what only says it carries the
        // region goes. A signature other than OCFS2 alone stays
        function crOcsFormerRefusals(list) {
            return crOcList(list).filter(i => !(CR_OCS_FORMER_ACCEPTS.includes(i.code)
                && (i.code !== 'deep_signature' || (Array.isArray(i.types) && i.types.length === 1 && i.types[0] === 'ocfs2'))));
        }

        // the nodes of a domain with what the status knows of each: the o2cb number, online in
        // Proxmox VE (null where it does not say), read by the last look, out of the domain for
        // maintenance (on purpose, or a marker left behind), gone from the corosync membership,
        // named by a critical item
        function crOcsMembers(d) {
            const nodes = crOcsObj(d && d.nodes) || {};
            const nums = {};
            // the numbers are the members view's; a list at the top of the domain goes first
            const views = crOcsObj(d && d.views) || {};
            const listed = Array.isArray(d && d.members) ? d.members : crOcsObj(views.ocfs2_members) ? views.ocfs2_members.members : [];
            crOcList(listed).forEach(m => { if (crOcsStr(m.node) && Number.isInteger(m.number)) nums[m.node] = m.number; });
            const items = crOcList(d && d.items);
            const said = (code, n) => items.some(i => i.code === code && i.node === n);
            const names = [...new Set([...Object.keys(nodes), ...Object.keys(nums)])].filter(n => CR_OC_NODE_RE.test(n));
            return names.map(n => {
                const v = crOcsObj(nodes[n]) || {};
                return {
                    node: n, number: n in nums ? nums[n] : null, online: v.online === true ? true : v.online === false ? false : null,
                    readable: v.readable === true, out: said('maint_node_out', n), stale: said('maint_marker_stale', n),
                    gone: said('node_left_cluster', n), trouble: items.some(i => i.node === n && i.severity === 'critical'),
                };
            }).sort((a, b) => ((a.number === null) - (b.number === null)) || ((a.number || 0) - (b.number || 0)) || crCompare(a.node, b.node));
        }

        // which node actions show for one member. Remove shows for the Admin role while no change is
        // pending and stays off below 3 nodes or for a node the look could not read; Remove as dead
        // only for a node Proxmox VE has offline or the look found gone. A recovery stops the guests
        // through Proxmox VE first, so never on a node it lost
        function crOcsNodeActions(d, m, can, count) {
            const calm = !(d && d.pending);
            return {
                remove: can.nodes && calm, removeOk: m.readable && count > CR_OC_NODES[0],
                dead: can.nodes && calm && (m.online === false || m.gone),
                rejoin: can.rejoin && calm && m.stale,
                recover: can.recover && m.online !== false && !m.gone && m.trouble,
            };
        }

        // the share of the dead time a heartbeat write has been pending, one decimal; without a dead
        // time there is no share, which never reads as a calm 0
        function crOcHbPct(ms, deadMs) {
            if (!Number.isFinite(ms) || ms < 0 || !Number.isFinite(deadMs) || deadMs <= 0) return null;
            return Math.round((ms * 1000) / deadMs) / 10;
        }
        const crOcsHbTone = (pct) => (pct === null ? 'neutral' : pct >= CR_OCS_HB_CRIT ? 'error' : pct >= CR_OCS_HB_WARN ? 'warning' : 'success');
        // milliseconds as seconds: one decimal below 10 s
        function crOcAge(ms) {
            if (!Number.isFinite(ms) || ms < 0) return null;
            return ms < 10000 ? Math.round(ms / 100) / 10 : Math.round(ms / 1000);
        }

        // the heartbeat view per node. The public view has no nodes level and no regions
        function crOcsHeartbeat(d) {
            const hb = crOcsPart(d, 'heartbeat');
            if (!hb) return null;
            const nodes = crOcsObj(hb.nodes) || hb;
            return Object.keys(nodes).sort(crCompare).filter(n => crOcsObj(nodes[n])).map(n => {
                const v = nodes[n];
                const dead = Number.isFinite(v.dead_ms) && v.dead_ms > 0 ? v.dead_ms : null;
                const regions = crOcList(v.regions).map(x => ({
                    uuid: crOcsStr(x.uuid), num: crOcsNum(x.num), wwid: crOcsStr(x.wwid),
                    now: crOcsNum(x.now_ms), peak1: crOcsNum(x.peak_1h_ms), peak24: crOcsNum(x.peak_24h_ms),
                    pct: crOcHbPct(x.now_ms, dead), quorum: x.quorum !== false, failed: x.failed === true,
                }));
                const worst = crOcsNum(v.worst_pct) !== null ? v.worst_pct
                    : regions.reduce((w, x) => (x.pct !== null && (w === null || x.pct > w) ? x.pct : w), null);
                return {
                    node: n, source: v.source === 'watch' || v.source === 'sample' ? v.source : null, deadMs: dead,
                    quorum: crOcsNum(v.quorum), margin: crOcsNum(v.margin), worst,
                    failed: Array.isArray(v.failed) ? v.failed.length : crOcsNum(v.failed), regions,
                };
            });
        }

        // the lock waits of a datastore per node: on the datastore entry, or in the look's locks by storeid
        function crOcsLocks(d, ds) {
            const own = crOcsObj(ds && ds.locks);
            if (own) return own;
            const all = crOcsPart(d, 'locks');
            return all && ds ? crOcsObj(all[ds.storeid]) : null;
        }

        // one line for the datastore table. A kernel without lock statistics shows no waiter at all,
        // so a node without them never adds up to "none"
        function crOcsLockSummary(locks) {
            const out = { state: 'unknown', waiting: 0, oldest: null, node: '' };
            if (!locks) return out;
            let read = 0, blind = 0;
            Object.keys(locks).sort(crCompare).forEach(n => {
                const v = crOcsObj(locks[n]);
                if (!v) return;
                read += 1;
                if (v.stats === false) blind += 1;
                if (Number.isFinite(v.waiting) && v.waiting > 0) out.waiting += v.waiting;
                if (Number.isFinite(v.oldest_ms) && v.oldest_ms > 0 && (out.oldest === null || v.oldest_ms > out.oldest)) {
                    out.oldest = v.oldest_ms;
                    out.node = n;
                }
            });
            out.state = !read ? 'unknown' : out.waiting > 0 || out.oldest !== null ? 'waiting' : blind ? 'nostats' : 'none';
            return out;
        }
        const crOcsLockTone = (ms) => (!Number.isFinite(ms) ? 'neutral' : ms >= CR_OCS_LOCK_CRIT_MS ? 'error' : ms >= CR_OCS_LOCK_WARN_MS ? 'warning' : 'info');

        // GET .../locks: each waiter with its file, the master and who holds the lock, the oldest first
        function crOcsWaiters(body) {
            const b = crOcsObj(body) || {};
            const pair = (h) => (typeof h === 'string' ? h : crOcsObj(h) ? `${crOcsStr(h.node)} ${crOcsStr(h.level)}`.trim() : '');
            return crOcList(b.waiters).map(w => ({
                lock: crOcsStr(w.lock), type: crOcsStr(w.type), inode: crOcsNum(w.inode), path: crOcsStr(w.path),
                vmid: Number.isInteger(w.vmid) ? w.vmid : null, waitMs: crOcsNum(w.wait_ms), wants: crOcsStr(w.wants),
                master: crOcsStr(w.master), holders: crOcList(w.holders).map(pair).filter(Boolean),
                queued: (Array.isArray(w.waiting_on_master) ? w.waiting_on_master : []).map(pair).filter(Boolean),
            })).sort((a, b) => (b.waitMs || 0) - (a.waitMs || 0));
        }

        // a ping as the look kept it: its exit code (0 answered) or a flag; nothing said is not known
        const crOcsPing = (v) => (v === 0 || v === true ? true : v === null || v === undefined || v === '' || v === '-' ? null : false);
        // full-size frames on a path: ok, blocked (the small ping came back, the large one not),
        // untestable (neither answered, ICMP may be filtered) or not known
        function crOcsPath(v) {
            const small = crOcsPing(v.small), large = crOcsPing(v.large);
            if (large === true) return 'ok';
            if (small === true && large === false) return 'blocked';
            if (small === false && large === false) return 'untestable';
            return 'unknown';
        }

        function crOcsNetwork(d) {
            const net = crOcsPart(d, 'network');
            if (!net) return null;
            const o2net = [], iscsi = [];
            const a = crOcsObj(net.o2net) || {};
            Object.keys(a).sort(crCompare).forEach(n => {
                const peers = crOcsObj(a[n]) || {};
                Object.keys(peers).sort(crCompare).forEach(p => {
                    const v = crOcsObj(peers[p]);
                    if (v) o2net.push({ node: n, peer: p, mtu: crOcsNum(v.mtu), path: crOcsPath(v) });
                });
            });
            const b = crOcsObj(net.iscsi) || {};
            Object.keys(b).sort(crCompare).forEach(ip => {
                const per = crOcsObj(b[ip]) || {};
                Object.keys(per).sort(crCompare).forEach(n => {
                    const v = crOcsObj(per[n]);
                    if (v) iscsi.push({ ip, node: n, dev: crOcsStr(v.dev), mtu: crOcsNum(v.mtu), path: crOcsPath(v) });
                });
            });
            return { o2net, iscsi };
        }

        function crOcKernelTone(state) {
            return CR_OC_KERNEL_TONE[state] || 'neutral';
        }

        // the running and the next-boot kernel of each node: the status names them per node under
        // kernels, with their sources and pins, over what the watch's view rated (its nodes). A
        // node either names counts, nothing said of it shows as not reported
        function crOcsKernelNodes(d) {
            const top = crOcsObj(d && d.kernels);
            const own = top && !crOcsObj(top.nodes) ? top : null;
            const view = crOcsPart(own ? { ...d, kernels: null } : d, 'kernels');
            if (!own && !view) return null;
            const rated = crOcsObj(view && view.nodes) || {};
            const told = own || {};
            const both = {};
            [...new Set([...Object.keys(rated), ...Object.keys(told)])].forEach(n => {
                both[n] = { ...(crOcsObj(rated[n]) || {}), ...(crOcsObj(told[n]) || {}) };
            });
            return { version: crOcsStr(view && view.list_version), nodes: crOcKernelRows(both) };
        }

        // GET /api/ocfs2/kernels: the shipped entries, the ones admins added and the checks run on
        // clusters, each kernel and source once. A check on another cluster says nothing about this
        // one and is left out. An admin's entry can be removed, a failed check here cleared
        function crOcsKernelList(body, clusterId) {
            const b = crOcsObj(body) || {};
            const row = (e, source) => {
                const kernel = crOcsStr(e.kernel) || crOcsStr(e.release) || crOcsStr(e.series);
                if (!kernel) return null;
                return { kernel, source: ['shipped', 'admin', 'cluster'].includes(e.source) ? e.source : source, bad: e.result === 'bad',
                         note: crOcsStr(e.note) || crOcsStr(e.why), by: crOcsStr(e.added_by) || crOcsStr(e.user), at: e.added_at || e.at || null,
                         cluster: crOcsStr(e.cluster_id), node: crOcsStr(e.node), soak: Number.isInteger(e.soak_minutes) ? e.soak_minutes : null,
                         checks: Array.isArray(e.checks) ? e.checks.filter(c => typeof c === 'string') : [] };
            };
            const all = [...crOcList(b.shipped).map(e => row(e, 'shipped')), ...crOcList(b.kernels).map(e => row(e, 'admin'))]
                .filter(r => r && (r.source !== 'cluster' || r.cluster === clusterId));
            return all.filter((r, i) => all.findIndex(x => x.kernel === r.kernel && x.source === r.source) === i);
        }

        // the kernels of a node a check can take: the one it runs and the one it boots next, each a
        // whole release nobody checked here yet. A tested one needs none, a bad one is cleared first
        function crOcsKqOffers(r) {
            const open = (k, s) => !!k && CR_OC_RELEASE_RE.test(k) && (s === 'untested' || s === 'patch');
            const out = [];
            if (open(r.running, r.state)) out.push({ kernel: r.running, variant: 'running' });
            if (r.next !== r.running && open(r.next, r.nextState)) out.push({ kernel: r.next, variant: 'candidate' });
            return out;
        }

        const crOcsNoteOk = (note) => typeof note === 'string' && note.length <= CR_OCS_NOTE_MAX && !CR_OC_CONTROL.test(note);
        const crOcsKernelOk = (kernel, note) => CR_OCS_KERNEL_RE.test(kernel) && crOcsNoteOk(note);

        const crOcsVmids = (i) => [...new Set((Array.isArray(i.vmids) ? i.vmids : i.vmid != null ? [i.vmid] : [])
            .map(Number).filter(v => Number.isInteger(v) && v > 0))].sort((a, b) => a - b);

        // the guest disk hints per datastore, one row per code: a per-disk warning adds up into its row
        function crOcsHints(d) {
            const by = {};
            crOcList(d && d.items).filter(i => CR_OCS_HINTS.includes(i.code)).forEach(i => {
                const sid = crOcsStr(i.storage);
                const rows = by[sid] = by[sid] || [];
                let r = rows.find(x => x.code === i.code);
                if (!r) {
                    r = { code: i.code, severity: i.severity in CR_OC_SEV_RANK ? i.severity : 'info', message: String(i.message || ''),
                          count: 0, vmids: [], fix: CR_OCS_FIXES[i.code] || '' };
                    rows.push(r);
                }
                r.count += Number.isInteger(i.count) && i.count > 0 ? i.count : 1;
                r.vmids = [...new Set([...r.vmids, ...crOcsVmids(i)])].sort((a, b) => a - b);
                if (CR_OC_SEV_RANK[i.severity] < CR_OC_SEV_RANK[r.severity]) r.severity = i.severity;
            });
            return Object.keys(by).sort(crCompare).map(s => ({
                storage: s, rows: by[s].sort((a, b) => CR_OC_SEV_RANK[a.severity] - CR_OC_SEV_RANK[b.severity] || crCompare(a.code, b.code)),
            }));
        }

        // the drive fix sends the guests picked among those its hint names, at most CR_OCS_FIX_MAX;
        // nothing picked is nothing to send
        function crOcsFixBody(fix, picked, allowed) {
            if (!Object.values(CR_OCS_FIXES).includes(fix)) return null;
            const ok = (allowed || []).map(Number);
            const guests = [...new Set((picked || []).map(Number))].filter(v => ok.includes(v)).sort((a, b) => a - b)
                .slice(0, CR_OCS_FIX_MAX).map(vmid => ({ vmid }));
            // the route takes what to set as a list of the changes, here the one of this hint
            return guests.length ? { what: [fix], guests } : null;
        }

        // the online nodes of the cluster that are not in the domain yet
        function crOcsAddable(list, d) {
            const have = Object.keys(crOcsObj(d && d.nodes) || {});
            return (Array.isArray(list) ? list : []).filter(n => n && CR_OC_NODE_RE.test(String(n.node || '')))
                .filter(n => n.status === 'online' && !have.includes(String(n.node))).map(n => String(n.node)).sort(crCompare);
        }

        // the guests on a node that a recovery can take: VMs running or paused there, never a
        // template; the route moves no container
        function crOcsRecoverable(list, node) {
            return (Array.isArray(list) ? list : []).filter(g => g && g.node === node && g.type === 'qemu' && Number.isInteger(Number(g.vmid)) && !g.template)
                .filter(g => g.status === 'running' || g.status === 'paused')
                .map(g => ({ vmid: Number(g.vmid), name: crOcsStr(g.name), type: crOcsStr(g.type), status: g.status }))
                .sort((a, b) => a.vmid - b.vmid);
        }

        // where recovered guests may start: another member Proxmox VE has online and the look read
        const crOcsTargets = (d, node) => crOcsMembers(d).filter(m => m.node !== node && m.online !== false && m.readable).map(m => m.node);

        // a new slot count: a whole number above the current one, up to CR_OC_SLOTS_MAX
        function crOcsSlotsOk(text, now) {
            const n = parseInt(text, 10);
            const min = Number.isInteger(now) ? now + 1 : 2;
            return String(n) === String(text).trim() && n >= min && n <= CR_OC_SLOTS_MAX;
        }

        // one support bundle as GET .../support-bundles/<id> answers; an id or state it does not
        // know is no bundle
        function crOcsBundle(body) {
            const b = crOcsObj(body);
            if (!b || !CR_OCS_BUNDLE_RE.test(String(b.id || '')) || !['running', 'done', 'failed'].includes(b.state)) return null;
            const nodes = crOcsObj(b.nodes) || {};
            return {
                id: b.id, state: b.state, size: crOcsNum(b.size_bytes), sha: CR_OCS_SHA_RE.test(String(b.sha256 || '')) ? b.sha256 : '',
                expires: b.expires_at || null, error: crOcsStr(b.error),
                nodes: Object.keys(nodes).sort(crCompare).filter(n => crOcsObj(nodes[n])).map(n => ({
                    node: n, state: crOcsStr(nodes[n].state), cut: nodes[n].cut === true, error: crOcsStr(nodes[n].error),
                    bytes: crOcsNum(nodes[n].bytes),
                })),
            };
        }

        // the OS family of a checked guest, as the agent named it or as Proxmox VE's ostype says
        function crOcsOs(v) {
            const s = crOcsStr(v).trim().toLowerCase();
            if (s === 'linux' || /^l2[0-9]$/.test(s)) return 'linux';
            if (s === 'windows' || /^(win[0-9]*|w2k[0-9]*|wxp|wvista)$/.test(s)) return 'windows';
            return '';
        }

        // a VM id as a number or as its digits; true, '' or 0 are none
        const crOcsVmid = (v) => {
            const n = typeof v === 'number' ? v : typeof v === 'string' && /^[0-9]{1,9}$/.test(v) ? Number(v) : NaN;
            return Number.isInteger(n) && n > 0 ? n : null;
        };

        // the answer of GET .../guest-timeouts: the timeout the domain wants and what it stands on,
        // each guest read with its disks (seconds null where a disk has no SCSI timeout), and each
        // guest that could not be read with why. Anything short of that is no answer: a guest left
        // out never counts as one whose timeout is fine
        function crOcsTimeouts(body) {
            const b = crOcsObj(body);
            if (!b || !Number.isInteger(b.recommended_s) || b.recommended_s <= 0 || !Array.isArray(b.checked) || !Array.isArray(b.unchecked)) return null;
            const basis = crOcsObj(b.basis) || {};
            const checked = crOcList(b.checked).filter(g => crOcsVmid(g.vmid) !== null).map(g => ({
                vmid: crOcsVmid(g.vmid), node: crOcsStr(g.node), name: crOcsStr(g.name), os: crOcsOs(g.os), osText: crOcsStr(g.os),
                disks: crOcList(g.disks).filter(x => crOcsStr(x.dev)).map(x => ({
                    dev: x.dev, seconds: Number.isInteger(x.seconds) && x.seconds >= 0 ? x.seconds : null })),
                ok: g.ok === true, reason: crOcsStr(g.reason),
            })).sort((a, z) => a.vmid - z.vmid);
            const unchecked = crOcList(b.unchecked).filter(g => crOcsVmid(g.vmid) !== null)
                .map(g => ({ vmid: crOcsVmid(g.vmid), code: crOcsStr(g.code), reason: crOcsStr(g.reason) })).sort((a, z) => a.vmid - z.vmid);
            return { recommended: b.recommended_s, checked, unchecked, more: Number.isInteger(b.unchecked_more) && b.unchecked_more > 0 ? b.unchecked_more : 0,
                     stall: crOcsNum(basis.stall_s), dead: crOcsNum(basis.dead_time_s), budget: crOcsNum(basis.budget_s) };
        }

        // LW Dec 2026 - the guests no check has taken yet, after answer v: a check of the whole domain starts
        // the list again, one of the next batch (asked) takes those out of it. Over the limit or out of time
        // in this call: for a later one, behind those still waiting
        function crOcsTimeoutPending(list, asked, v) {
            const left = asked ? (Array.isArray(list) ? list : []).filter(x => !asked.includes(x)) : [];
            const later = v ? v.unchecked.filter(g => g.code === 'over_limit' || g.code === 'no_time').map(g => g.vmid) : [];
            return [...left, ...later.filter(x => !left.includes(x))];
        }

        // a guest the fix can take: read, found short, and a Linux or Windows the agent can set
        const crOcsTimeoutFixable = (g) => !!g && g.ok !== true && (g.os === 'linux' || g.os === 'windows');

        // the body of the fix: the domain, the guests picked among those the check found short (at
        // most CR_OCS_TIMEOUT_MAX) and the password. null while nothing is picked or no password typed
        function crOcsTimeoutBody(domain, picked, fixable, password) {
            const allowed = crOcList(fixable).filter(crOcsTimeoutFixable).map(g => g.vmid);
            const guests = [...new Set((Array.isArray(picked) ? picked : []).filter(v => allowed.includes(v)))]
                .sort((a, z) => a - z).slice(0, CR_OCS_TIMEOUT_MAX);
            if (!guests.length || typeof domain !== 'string' || !domain || typeof password !== 'string' || !password) return null;
            return { domain, guests, password };
        }

        // what the fix answers: the guests set (Windows ones that take it at their next start
        // among them, and those that waited long enough already) and the ones that failed with
        // why, or the job it runs as. A guest the answer leaves out is neither
        function crOcsTimeoutResult(body) {
            const b = crOcsObj(body);
            if (!b) return null;
            const job = String(b.job_id || '');
            if (CR_OC_JOB_RE.test(job)) return { job, done: [], failed: [], restart: [], unchanged: [] };
            if (!Array.isArray(b.done) || !Array.isArray(b.failed)) return null;
            const ids = (v) => (Array.isArray(v) ? v : []).map(crOcsVmid).filter(x => x !== null).sort((a, z) => a - z);
            return { job: '', done: ids(b.done), restart: ids(b.restart_needed), unchanged: ids(b.unchanged),
                     failed: crOcList(b.failed).filter(f => crOcsVmid(f.vmid) !== null)
                         .map(f => ({ vmid: crOcsVmid(f.vmid), code: crOcsStr(f.code), reason: crOcsStr(f.reason) })).sort((a, z) => a.vmid - z.vmid) };
        }

        // a guest code with its sentence: the UI's words for the code, then what the server said
        function crOcsGuestWhy(t, code, reason) {
            const key = typeof code === 'string' && Object.prototype.hasOwnProperty.call(CR_OCS_GUEST_CODES, code) ? CR_OCS_GUEST_CODES[code] : '';
            if (!key) return reason || t('ocfs2GuestTimeoutNoReason');
            return reason ? `${t(key)}: ${reason}` : t(key);
        }

        // --- the parts ----------------------------------------------------------------------------

        // a planned write in its own dialog. With options the dialog shows them first and plans on
        // Next; Back goes there again until a job started. skip: nothing to pick, it plans at once
        function CrOcsPlanned({ clusterId, op, title, intro, form, ready, skip, onClose, onChanged, children }) {
            const { t } = useTranslation();
            const [step, setStep] = useState(skip ? 'plan' : 'options');
            const [busy, setBusy] = useState(false);
            const [started, setStarted] = useState(false);
            return (
                <CrUpdDialog id={`oc-${op}`} title={title} wide={CR_OC_WIDE.includes(op)} sticky busy={busy} onCancel={onClose}
                    footer={(
                        <>
                            <CrButton onClick={onClose} disabled={busy} data-cr-oc-dialog-close={op}>{t(started ? 'close' : 'cancel')}</CrButton>
                            {step === 'plan' && !skip && !started && !busy && (
                                <CrButton icon={<Icons.ArrowLeft />} onClick={() => setStep('options')} data-cr-oc-back={op}>{t('back')}</CrButton>
                            )}
                            {step === 'options' && (
                                <CrButton variant="primary" onClick={() => ready && setStep('plan')} disabled={!ready} data-cr-oc-next={op}>{t('next')}</CrButton>
                            )}
                        </>
                    )}>
                    <div className="cr-oc-stack" data-cr-oc-ops={op} data-cr-oc-ops-step={step}>
                        {step === 'options' ? <>{intro}{children}</> : (
                            <CrOcFlow clusterId={clusterId} op={op} form={crOcsForm(op, form)} intro={intro} onBusy={setBusy}
                                onJob={() => setStarted(true)} onEnd={(j) => { if (onChanged) onChanged(j); }} />
                        )}
                    </div>
                </CrUpdDialog>
            );
        }

        function CrOcsCheck({ id, checked, onChange, word, hint, disabled }) {
            return (
                <label className="cr-nn-ack" data-cr-oc-check={id}>
                    <input type="checkbox" checked={!!checked} disabled={disabled} onChange={e => onChange(e.target.checked)} />
                    <span><span className="cr-strong">{word}</span>{hint && <span className="cr-oc-explain">{hint}</span>}</span>
                </label>
            );
        }

        // the acknowledgement that an outage of one array, or of either array of an even split,
        // fences every node, and the way around it
        function CrOcsAck({ arrays, checked, onChange, twoArrays }) {
            const { t } = useTranslation();
            return (
                <div className="cr-oc-stack" data-cr-oc-ack="">
                    <CrOcsCheck id="placement_ack" checked={checked} onChange={onChange}
                        word={crOcAckWord(t, arrays, t('ocfs2StateUnknown'))} />
                    {twoArrays && <p className="cr-muted">{t('ocfs2PlacementTieBreaker')}</p>}
                </div>
            );
        }

        const crOcsName = (d) => (d && (d.display_name || d.domain)) || '';

        // --- the heartbeat regions ----------------------------------------------------------------

        // the array of a LUN: a label PegaProx keeps in its database (PUT /luns, no node is touched).
        // Use the detected array sends null, which drops the admin's label
        function CrOcArrayDialog({ clusterId, wwid, current, onClose, onChanged }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const admin = !!current && current.source === 'admin';
            const [text, setText] = useState(admin ? crOcsStr(current.label) : '');
            const [busy, setBusy] = useState(false);
            const [why, setWhy] = useState('');
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const ok = crOcLabel(text);
            const send = async (array) => {
                if (busy) return;
                setBusy(true);
                setWhy('');
                const r = await crOcCall(getAuthHeaders, 'PUT', `${crOcBase(clusterId)}/luns/${encodeURIComponent(wwid)}`, { array });
                if (!alive.current) return;
                setBusy(false);
                if (r.ok && r.data.success === true) {
                    if (onChanged) onChanged();
                    onClose();
                    return;
                }
                setWhy(crOcWhy(t, r));
            };
            return (
                <CrUpdDialog id="oc-array" title={t('ocfs2ArrayEdit')} busy={busy} onCancel={onClose}
                    footer={(
                        <>
                            <CrButton onClick={onClose} disabled={busy} data-cr-oc-dialog-close="array">{t('cancel')}</CrButton>
                            {admin && <CrButton onClick={() => send(null)} disabled={busy} data-cr-oc-array-reset="">{t('ocfs2ArrayReset')}</CrButton>}
                            <CrButton variant="primary" onClick={() => ok && send(text.trim())} disabled={busy || !ok} data-cr-oc-array-save="">{t('save')}</CrButton>
                        </>
                    )}>
                    <div className="cr-oc-stack" data-cr-oc-array-dialog={wwid}>
                        <p className="cr-muted">{t('ocfs2ArrayEditIntro')}</p>
                        <CrNcField id="oc-array" label={crFill(t('ocfs2LunArrayFor'), { wwid })} hintTone={text && !ok ? 'error' : undefined}
                            hint={text && !ok ? t('ocfs2ArrayBad') : !admin && current && current.label
                                ? crFill(t('ocfs2ArrayDetected'), { label: current.label, source: t('ocfs2ArraySourceProbe') }) : ''}>
                            <input id="cr-nc-oc-array" type="text" className="cr-input" value={text} maxLength={CR_OC_TEXT_MAX} disabled={busy}
                                onChange={e => setText(e.target.value)} data-cr-oc-array-input="" />
                        </CrNcField>
                        {why && <CrNcState id="oc-array" kind="error">{why}</CrNcState>}
                    </div>
                </CrUpdDialog>
            );
        }

        // a small LUN every node sees, formatted as a heartbeat LUN of the domain, or one the domain
        // had before, taken back as it is. The request is the same either way: the server knows it
        function CrOcHbAddDialog({ clusterId, d, onClose, onChanged }) {
            const { t } = useTranslation();
            const nodes = Object.keys(d.nodes || {}).sort(crCompare);
            const r = crOcsRegions(d);
            const { luns, read } = useCrOcLuns(clusterId, nodes);
            const [wwid, setWwid] = useState('');
            const [array, setArray] = useState('');
            const [ack, setAck] = useState(false);
            useEffect(() => { if (nodes.length) read(); }, []);
            const taken = r ? r.list.map(x => x.wwid) : [];
            const shown = luns.rows.filter(l => !taken.includes(l.wwid))
                .map(l => (crOcsFormer(l, d.domain) ? { ...l, refusals: crOcsFormerRefusals(l.refusals) } : l));
            // a former heartbeat LUN is taken back only while no refusal is left: one that is also an
            // LVM PV, or carries a signature next to its OCFS2, stays refused like any other LUN
            const back = (l) => (crOcList(l.refusals).length ? null : crOcsFormer(l, d.domain));
            const pickable = (l) => l.eligible === true || !!back(l);
            const lun = shown.find(l => l.wwid === wwid && pickable(l)) || null;
            const detected = lun && crOcsObj(lun.array) ? crOcsStr(lun.array.label) : '';
            const detectedBy = t(lun && crOcsObj(lun.array) && lun.array.source === 'admin' ? 'ocfs2ArraySourceAdmin' : 'ocfs2ArraySourceProbe');
            const pick = (l) => {
                setWwid(l.wwid);
                const a = crOcsObj(l.array);
                setArray(a && a.source === 'admin' ? crOcsStr(a.label) : '');
            };
            const arrays = new Set([...(r ? r.arrays : []), (array.trim() || detected)].filter(Boolean));
            const ready = !!lun && (array === '' || crOcLabel(array));
            return (
                <CrOcsPlanned clusterId={clusterId} op="heartbeat-add" title={crFill(t('ocfs2HbAddTitle'), { name: crOcsName(d) })}
                    intro={<p className="cr-muted">{t('ocfs2HbAddIntro')}</p>} ready={ready}
                    form={{ wwid, array: array.trim(), placement_ack: ack }} onClose={onClose} onChanged={onChanged}>
                    {nodes.length ? <CrOcLunState luns={luns} onRead={read} />
                        : <CrNcState id="oc-luns" kind="error">{t('ocfs2DomainNodesUnknown')}</CrNcState>}
                    {shown.length > 0 && (
                        <CrOcLunTable id="hb-add" luns={shown} nodes={nodes}
                            render={l => (
                                <input type="radio" name="cr-oc-hb-add" aria-label={l.wwid} data-cr-oc-pick={l.wwid} checked={wwid === l.wwid}
                                    disabled={!pickable(l)} onChange={() => pick(l)} />
                            )}
                            extra={l => {
                                const f = back(l);
                                return f ? <p className="cr-nc-hint" data-cr-oc-former={l.wwid}>{crFill(t('ocfs2HbTakeBack'), { label: f.label })}</p> : null;
                            }}
                            tag={l => (crOcsFormer(l, d.domain) ? t('ocfs2LunFormer') : null)} />
                    )}
                    {luns.state === 'ok' && (
                        <div className="cr-oc-row">
                            <CrButton icon={<Icons.RefreshCw />} onClick={read} data-cr-oc-luns-again="">{t('ocfs2LunsAgain')}</CrButton>
                        </div>
                    )}
                    {lun && (
                        <div className="cr-nc-form">
                            <CrNcField id="oc-hb-array" label={crFill(t('ocfs2LunArrayFor'), { wwid: lun.wwid })}
                                hintTone={array && !crOcLabel(array) ? 'error' : undefined}
                                hint={array && !crOcLabel(array) ? t('ocfs2ArrayBad') : detected ? crFill(t('ocfs2ArrayDetected'), { label: detected, source: detectedBy }) : t('ocfs2ArrayEditIntro')}>
                                <input id="cr-nc-oc-hb-array" type="text" className="cr-input" value={array} maxLength={CR_OC_TEXT_MAX}
                                    onChange={e => setArray(e.target.value)} data-cr-oc-field="array" />
                            </CrNcField>
                        </div>
                    )}
                    {lun && arrays.size >= 2 && <CrOcsAck arrays={crOcsAckArrays(r, '')} checked={ack} onChange={setAck} twoArrays={false} />}
                </CrOcsPlanned>
            );
        }

        // heartbeat LUNs stop being regions; convert picks every heartbeat LUN, so the datastore
        // LUNs take the heartbeat over
        function CrOcHbReleaseDialog({ clusterId, d, wwids, convert, onClose, onChanged }) {
            const { t } = useTranslation();
            const r = crOcsRegions(d);
            const rows = r ? r.list.filter(x => x.role === 'heartbeat') : [];
            const [sel, setSel] = useState(() => (convert ? rows.map(x => x.wwid) : (wwids || []).filter(w => rows.some(x => x.wwid === w)))
                .slice(0, CR_OCS_RELEASE_MAX));
            const [ack, setAck] = useState(false);
            const flip = (w, on) => setSel(list => (on ? (list.length < CR_OCS_RELEASE_MAX && !list.includes(w) ? [...list, w] : list) : list.filter(x => x !== w)));
            const picked = rows.filter(x => sel.includes(x.wwid)).map(x => x.wwid);
            return (
                <CrOcsPlanned clusterId={clusterId} op="heartbeat-release" title={crFill(t(convert ? 'ocfs2HbConvertTitle' : 'ocfs2HbReleaseTitle'), { name: crOcsName(d) })}
                    intro={<p className="cr-muted">{t('ocfs2HbReleaseIntro')}</p>} ready={picked.length > 0}
                    form={{ wwids: picked, placement_ack: ack }} onClose={onClose} onChanged={onChanged}>
                    {!rows.length && <CrNcState id="oc-hb-release" kind="info">{t('ocfs2HbReleaseNone')}</CrNcState>}
                    {rows.length > 0 && (
                        <div className="cr-oc-stack" role="group" aria-label={crFill(t('ocfs2HbReleasePick'), { max: CR_OCS_RELEASE_MAX })}>
                            <h4 className="cr-nn-sub">{crFill(t('ocfs2HbReleasePick'), { max: CR_OCS_RELEASE_MAX })}</h4>
                            {rows.map(x => (
                                <label key={x.wwid} className="cr-nn-ack" data-cr-oc-release={x.wwid}>
                                    <input type="checkbox" checked={sel.includes(x.wwid)}
                                        disabled={!sel.includes(x.wwid) && sel.length >= CR_OCS_RELEASE_MAX} onChange={e => flip(x.wwid, e.target.checked)} />
                                    <span className="cr-mono">{x.wwid}</span>
                                    <span className="cr-muted">{crOcsRole(t, x)}</span>
                                </label>
                            ))}
                        </div>
                    )}
                    {r && r.arrays.length >= 2 && <CrOcsAck arrays={crOcsAckArrays(r, '')} checked={ack} onChange={setAck} twoArrays={r.arrays.length === 2} />}
                </CrOcsPlanned>
            );
        }

        // Rebalance (the set PegaProx picks, adds first) and Repair (the same op, plus taking the set
        // the nodes run into the database, going on without nodes that are off, or taking the domain
        // down for it when a dead region is pinned at three)
        function CrOcRegionsDialog({ clusterId, d, repair, onClose, onChanged }) {
            const { t } = useTranslation();
            const r = crOcsRegions(d);
            const trouble = crOcsRepair(d);
            const absent = crOcsMembers(d).filter(m => m.online === false).map(m => m.node);
            const [target, setTarget] = useState((r && r.target) || CR_OCS_TARGET_DEFAULT);
            const [primary, setPrimary] = useState((r && r.primary) || '');
            const [ack, setAck] = useState(false);
            const [adopt, setAdopt] = useState(false);
            const [absentOk, setAbsentOk] = useState(false);
            const [offline, setOffline] = useState(false);
            const arrays = r ? r.arrays : [];
            // half on each of two arrays: naming one of them does not cover the outage of the other
            const even = !!r && r.halves.length === 2;
            const ready = CR_OCS_TARGETS.includes(target) && (primary === '' || arrays.includes(primary));
            return (
                <CrOcsPlanned clusterId={clusterId} op="regions-apply"
                    title={crFill(t(repair ? 'ocfs2RegionsRepairTitle' : 'ocfs2RegionsApplyTitle'), { name: crOcsName(d) })}
                    intro={<p className="cr-muted">{t(repair ? 'ocfs2RegionsRepairIntro' : 'ocfs2RegionsApplyIntro')}</p>} ready={ready}
                    form={{ region_target: adopt ? undefined : target, primary_array: adopt ? undefined : primary, placement_ack: adopt ? undefined : ack,
                            adopt: repair && adopt, absent_ok: repair && absentOk, offline: repair && !adopt && offline }}
                    onClose={onClose} onChanged={onChanged}>
                    {repair && trouble.differs && (
                        <CrOcsCheck id="adopt" checked={adopt} onChange={setAdopt} word={t('ocfs2RegionsAdopt')} hint={t('ocfs2RegionsAdoptHint')} />
                    )}
                    {!adopt && (
                        <div className="cr-nc-form">
                            <CrNcField id="oc-region-target" label={t('ocfs2RegionTarget')}>
                                <select id="cr-nc-oc-region-target" className="cr-input" value={target} onChange={e => setTarget(parseInt(e.target.value, 10))}
                                    data-cr-oc-field="region_target">
                                    {CR_OCS_TARGETS.map(n => <option key={n} value={n}>{t(crOcsTargetWord(n, arrays.length))}</option>)}
                                </select>
                            </CrNcField>
                            {arrays.length >= 2 && (
                                <CrNcField id="oc-primary-array" label={t(even ? 'ocfs2PrimaryArrayLarger' : 'ocfs2PrimaryArray')}
                                    hint={even ? t('ocfs2PrimaryArrayEvenHint') : ''}>
                                    <select id="cr-nc-oc-primary-array" className="cr-input" value={primary} onChange={e => setPrimary(e.target.value)}
                                        data-cr-oc-field="primary_array">
                                        <option value="">{t('ocfs2PrimaryArrayNone')}</option>
                                        {arrays.map(a => <option key={a} value={a}>{a}</option>)}
                                    </select>
                                </CrNcField>
                            )}
                        </div>
                    )}
                    {!adopt && arrays.length >= 2 && (
                        <CrOcsAck arrays={crOcsAckArrays(r, primary)} checked={ack} onChange={setAck} twoArrays={arrays.length === 2} />
                    )}
                    {repair && absent.length > 0 && (
                        <CrOcsCheck id="absent_ok" checked={absentOk} onChange={setAbsentOk} word={t('ocfs2RegionsAbsentOk')}
                            hint={crFill(t('ocfs2RegionsAbsentNodes'), { nodes: absent.join(', ') })} />
                    )}
                    {repair && !adopt && (
                        <CrOcsCheck id="offline" checked={offline} onChange={setOffline} word={t('ocfs2RegionsOffline')}
                            hint={`${t('ocfs2RegionsOfflineHint')} ${t('ocfs2RegionsOfflineFill')}`} />
                    )}
                </CrOcsPlanned>
            );
        }

        // the regions of a domain: how many, on which arrays, how many may stall, each region per
        // node; and the LUNs that could carry one
        function CrOcRegions({ clusterId, d, gate, full, onChanged }) {
            const { t } = useTranslation();
            const { user } = useAuth();
            const [dlg, setDlg] = useState(null);
            // the region rows opened to their nodes
            const [open, setOpen] = useState({});
            const can = crOcsCan(gate, user);
            const r = crOcsRegions(d);
            const trouble = crOcsRepair(d);
            const mine = d.managed === true && full;
            const close = () => setDlg(null);
            const changed = (j) => { if (onChanged) onChanged(j); };
            if (!r) {
                return (
                    <CrNcSection id={`oc-regions-${d.domain}`} title={t('ocfs2RegionsTitle')} desc={t('ocfs2RegionsDesc')}
                        data-cr-oc-regions={d.domain} data-cr-oc-regions-state="unknown">
                        <CrNcMissing text={t('ocfs2RegionsNotReported')} />
                    </CrNcSection>
                );
            }
            const heartbeats = r.list.filter(x => x.role === 'heartbeat');
            const nodes = Object.keys(d.nodes || {}).sort(crCompare);
            const stale = crOcsStaleBits(d);
            const numbers = crOcsNumbers(d);
            // a region by its place and its datastore, or the end of its LUN
            const regionName = (uuid) => {
                const x = r.list.find(y => y.uuid === uuid);
                if (!x) return String(uuid).slice(0, 8);
                const what = crOcsStr(x.storeid) || crOcLast8(x.wwid);
                return Number.isFinite(x.position) ? `${x.position} (${what})` : what;
            };
            // the regions per array; the verdict under them names both arrays of an even split
            const placement = Object.keys(r.perArray).filter(a => Number.isFinite(r.perArray[a])).sort(crCompare)
                .map(a => `${a} ${r.perArray[a]}`).join(', ');
            const verdict = crOcVerdict(t, r.verdict, r.halves);
            const arrayCell = (x) => (
                <span className="cr-oc-row cr-oc-line" {...crOcCellStop}>
                    {crOcsStr(x.array) ? <span>{x.array}</span> : <CrNcMissing text={t('ocfs2StateUnknown')} />}
                    {x.array_source === 'admin' && <CrBadge tone="info" dot={false}>{t('ocfs2ArraySourceAdmin')}</CrBadge>}
                    {x.array_source === 'probe' && <CrBadge tone="neutral" dot={false}>{t('ocfs2ArraySourceProbe')}</CrBadge>}
                    {mine && can.lun && (
                        <CrButton variant="ghost" className="cr-btn-xs" icon={<Icons.Edit />} aria-label={crFill(t('ocfs2LunArrayFor'), { wwid: x.wwid })}
                            title={t('ocfs2ArrayEdit')} data-cr-oc-array-edit={x.wwid}
                            onClick={() => setDlg({ kind: 'array', wwid: x.wwid, current: { label: crOcsStr(x.array), source: crOcsStr(x.array_source) } })} />
                    )}
                </span>
            );
            // each node of one region: its state, and pinned, number and lag in words
            const perNode = (x) => {
                const per = crOcsObj(x.nodes) || {};
                return nodes.map(n => {
                    const v = crOcsObj(per[n]) || {};
                    const st = CR_OCS_REGION_STATE[v.state];
                    const bits = [t(st ? st[1] : 'ocfs2StateUnknown')];
                    if (v.pinned === true) bits.push(t('ocfs2RegionPinned'));
                    if (Number.isInteger(v.num)) bits.push(crFill(t('ocfs2RegionNum'), { n: v.num }));
                    if (crOcAge(v.elapsed_ms) !== null) bits.push(crFill(t('ocfs2RegionLag'), { s: crOcAge(v.elapsed_ms) }));
                    return { node: n, state: v.state || '', on: st ? st[0] === '1' : null, bits };
                });
            };
            // Add heartbeat LUN and Repair regions stay buttons; release, move and apply sit in the menu
            const ico = (I) => <I className="w-3.5 h-3.5" />;
            const more = [
                heartbeats.length > 0 && { k: 'hb-release', icon: ico(Icons.Unlink), label: t('ocfs2HbRelease'), hook: { 'data-cr-oc-hb-release': '' },
                                           onClick: () => setDlg({ kind: 'hb-release' }) },
                heartbeats.length > 0 && { k: 'hb-convert', icon: ico(Icons.Database), label: t('ocfs2HbConvert'), hook: { 'data-cr-oc-hb-convert': '' },
                                           onClick: () => setDlg({ kind: 'hb-release', convert: true }) },
                !r.asPlanned && { k: 'regions-apply', icon: ico(Icons.Scale), label: t('ocfs2RegionsApply'), hook: { 'data-cr-oc-regions-apply': '' },
                                  onClick: () => setDlg({ kind: 'regions' }) },
            ];
            const actions = mine && can.regions ? (
                <span className="cr-oc-acts-wrap" data-cr-oc-region-actions="">
                    <CrButton icon={<Icons.Plus />} onClick={() => setDlg({ kind: 'hb-add' })} disabled={r.count >= r.max} data-cr-oc-hb-add="">
                        {t('ocfs2HbAdd')}
                    </CrButton>
                    <CrOcMenu id={`regions:${d.domain}`} items={more} button="menu" />
                    {trouble.repair && (
                        <CrButton variant="primary" icon={<Icons.Wrench />} onClick={() => setDlg({ kind: 'regions', repair: true })} data-cr-oc-regions-repair="">
                            {t('ocfs2RegionsRepair')}
                        </CrButton>
                    )}
                </span>
            ) : null;
            // the nodes that count a removed region as failed: one callout, the worst tone of them, the
            // way out once. While a region change runs the line is info and offers nothing
            const staleSev = stale.some(x => x.severity === 'critical') ? 'critical' : stale.some(x => x.severity === 'warning') ? 'warning' : 'info';
            const staleAdd = stale.some(x => x.severity !== 'info');
            const columns = [
                { key: 'pos', label: '#', menuLabel: t('ocfs2RegionOrder'), title: t('ocfs2RegionOrder'), width: 48, align: 'right', sortValue: x => x.position,
                  render: x => (Number.isFinite(x.position) ? x.position : <CrNcMissing />) },
                { key: 'wwid', label: t('ocfs2Wwid'), flex: true, min: 200, mono: true, text: x => x.wwid,
                  render: x => <span title={x.wwid}>{x.wwid}</span> },
                { key: 'role', label: t('ocfs2RegionRole'), width: 140, sortValue: x => crOcsRole(t, x),
                  render: x => <span title={crOcsRole(t, x)}>{crOcsRole(t, x)}</span> },
                { key: 'array', label: t('ocfs2Array'), flex: true, min: 160, sortValue: x => crOcsStr(x.array), render: arrayCell },
                { key: 'nodes', label: t('ocfs2RegionOnNodes'), width: 150, sortable: false,
                  render: x => <CrOcNodeSum sum={(on, n) => crFill(t('ocfs2RegionLiveSum'), { on, n })}
                      rows={perNode(x).map(p => ({ node: p.node, on: p.on, word: p.bits.join(', ') }))} /> },
                { key: 'chev', label: '', menuLabel: t('ocfs2RegionOnNodes'), width: 36, sortable: false, resizable: false,
                  render: x => <span className="cr-oc-chev" aria-hidden="true">{open[x.wwid] ? <Icons.ChevronUp /> : <Icons.ChevronDown />}</span> },
            ];
            return (
                <CrNcSection id={`oc-regions-${d.domain}`} title={t('ocfs2RegionsTitle')} desc={t('ocfs2RegionsDesc')}
                    badge={verdict ? <CrBadge tone={r.verdict === 'spread' ? 'success' : 'warning'} title={verdict}>{t(crOcsVerdictShort(r.verdict))}</CrBadge> : null}
                    actions={actions} data-cr-oc-regions={d.domain} data-cr-oc-regions-state={r.verdict || ''}>
                    <p className="cr-nc-hint cr-oc-clamp" data-cr-oc-regions-summary=""
                        title={crFill(t('ocfs2RegionsSummary'), { count: r.count, max: r.max, arrays: r.arrays.length || '?',
                                                                  tolerance: r.tolerance !== null ? r.tolerance : '?' })}>
                        {crFill(t('ocfs2RegionsSummary'), { count: r.count, max: r.max, arrays: r.arrays.length || '?',
                                                            tolerance: r.tolerance !== null ? r.tolerance : '?' })}
                    </p>
                    {r.count === 1 && <CrNcState id={`oc-regions-single-${d.domain}`} kind="warning">{t('ocfs2RegionsSingle')}</CrNcState>}
                    {gate && gate.regions === false && <CrNcState id={`oc-regions-off-${d.domain}`} kind="info">{t('ocfs2SwitchRegionsOff')}</CrNcState>}
                    {stale.length > 0 && (
                        <CrNcState id={`oc-failed-bits-${d.domain}`} kind={CR_OC_SEV[staleSev][0]} data-cr-oc-failed-bits={staleSev}>
                            <p className="cr-strong">
                                {stale.length === 1 ? crFill(t('ocfs2FailedBitsOne'), { node: stale[0].node })
                                    : crFill(t('ocfs2FailedBitsN'), { nodes: stale.map(x => x.node).join(', ') })}
                            </p>
                            <ul className="cr-oc-items">
                                {stale.map(x => (
                                    <li key={x.node} data-cr-oc-failed-bit={x.node} data-cr-oc-sev={x.severity}>
                                        <span className="cr-mono">{x.node}</span>
                                        <span>{crFill(t('ocfs2FailedBitOf'), { bits: x.bits.join(', ') || '?' })}</span>
                                        {x.margin !== null && <span className="cr-muted">{crFill(t('ocfs2FailedBitLeft'), { n: x.margin })}</span>}
                                    </li>
                                ))}
                            </ul>
                            <p className="cr-muted">{t('ocfs2FailedBitWay')}</p>
                            {mine && can.regions && staleAdd && (
                                <div className="cr-oc-row">
                                    <CrButton icon={<Icons.Plus />} onClick={() => setDlg({ kind: 'hb-add' })} disabled={r.count >= r.max}
                                        data-cr-oc-failed-bit-add={stale.filter(x => x.severity !== 'info').map(x => x.node).join(' ')}>{t('ocfs2HbAdd')}</CrButton>
                                </div>
                            )}
                        </CrNcState>
                    )}
                    {numbers && (
                        <CrNcState id={`oc-region-numbers-${d.domain}`} kind={CR_OC_SEV[numbers.severity][0]} data-cr-oc-region-numbers={numbers.severity}>
                            <p>
                                {[crFill(t('ocfs2RegionNumbersDiffer'), { n: numbers.regions.length, count: r.count }),
                                  numbers.severity === 'critical' ? t('ocfs2RegionNumbersFence') : '',
                                  t(numbers.repair ? 'ocfs2RegionNumbersRepair' : 'ocfs2RegionNumbersReboot')].filter(Boolean).join(' ')}
                            </p>
                            <ul className="cr-oc-items">
                                {numbers.regions.map(x => (
                                    <li key={x.uuid} data-cr-oc-region-numbers-of={x.uuid}>
                                        <span className="cr-strong">{regionName(x.uuid)}</span>
                                        <span className="cr-oc-badges">
                                            {x.numbers.map(([n, k]) => (
                                                <span key={n} data-cr-oc-region-number={n}><CrBadge tone="neutral" dot={false}>{`${n} ${k}`}</CrBadge></span>
                                            ))}
                                        </span>
                                    </li>
                                ))}
                            </ul>
                            {mine && can.regions && numbers.repair && numbers.severity !== 'info' && (
                                <div className="cr-oc-row">
                                    <CrButton icon={<Icons.Wrench />} onClick={() => setDlg({ kind: 'regions', repair: true })}
                                        data-cr-oc-region-numbers-repair="">{t('ocfs2RegionsRepair')}</CrButton>
                                </div>
                            )}
                        </CrNcState>
                    )}
                    {placement && (
                        <CrNcKv id={`oc-regions-placement-${d.domain}`} rows={[{ k: 'placement', label: t('ocfs2Placement'), value: placement, wide: true,
                                                                                  note: verdict }]} />
                    )}
                    <details className="cr-nc-fold">
                        <summary>{t('ocfs2RegionsHow')}</summary>
                        <p className="cr-nc-hint">{t(r.arrays.length === 2 ? 'ocfs2RegionsIntroTwo' : 'ocfs2RegionsIntro')}</p>
                    </details>
                    {r.list.length > 0 && (
                        <div data-cr-oc-region-table={d.domain}>
                            <CrTable id="oc-regions" columns={columns} rows={r.list} rowKey={x => x.wwid} rowHeight={30} ariaLabel={t('ocfs2RegionsTitle')}
                                showCount={false} columnMenu={false} expanded={open}
                                onRowClick={x => setOpen(o => ({ ...o, [x.wwid]: !o[x.wwid] }))}
                                rowAttrs={x => ({ 'data-cr-oc-region': x.wwid, 'data-cr-oc-region-role': x.role || '', 'aria-expanded': !!open[x.wwid] })}
                                renderExpanded={x => (
                                    <span className="cr-oc-pernode">
                                        {perNode(x).map(p => (
                                            <span key={p.node} className="cr-oc-row" data-cr-oc-region-node={p.node} data-cr-oc-region-state={p.state}
                                                title={p.bits.join(', ')}>
                                                <span className="cr-mono">{p.node}</span>
                                                <CrBadge tone={p.on === true ? 'success' : p.on === false ? 'error' : 'neutral'}>{p.bits[0]}</CrBadge>
                                                {p.bits.length > 1 && <span className="cr-muted">{p.bits.slice(1).join(', ')}</span>}
                                            </span>
                                        ))}
                                    </span>
                                )} />
                        </div>
                    )}
                    {r.candidates.length > 0 && (
                        <details className="cr-nc-fold" data-cr-oc-region-candidates="">
                            <summary>{crFill(t('ocfs2RegionCandidatesN'), { n: r.candidates.length })}</summary>
                            <ul className="cr-oc-items cr-oc-lines" aria-label={t('ocfs2RegionCandidates')}>
                                {r.candidates.map(c => (
                                    <li key={c.wwid} data-cr-oc-candidate={c.wwid} data-cr-oc-eligible={c.eligible === true ? '1' : '0'}>
                                        <CrBadge tone={c.eligible === true ? 'success' : 'neutral'}>{t(c.eligible === true ? 'ocfs2RegionCanCarry' : 'ocfs2RegionCannotCarry')}</CrBadge>
                                        <span className="cr-mono">{crOcsStr(c.storeid) || c.wwid}</span>
                                        {arrayCell(c)}
                                        {c.eligible !== true && crOcsStr(c.why) && <span className="cr-muted" title={c.why}>{c.why}</span>}
                                    </li>
                                ))}
                            </ul>
                        </details>
                    )}
                    {dlg && dlg.kind === 'array' && <CrOcArrayDialog clusterId={clusterId} wwid={dlg.wwid} current={dlg.current} onClose={close} onChanged={changed} />}
                    {dlg && dlg.kind === 'hb-add' && <CrOcHbAddDialog clusterId={clusterId} d={d} onClose={close} onChanged={changed} />}
                    {dlg && dlg.kind === 'hb-release' && <CrOcHbReleaseDialog clusterId={clusterId} d={d} convert={!!dlg.convert} onClose={close} onChanged={changed} />}
                    {dlg && dlg.kind === 'regions' && <CrOcRegionsDialog clusterId={clusterId} d={d} repair={!!dlg.repair} onClose={close} onChanged={changed} />}
                </CrNcSection>
            );
        }

        // --- the nodes ------------------------------------------------------------------------------

        // one online node of the cluster outside the domain joins it
        function CrOcNodeAddDialog({ clusterId, d, onClose, onChanged }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [cnodes, setCnodes] = useState({ state: 'loading', rows: [], why: '' });
            const [node, setNode] = useState('');
            const [packages, setPackages] = useState(false);
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            // the node list once when the dialog opens; nothing on the nodes is asked before Next
            useEffect(() => {
                crOcCall(getAuthHeaders, 'GET', `/clusters/${encodeURIComponent(clusterId)}/nodes`, undefined, 30000).then(r => {
                    if (!alive.current) return;
                    if (r.ok && Array.isArray(r.data)) setCnodes({ state: 'ok', rows: crOcsAddable(r.data, d), why: '' });
                    else setCnodes({ state: 'error', rows: [], why: r.ok ? t('ocfs2NoNodes') : crOcWhy(t, r) });
                });
            }, []);
            return (
                <CrOcsPlanned clusterId={clusterId} op="node-add" title={crFill(t('ocfs2AddNodeTitle'), { name: crOcsName(d) })}
                    intro={<p className="cr-muted">{t('ocfs2AddNodeIntro')}</p>} ready={!!node && cnodes.rows.includes(node)}
                    form={{ node, packages }} onClose={onClose} onChanged={onChanged}>
                    {cnodes.state === 'loading' && <CrNcState id="oc-add-node" kind="loading" />}
                    {cnodes.state === 'error' && <CrNcState id="oc-add-node" kind="error">{cnodes.why}</CrNcState>}
                    {cnodes.state === 'ok' && !cnodes.rows.length && <CrNcState id="oc-add-node" kind="info">{t('ocfs2AddNodeNone')}</CrNcState>}
                    {cnodes.rows.length > 0 && (
                        <div className="cr-oc-stack" role="radiogroup" aria-label={t('ocfs2AddNodePick')}>
                            <h4 className="cr-nn-sub">{t('ocfs2AddNodePick')}</h4>
                            <div className="cr-oc-picks">
                                {cnodes.rows.map(n => (
                                    <label key={n} className="cr-nn-ack" data-cr-oc-add-pick={n}>
                                        <input type="radio" name="cr-oc-add-node" checked={node === n} onChange={() => setNode(n)} />
                                        <span className="cr-mono">{n}</span>
                                    </label>
                                ))}
                            </div>
                        </div>
                    )}
                    <CrOcsCheck id="packages" checked={packages} onChange={setPackages} word={t('ocfs2AddNodePackages')} />
                    <p className="cr-nc-hint cr-nc-hint-warning">{t('ocfs2AddNodeArray')}</p>
                </CrOcsPlanned>
            );
        }

        // guests a node cannot serve any more (one LUN or one array gone there, which does not
        // fence it) start on a healthy node. The admin picks each guest, up to CR_OCS_RECOVER_MAX,
        // and the node they start on; the server stops each through Proxmox VE and moves only a
        // guest it saw stopped
        function CrOcRecoverDialog({ clusterId, d, node, onClose, onChanged }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [guests, setGuests] = useState({ state: 'loading', rows: [], why: '' });
            const [sel, setSel] = useState([]);
            const [target, setTarget] = useState('');
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const read = async () => {
                setGuests({ state: 'loading', rows: [], why: '' });
                const r = await crOcCall(getAuthHeaders, 'GET', `/clusters/${encodeURIComponent(clusterId)}/vms`, undefined, 30000);
                if (!alive.current) return;
                if (r.ok && Array.isArray(r.data.vms)) setGuests({ state: 'ok', rows: crOcsRecoverable(r.data.vms, node), why: '' });
                else setGuests({ state: 'error', rows: [], why: r.ok ? t('ocfs2AnswerIncomplete') : crOcWhy(t, r) });
            };
            useEffect(() => { read(); }, []);
            const targets = crOcsTargets(d, node);
            const picked = guests.rows.filter(g => sel.includes(g.vmid)).map(g => g.vmid);
            const flip = (v, on) => setSel(list => (on ? (list.length < CR_OCS_RECOVER_MAX ? [...list.filter(x => x !== v), v] : list)
                : list.filter(x => x !== v)));
            return (
                <CrOcsPlanned clusterId={clusterId} op="guests-recover" title={crFill(t('ocfs2RecoverTitle'), { node })}
                    intro={<p className="cr-muted">{t('ocfs2RecoverIntro')}</p>} ready={picked.length > 0 && targets.includes(target)}
                    form={{ guests: picked, target }} onClose={onClose} onChanged={onChanged}>
                    {guests.state === 'loading' && <CrNcState id="oc-recover" kind="loading">{t('ocfs2GuestsReading')}</CrNcState>}
                    {guests.state === 'error' && <CrNcState id="oc-recover" kind="error" onRetry={read}>{guests.why}</CrNcState>}
                    {guests.state === 'ok' && !guests.rows.length && <CrNcState id="oc-recover" kind="info">{crFill(t('ocfs2RecoverNone'), { node })}</CrNcState>}
                    {guests.rows.length > 0 && (
                        <div className="cr-oc-stack" role="group" aria-label={t('ocfs2RecoverPick')}>
                            <h4 className="cr-nn-sub">{t('ocfs2RecoverPick')}</h4>
                            {guests.rows.map(g => (
                                <label key={g.vmid} className="cr-nn-ack" data-cr-oc-recover-guest={g.vmid}>
                                    <input type="checkbox" checked={sel.includes(g.vmid)} onChange={e => flip(g.vmid, e.target.checked)} />
                                    <span className="cr-strong">{`${g.vmid}${g.name ? ` ${g.name}` : ''}`}</span>
                                    <span className="cr-muted">{g.status}</span>
                                </label>
                            ))}
                        </div>
                    )}
                    <div className="cr-nc-form">
                        <CrNcField id="oc-recover-target" label={t('ocfs2RecoverTarget')}>
                            <select id="cr-nc-oc-recover-target" className="cr-input" value={target} onChange={e => setTarget(e.target.value)}
                                data-cr-oc-field="target">
                                <option value="" disabled>{t('selectNode')}</option>
                                {targets.map(n => <option key={n} value={n}>{n}</option>)}
                            </select>
                        </CrNcField>
                    </div>
                </CrOcsPlanned>
            );
        }

        // the nodes of the domain: o2cb number, Proxmox VE, the last look, maintenance, and what
        // can be done with each. Remove, Remove as dead and Rejoin are the panel's simple dialogs
        function CrOcNodes({ clusterId, d, gate, full, onChanged, actions }) {
            const { t } = useTranslation();
            const { user } = useAuth();
            const [dlg, setDlg] = useState(null);
            const can = crOcsCan(gate, user);
            const members = crOcsMembers(d);
            const mine = d.managed === true && full;
            const close = () => setDlg(null);
            const changed = (j) => { if (onChanged) onChanged(j); };
            // a simple dialog only for an op the panel knows how to plan
            const simple = (op) => typeof CR_OC_SIMPLE === 'object' && !!CR_OC_SIMPLE[op];
            if (!members.length) return null;
            const ico = (I) => <I className="w-3.5 h-3.5" />;
            // Remove and Remove as dead sit in the menu of the row, Rejoin and Recover stay one click away
            const menu = (m, a) => [
                a.remove && simple('node-remove') && ({
                    k: 'remove', icon: ico(Icons.Unplug), label: t('ocfs2RemoveNode'), disabled: !a.removeOk,
                    title: !a.removeOk ? t(m.readable ? 'ocfs2NodeRemoveNeedsThree' : 'ocfs2NodeNotRead') : undefined,
                    hook: { 'data-cr-oc-remove-node': m.node },
                    onClick: () => a.removeOk && setDlg({ kind: 'simple', op: 'node-remove', node: m.node }) }),
                a.dead && simple('node-dead') && ({
                    k: 'dead', icon: ico(Icons.XCircle), label: t('ocfs2DeadNode'), danger: true, hook: { 'data-cr-oc-dead-node': m.node },
                    onClick: () => setDlg({ kind: 'simple', op: 'node-dead', node: m.node }) }),
            ];
            const columns = [
                { key: 'node', label: t('ocfs2Node'), width: 100, mono: true, sortValue: m => m.node, render: m => m.node },
                { key: 'num', label: t('ocfs2NodeNumber'), width: 110, align: 'right', sortValue: m => m.number,
                  render: m => (m.number !== null ? m.number : <CrNcMissing />) },
                { key: 'pve', label: t('ocfs2NodePve'), width: 110, sortValue: m => (m.online === null ? null : m.online ? 1 : 0),
                  render: m => (m.online === null ? <CrNcMissing />
                      : <CrBadge tone={m.online ? 'success' : 'error'} title={t(m.online ? 'ocfs2NodeOnline' : 'ocfs2NodeOffline')}>
                          {t(m.online ? 'ocfs2NodeOnline' : 'ocfs2NodeOffline')}</CrBadge>) },
                { key: 'read', label: t('ocfs2NodeReadCol'), flex: true, min: 140, sortValue: m => (m.readable ? 1 : 0),
                  render: m => (
                      <span data-cr-oc-member-read={m.node} data-on={m.readable ? '1' : '0'}>
                          <CrBadge tone={m.readable ? 'success' : 'error'}>{t(m.readable ? 'ocfs2NodeRead' : 'ocfs2NodeNotRead')}</CrBadge>
                      </span>
                  ) },
                // shown while a node is out, marked or gone: a column of dashes says nothing
                { key: 'state', label: t('ocfs2NodeState'), flex: true, min: 120, sortable: false, hidden: !members.some(m => m.out || m.stale || m.gone),
                  render: m => (m.out || m.stale || m.gone ? (
                      <span className="cr-oc-badges" title={[m.out && t('ocfs2NodeLeft'), m.stale && t('ocfs2NodeMarkerStale'),
                                                             m.gone && t('ocfs2NodeGone')].filter(Boolean).join(', ')}>
                          {m.out && <CrBadge tone="info">{t('ocfs2NodeLeft')}</CrBadge>}
                          {m.stale && <CrBadge tone="warning">{t('ocfs2NodeMarkerStale')}</CrBadge>}
                          {m.gone && <CrBadge tone="error">{t('ocfs2NodeGone')}</CrBadge>}
                      </span>
                  ) : <span className="cr-muted">-</span>) },
                mine && { key: 'act', label: '', menuLabel: t('actions'), width: 130, sortable: false, resizable: false,
                  render: m => {
                      const a = crOcsNodeActions(d, m, can, members.length);
                      return (
                          <span className="cr-oc-acts" {...crOcCellStop}>
                              {a.rejoin && simple('maint-rejoin') && (
                                  <CrButton className="cr-btn-xs" icon={<Icons.Play />} data-cr-oc-rejoin={m.node}
                                      onClick={() => setDlg({ kind: 'simple', op: 'maint-rejoin', node: m.node })}>{t('ocfs2Rejoin')}</CrButton>
                              )}
                              {a.recover && (
                                  <CrButton className="cr-btn-xs" icon={<Icons.LifeBuoy />} data-cr-oc-recover={m.node} title={t('ocfs2Recover')}
                                      onClick={() => setDlg({ kind: 'recover', node: m.node })}>{t('ocfs2RecoverShort')}</CrButton>
                              )}
                              <CrOcMenu id={`node:${m.node}`} items={menu(m, a)} />
                          </span>
                      );
                  } },
            ].filter(Boolean);
            return (
                <CrNcSection id={`oc-members-${d.domain}`} title={t('ocfs2Members')} actions={actions} data-cr-oc-nodes={d.domain}
                    badge={<span className="cr-muted cr-nn-count">{members.length}</span>}>
                    <div data-cr-oc-node-table={d.domain}>
                        <CrTable id="oc-members" columns={columns} rows={members} rowKey={m => m.node} rowHeight={30} ariaLabel={t('ocfs2Members')}
                            searchable={members.length > 12} showCount={false} columnMenu={false} rowAttrs={m => ({ 'data-cr-oc-member': m.node })} />
                    </div>
                    {dlg && dlg.kind === 'simple' && (
                        <CrOcSimpleDialog clusterId={clusterId} op={dlg.op} form={{ node: dlg.node }} label={dlg.node} onClose={close} onChanged={changed} />
                    )}
                    {dlg && dlg.kind === 'recover' && <CrOcRecoverDialog clusterId={clusterId} d={d} node={dlg.node} onClose={close} onChanged={changed} />}
                </CrNcSection>
            );
        }

        // --- heartbeat timing, network, kernels ------------------------------------------------------

        // the worst share of the dead time per node, and per region on a click: now, the peaks of the
        // last hour and day (from the node's heartbeat watch, or one point sample without it)
        function CrOcHeartbeat({ d }) {
            const { t } = useTranslation();
            // the nodes opened to their regions
            const [open, setOpen] = useState({});
            const rows = crOcsHeartbeat(d);
            if (!rows || !rows.length) return null;
            const secs = (ms) => (crOcAge(ms) === null ? <CrNcMissing /> : crFill(t('ocfs2Seconds'), { n: crOcAge(ms) }));
            const details = (n) => (
                <table className="corp-datagrid cr-table cr-nn-table" aria-label={t('ocfs2HbDetails')} data-cr-oc-hb-table={d.domain}>
                    <thead>
                        <tr>
                            <th>{t('ocfs2HbRegion')}</th>
                            <th>{t('ocfs2HbNow')}</th>
                            <th>{t('ocfs2HbPeak1h')}</th>
                            <th>{t('ocfs2HbPeak24h')}</th>
                            <th>{t('ocfs2HbPct')}</th>
                            <th />
                        </tr>
                    </thead>
                    <tbody>
                        {n.regions.map((x, i) => (
                            <tr key={`${n.node}-${x.uuid || i}`} data-cr-oc-hb-row={`${n.node}:${x.num !== null ? x.num : i}`}>
                                <td><span className="cr-mono" title={x.wwid || x.uuid}>{x.num !== null ? `${x.num} ${x.wwid}` : x.wwid || x.uuid}</span></td>
                                <td>{secs(x.now)}</td>
                                <td>{secs(x.peak1)}</td>
                                <td>{secs(x.peak24)}</td>
                                <td><CrMeter value={x.pct} tone={crOcsHbTone(x.pct)} /></td>
                                <td>
                                    <span className="cr-oc-badges">
                                        {x.failed && <CrBadge tone="error">{t('ocfs2HbFailedShort')}</CrBadge>}
                                        {!x.quorum && <CrBadge tone="neutral">{t('ocfs2HbNotQuorum')}</CrBadge>}
                                    </span>
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            );
            const columns = [
                { key: 'node', label: t('ocfs2Node'), width: 90, mono: true, sortValue: n => n.node, render: n => n.node },
                { key: 'worst', label: t('ocfs2HbWorstCol'), width: 160, sortValue: n => n.worst,
                  render: n => <CrMeter value={n.worst} tone={crOcsHbTone(n.worst)} digits={0}
                      title={n.worst !== null ? crFill(t('ocfs2HbWorst'), { pct: n.worst }) : t('ocfs2StateUnknown')} /> },
                { key: 'spare', label: t('ocfs2HbSpareCol'), width: 120, sortValue: n => n.margin,
                  render: n => (n.margin !== null ? <span title={crFill(t('ocfs2HbMargin'), { n: n.margin })}>{crFill(t('ocfs2HbSpare'), { n: n.margin })}</span>
                      : <CrNcMissing />) },
                { key: 'dead', label: t('ocfs2MetaDeadTime'), width: 90, sortValue: n => n.deadMs,
                  render: n => (n.deadMs !== null ? <span title={crFill(t('ocfs2HbDeadTime'), { s: crOcAge(n.deadMs) })}>{crFill(t('ocfs2Seconds'), { n: crOcAge(n.deadMs) })}</span>
                      : <CrNcMissing />) },
                { key: 'source', label: t('ocfs2HbSource'), width: 100, sortValue: n => n.source,
                  render: n => (n.source === 'sample' ? <CrBadge tone="neutral" dot={false} title={t('ocfs2HbSampled')}>{t('ocfs2HbSampledShort')}</CrBadge>
                      : n.source === 'watch' ? <CrBadge tone="neutral" dot={false}>{t('ocfs2HbWatch')}</CrBadge> : <CrNcMissing />) },
                { key: 'chev', label: '', menuLabel: t('ocfs2HbDetails'), width: 36, sortable: false, resizable: false,
                  render: n => (n.regions.length ? <span className="cr-oc-chev" aria-hidden="true">{open[n.node] ? <Icons.ChevronUp /> : <Icons.ChevronDown />}</span> : null) },
            ];
            return (
                <CrNcSection id={`oc-hb-${d.domain}`} title={t('ocfs2HbTimingTitle')} desc={t('ocfs2HbTimingDesc')} data-cr-oc-hb-timing={d.domain}>
                    <CrTable id="oc-hb" columns={columns} rows={rows} rowKey={n => n.node} rowHeight={30} ariaLabel={t('ocfs2HbTimingTitle')}
                        showCount={false} columnMenu={false} expanded={open}
                        onRowClick={n => { if (n.regions.length) setOpen(o => ({ ...o, [n.node]: !o[n.node] })); }}
                        rowAttrs={n => ({ 'data-cr-oc-hb-node': n.node, 'data-cr-oc-hb-tone': crOcsHbTone(n.worst),
                                          'aria-expanded': n.regions.length ? !!open[n.node] : undefined })}
                        renderExpanded={details} />
                    {rows.some(n => n.source === 'sample') && <p className="cr-sb-fine" data-cr-oc-hb-sampled="">{t('ocfs2HbSampled')}</p>}
                </CrNcSection>
            );
        }

        // the MTU of each path the domain uses and whether full-size frames arrive on it; it names
        // addresses, so only a cluster admin sees it
        function CrOcNetwork({ d, full }) {
            const { t } = useTranslation();
            const net = full ? crOcsNetwork(d) : null;
            if (!net || (!net.o2net.length && !net.iscsi.length)) return null;
            const word = (p) => ({ ok: 'ocfs2NetFull', blocked: 'ocfs2NetDropped', untestable: 'ocfs2NetNoAnswer' }[p] || 'ocfs2NotRead');
            const long = (p) => ({ ok: 'ocfs2NetPathOk', blocked: 'ocfs2NetPathBlocked', untestable: 'ocfs2NetNotTestable' }[p] || 'ocfs2NotRead');
            const path = (p) => (
                <span data-cr-oc-net-path={p}>
                    <CrBadge tone={p === 'ok' ? 'success' : p === 'blocked' ? 'error' : 'neutral'} title={t(long(p))}>{t(word(p))}</CrBadge>
                </span>
            );
            const rows = [
                ...net.o2net.map(r => ({ key: `o2net-${r.node}-${r.peer}`, kind: 'o2net', what: t('ocfs2NetO2net'), from: r.node, to: r.peer,
                                         mtu: r.mtu, path: r.path, hook: { 'data-cr-oc-net-o2net': `${r.node}>${r.peer}` } })),
                ...net.iscsi.map(r => ({ key: `iscsi-${r.ip}-${r.node}`, kind: 'iscsi', what: crFill(t('ocfs2NetIscsi'), { ip: r.ip }),
                                         from: r.dev ? `${r.node} ${r.dev}` : r.node, to: r.ip, mtu: r.mtu, path: r.path,
                                         hook: { 'data-cr-oc-net-iscsi': `${r.node}>${r.ip}` } })),
            ];
            const count = (list, p) => list.filter(r => r.path === p).length;
            const blocked = count(rows, 'blocked');
            const silent = rows.length - count(rows, 'ok') - blocked;
            const mtus = [...new Set(rows.map(r => r.mtu).filter(v => v !== null))].sort((a, b) => a - b);
            const columns = [
                { key: 'what', label: t('ocfs2NetPathOf'), width: 170, render: r => <span title={r.what}>{r.what}</span> },
                { key: 'from', label: t('ocfs2NetFrom'), width: 120, mono: true, render: r => r.from },
                { key: 'to', label: t('ocfs2NetTo'), flex: true, min: 120, mono: true, render: r => r.to },
                { key: 'mtu', label: t('ocfs2NetMtu'), width: 70, align: 'right', render: r => (r.mtu !== null ? r.mtu : <CrNcMissing />) },
                { key: 'path', label: t('ocfs2NetFrames'), width: 130, sortValue: r => r.path || '', render: r => path(r.path) },
            ];
            return (
                <CrNcSection id={`oc-net-${d.domain}`} title={t('ocfs2NetTitle')} desc={t('ocfs2NetDesc')} data-cr-oc-network={d.domain}
                    badge={blocked ? <CrBadge tone="error">{crFill(t('ocfs2NetDroppedN'), { n: blocked })}</CrBadge>
                        : silent ? <CrBadge tone="neutral">{crFill(t('ocfs2NetNoAnswerN'), { n: silent })}</CrBadge>
                            : <CrBadge tone="success">{t('ocfs2NetFull')}</CrBadge>}>
                    <CrNcKv id={`oc-net-sum-${d.domain}`} rows={[
                        net.o2net.length > 0 && { k: 'o2net', label: t('ocfs2NetO2net'),
                                                  value: crFill(t('ocfs2NetSumO2net'), { ok: count(net.o2net, 'ok'), n: net.o2net.length }) },
                        net.iscsi.length > 0 && { k: 'iscsi', label: t('ocfs2NetIscsiShort'),
                                                  value: crFill(t('ocfs2NetSumIscsi'), { ok: count(net.iscsi, 'ok'), n: net.iscsi.length,
                                                                                         none: net.iscsi.length - count(net.iscsi, 'ok') - count(net.iscsi, 'blocked') }) },
                        { k: 'mtu', label: t('ocfs2NetMtu'), value: mtus.join(', ') },
                    ]} />
                    <details className="cr-nc-fold" open={blocked > 0}>
                        <summary>{crFill(t('ocfs2NetShowAll'), { n: rows.length })}</summary>
                        <div data-cr-oc-net-table={d.domain}>
                            <CrTable id="oc-net" columns={columns} rows={rows} rowKey={r => r.key} rowHeight={26} ariaLabel={t('ocfs2Network')}
                                searchable={rows.length > 12} showCount={false} columnMenu={false} rowAttrs={r => r.hook} />
                        </div>
                    </details>
                </CrNcSection>
            );
        }

        // the kernel of each node and the one it boots next, rated against the tested list and the
        // checks run on this cluster, and the pin that holds a node. Beside each kernel nobody
        // checked here a check of it; below, the pin guard and, for an administrator, the list
        // itself: the shipped entries, the ones added here and the checks of this cluster
        function CrOcKernels({ clusterId, d, gate, full, onChanged }) {
            const { t } = useTranslation();
            const { user, getAuthHeaders } = useAuth();
            const can = crOcsCan(gate, user);
            const nodes = crOcsKernelNodes(d);
            // the tested list holds for the whole installation: it goes with the domain PegaProx
            // manages, never with one a discovery found
            const listed = can.kernels && full && d.managed === true;
            // a check takes a member out of the domain and reboots it, so only one PegaProx manages
            const checks = can.qualify && full && d.managed === true;
            const [list, setList] = useState({ state: 'idle', rows: [], why: '' });
            const [kernel, setKernel] = useState('');
            const [note, setNote] = useState('');
            const [password, setPassword] = useState('');
            const [busy, setBusy] = useState(false);
            const [why, setWhy] = useState('');
            const [dlg, setDlg] = useState(null);
            // the dialog of the list that is open: { mode: 'mark' | 'remove' | 'clear', kernel }
            const [listDlg, setListDlg] = useState(null);
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const read = async () => {
                setList(l => ({ ...l, state: 'loading', why: '' }));
                const r = await crOcCall(getAuthHeaders, 'GET', '/ocfs2/kernels', undefined, 30000);
                if (!alive.current) return;
                if (r.ok && (Array.isArray(r.data.kernels) || Array.isArray(r.data.shipped))) setList({ state: 'ok', rows: crOcsKernelList(r.data, clusterId), why: '' });
                else setList({ state: 'error', rows: [], why: r.ok ? t('ocfs2AnswerIncomplete') : crOcWhy(t, r) });
            };
            // the list is a read of the database: once when an administrator opens the panel
            useEffect(() => { if (listed) read(); }, [listed]);
            const send = async (method, path, body) => {
                if (busy || !password) return false;
                setBusy(true);
                setWhy('');
                const r = await crOcCall(getAuthHeaders, method, path, body);
                if (!alive.current) return false;
                setBusy(false);
                setPassword('');
                if (!r.ok) { setWhy(crOcWhy(t, r)); return false; }
                read();
                if (onChanged) onChanged();
                return true;
            };
            const add = async () => {
                const k = kernel.trim();
                if (!crOcsKernelOk(k, note)) return;
                const done = await send('POST', '/ocfs2/kernels', { kernel: k, note, password });
                if (done) { setKernel(''); setNote(''); }
                return done;
            };
            const remove = (k) => send('DELETE', `/ocfs2/kernels/${encodeURIComponent(k)}`, { password });
            // a check that failed here rates the kernel bad for this cluster until it is cleared
            const clear = (k) => send('DELETE', `/ocfs2/kernels/${encodeURIComponent(k)}?cluster=${encodeURIComponent(clusterId)}`, { password });
            const offerable = (s) => s === 'untested' || s === 'patch' || s === 'unknown';
            const rows = nodes ? nodes.nodes : [];
            const guarded = typeof d.kernel_pin_guard === 'boolean';
            // what a check on a cluster stands for, said wherever one could rate a kernel here
            const here = checks || rows.some(r => r.source === 'cluster') || list.rows.some(k => k.source === 'cluster');
            if (!nodes && !listed && !guarded) return null;
            const offer = (r, k) => (checks ? crOcsKqOffers(r).filter(o => o.kernel === k).map(o => (
                <CrButton key={o.kernel} className="cr-btn-xs" icon={<Icons.Cpu />} data-cr-oc-kq-open={`${r.node}:${o.kernel}`}
                    onClick={() => setDlg({ node: r.node, kernel: o.kernel, variant: o.variant })}>{t('ocfs2KqCheckThis')}</CrButton>
            )) : null);
            // the kernels the nodes run or boot next that the list could take, once each
            const marks = rows.flatMap(r => [[r.running, r.state], [r.next, r.nextState]])
                .filter(([k, s]) => k && offerable(s) && CR_OCS_KERNEL_RE.test(k))
                .map(([k]) => k).filter((k, i, all) => all.indexOf(k) === i);
            const tested = rows.filter(r => r.state === 'tested').length;
            const shut = () => { setListDlg(null); setPassword(''); setWhy(''); };
            const pw = (
                <CrNcField id="oc-kernel-password" label={t('ocfs2PasswordAgain')}>
                    <input id="cr-nc-oc-kernel-password" type="password" className="cr-input" value={password} disabled={busy}
                        autoComplete="current-password" onChange={e => setPassword(e.target.value)} data-cr-oc-kernel-password="" />
                </CrNcField>
            );
            const source = (k) => (k.bad ? <CrBadge tone="error" dot={false}>{t(k.source === 'cluster' ? 'ocfs2KqFailedHere' : 'ocfs2KernelBad')}</CrBadge>
                : <CrBadge tone={k.source === 'shipped' ? 'success' : 'info'} dot={false}>
                    {k.source === 'shipped' ? t('ocfs2KernelShipped') : k.source === 'cluster' ? t('ocfs2KernelSrcCluster')
                        : crFill(t('ocfs2KernelAdded'), { user: k.by || '?' })}
                </CrBadge>);
            const detail = (k) => [
                k.source === 'cluster' ? crFill(t('ocfs2KqEntry'), { node: k.node || '?', soak: k.soak != null ? k.soak : '?', user: k.by || '?',
                                                                    at: crFmtTime(k.at) || '?' }) : '',
                k.source === 'cluster' && k.checks.length > 0 ? crFill(t('ocfs2KqEntryChecks'), { list: k.checks.map(c => crOcCheckWord(t, c)).join(', ') }) : '',
                k.note || ''].filter(Boolean);
            const columns = [
                { key: 'kernel', label: t('ocfs2Kernel'), width: 170, mono: true, sortValue: k => k.kernel, text: k => k.kernel,
                  render: k => <span title={k.kernel}>{k.kernel}</span> },
                { key: 'source', label: t('ocfs2KernelSourceCol'), width: 170, sortValue: k => `${k.bad ? 0 : 1}${k.source}`, render: source },
                { key: 'detail', label: t('ocfs2KernelDetails'), flex: true, min: 160, sortable: false, text: k => detail(k).join(' · '),
                  render: k => (
                      <span className="cr-muted" title={detail(k).join('\n') || undefined} data-cr-oc-kq-entry={k.source === 'cluster' ? k.kernel : undefined}>
                          {detail(k).join(' · ') || '-'}
                      </span>
                  ) },
                // a bin as in the Storage table: Remove takes an entry an admin added, Clear a check that failed here
                { key: 'act', label: '', menuLabel: t('actions'), width: 44, sortable: false, resizable: false,
                  render: k => (
                      <span className="cr-oc-acts" {...crOcCellStop}>
                          {k.source === 'admin' && (
                              <button type="button" className="cr-icon-btn cr-icon-danger" onClick={() => setListDlg({ mode: 'remove', kernel: k.kernel })} disabled={busy}
                                  title={t('ocfs2KernelRemoveOpen')} aria-label={`${t('ocfs2KernelRemove')} ${k.kernel}`} data-cr-oc-kernel-remove={k.kernel}>
                                  <span className="cr-ico" aria-hidden="true"><Icons.Trash /></span>
                              </button>
                          )}
                          {k.source === 'cluster' && k.bad && (
                              <button type="button" className="cr-icon-btn cr-icon-danger" onClick={() => setListDlg({ mode: 'clear', kernel: k.kernel })} disabled={busy}
                                  title={t('ocfs2KqClearOpen')} aria-label={`${t('ocfs2KqClear')} ${k.kernel}`} data-cr-oc-kernel-clear={k.kernel}>
                                  <span className="cr-ico" aria-hidden="true"><Icons.Trash /></span>
                              </button>
                          )}
                      </span>
                  ) },
            ];
            const mode = listDlg ? listDlg.mode : '';
            return (
                <div className="cr-oc-stack" data-cr-oc-kernels={d.domain}>
                    <CrNcSection id={`oc-kernel-nodes-${d.domain}`} title={t('ocfs2Kernel')}
                        desc={nodes && nodes.version ? crFill(t('ocfs2KernelList'), { v: nodes.version }) : null}
                        badge={rows.length > 0 ? <CrBadge tone={tested < rows.length ? 'warning' : 'success'}>{crFill(t('ocfs2KernelsTested'), { n: tested, of: rows.length })}</CrBadge> : null}
                        actions={listed ? (
                            <CrButton icon={<Icons.Check />} onClick={() => setListDlg({ mode: 'mark' })} data-cr-oc-kernel-mark="">{t('ocfs2KernelMarkOpen')}</CrButton>
                        ) : null}>
                        {rows.length > 0 ? <CrOcKernelTable id={d.domain} rows={rows} extra={checks ? offer : undefined} /> : <CrNcMissing />}
                        {here && <p className="cr-sb-fine" data-cr-oc-kq-covers="">{t('ocfs2KqCovers')}</p>}
                        {/* a value of the database like the tested list: it switches with the server switch off
                            too, and acts only while that is on */}
                        {guarded && <CrOcKernelGuard clusterId={clusterId} d={d} canWrite={listed} onChanged={onChanged} />}
                    </CrNcSection>
                    {listed && (
                        <CrNcSection id={`oc-kernel-list-${d.domain}`} title={t('ocfs2Kernels')} data-cr-oc-kernel-list=""
                            badge={list.rows.length > 0 ? <span className="cr-muted cr-nn-count">{list.rows.length}</span> : null}>
                            <CrTable id="oc-tested" columns={columns} rows={list.rows} rowKey={k => `${k.source}-${k.kernel}`} rowHeight={30}
                                ariaLabel={t('ocfs2Kernels')} searchable={list.rows.length > 12} showCount={false} columnMenu={false} emptyText={t('ocfs2KernelsNone')}
                                loading={list.state === 'loading'} error={list.state === 'error' ? list.why : null}
                                rowAttrs={k => ({ 'data-cr-oc-kernel-row': k.kernel, 'data-cr-oc-kernel-source': k.source })}
                                actions={list.state === 'error' ? <CrButton className="cr-btn-xs" icon={<Icons.RefreshCw />} onClick={read}>{t('retry')}</CrButton> : null} />
                            <details className="cr-nc-fold">
                                <summary>{t('ocfs2KernelsAbout')}</summary>
                                <p className="cr-nc-hint">{t('ocfs2KernelsIntro')}</p>
                            </details>
                        </CrNcSection>
                    )}
                    {listDlg && (
                        <CrUpdDialog id={`oc-kernel-${mode}`} busy={busy} onCancel={shut}
                            title={mode === 'mark' ? t('ocfs2KernelMarkTitle') : mode === 'clear' ? t('ocfs2KqClear') : t('ocfs2KernelRemove')}
                            footer={(
                                <>
                                    <CrButton onClick={shut} disabled={busy} data-cr-oc-dialog-close={`kernel-${mode}`}>{t('cancel')}</CrButton>
                                    {mode === 'mark' ? (
                                        <CrButton variant="primary" icon={<Icons.Plus />} onClick={async () => { if (await add()) setListDlg(null); }}
                                            disabled={busy || !password || !crOcsKernelOk(kernel.trim(), note)} data-cr-oc-kernel-add="">{t('ocfs2KernelAdd')}</CrButton>
                                    ) : (
                                        <CrButton variant="danger" icon={<Icons.Trash />} disabled={busy || !password} data-cr-oc-kernel-confirm={listDlg.kernel}
                                            onClick={async () => { if (await (mode === 'clear' ? clear : remove)(listDlg.kernel)) setListDlg(null); }}>
                                            {t(mode === 'clear' ? 'ocfs2KqClear' : 'ocfs2KernelRemove')}
                                        </CrButton>
                                    )}
                                </>
                            )}>
                            <div className="cr-oc-stack" data-cr-oc-kernel-dialog={mode}>
                                {mode === 'mark' && marks.length > 0 && (
                                    <div className="cr-oc-stack">
                                        <span className="cr-nc-hint">{t('ocfs2KernelOffers')}</span>
                                        <span className="cr-oc-row">
                                            {marks.map(k => (
                                                <CrButton key={k} variant="ghost" className="cr-btn-xs cr-mono" icon={<Icons.Check />} onClick={() => setKernel(k)}
                                                    data-cr-oc-kernel-offer={k} disabled={busy}>{k}</CrButton>
                                            ))}
                                        </span>
                                    </div>
                                )}
                                {mode === 'mark' ? (
                                    <div className="cr-nc-form">
                                        <CrNcField id="oc-kernel" label={t('ocfs2KernelReleaseOrSeries')}
                                            hintTone={kernel && !CR_OCS_KERNEL_RE.test(kernel.trim()) ? 'error' : undefined}
                                            hint={kernel && !CR_OCS_KERNEL_RE.test(kernel.trim()) ? t('ocfs2KernelFormatBad') : t('ocfs2KernelFormat')}>
                                            <input id="cr-nc-oc-kernel" type="text" className="cr-input cr-nc-mono-input" value={kernel} maxLength={64} disabled={busy}
                                                autoComplete="off" spellCheck={false} onChange={e => setKernel(e.target.value)} data-cr-oc-field="kernel" />
                                        </CrNcField>
                                        <CrNcField id="oc-kernel-note" label={t('ocfs2KernelNote')} hintTone={crOcsNoteOk(note) ? undefined : 'error'}
                                            hint={crOcsNoteOk(note) ? '' : t('ocfs2KernelNoteBad')}>
                                            <input id="cr-nc-oc-kernel-note" type="text" className="cr-input" value={note} maxLength={CR_OCS_NOTE_MAX} disabled={busy}
                                                onChange={e => setNote(e.target.value)} data-cr-oc-field="note" />
                                        </CrNcField>
                                        {pw}
                                    </div>
                                ) : (
                                    <>
                                        <p>{crFill(t(mode === 'clear' ? 'ocfs2KqClearText' : 'ocfs2KernelRemoveText'), { kernel: listDlg.kernel })}</p>
                                        <div className="cr-nc-form">{pw}</div>
                                    </>
                                )}
                                {why && <CrNcState id="oc-kernel-send" kind="error">{why}</CrNcState>}
                            </div>
                        </CrUpdDialog>
                    )}
                    {dlg && (
                        <CrOcKqDialog clusterId={clusterId} node={dlg.node} kernel={dlg.kernel} variant={dlg.variant}
                            onClose={() => setDlg(null)} onChanged={(j) => { if (onChanged) onChanged(j); }} />
                    )}
                </div>
            );
        }

        // the pin guard of a domain: while a member would boot a kernel nobody checked here, or one
        // that failed, PegaProx pins the tested kernel it runs and lifts that pin once the newer one
        // passed. It writes the boot configuration of every member, so a change takes the password
        function CrOcKernelGuard({ clusterId, d, canWrite, onChanged }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const stored = d.kernel_pin_guard === true;
            // what the box was set to here; null shows what the last status read holds
            const [want, setWant] = useState(null);
            const [password, setPassword] = useState('');
            const [busy, setBusy] = useState(false);
            const [why, setWhy] = useState('');
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const on = want === null ? stored : want;
            const changed = want !== null && want !== stored;
            const save = async () => {
                if (!changed || busy || !canWrite || !password) return;
                setBusy(true);
                setWhy('');
                const r = await crOcCall(getAuthHeaders, 'POST', `${crOcBase(clusterId)}/domain/kernel-pin-guard`, { enabled: want, password });
                if (!alive.current) return;
                setBusy(false);
                setPassword('');
                if (r.ok && r.data.kernel_pin_guard === want) {
                    setWant(null);
                    if (onChanged) onChanged();
                    return;
                }
                setWhy(r.ok ? t('ocfs2AnswerIncomplete') : crOcWhy(t, r));
            };
            const cancel = () => { setWant(null); setPassword(''); };
            return (
                <div data-cr-oc-kq-guard={stored ? 'on' : 'off'}>
                    <CrNcKv id={`oc-kq-guard-${d.domain}`} rows={[{ k: 'guard', label: t('ocfs2KqGuard'), note: t('ocfs2KqGuardLine'), value: (
                        canWrite ? (
                            // the switch shows the state asked for while its dialog asks for the password
                            <label className="cr-vc-switch" title={t(stored ? 'ocfs2KqGuardTurnOff' : 'ocfs2KqGuardTurnOn')} data-cr-oc-field="kernel_pin_guard">
                                <input type="checkbox" role="switch" checked={on} disabled={busy} aria-label={t('ocfs2KqGuard')}
                                    onChange={e => setWant(e.target.checked)} />
                                <span className="cr-vc-switch-track" aria-hidden="true"><span className="cr-vc-switch-thumb" /></span>
                                <span className="cr-vc-switch-label">{t(on ? 'ocfs2On' : 'ocfs2Off')}</span>
                            </label>
                        ) : <CrBadge tone={stored ? 'success' : 'neutral'}>{t(stored ? 'ocfs2On' : 'ocfs2Off')}</CrBadge>
                    ) }]} />
                    {why && !changed && <CrNcState id="oc-kq-guard" kind="error">{why}</CrNcState>}
                    {/* the change takes the password: it writes the boot configuration of every member */}
                    {canWrite && changed && (
                        <CrUpdDialog id="oc-kq-guard" title={t(on ? 'ocfs2KqGuardOnTitle' : 'ocfs2KqGuardOffTitle')} busy={busy} onCancel={cancel}
                            footer={(
                                <>
                                    <CrButton onClick={cancel} disabled={busy} data-cr-oc-dialog-close="kq-guard">{t('cancel')}</CrButton>
                                    <CrButton variant="primary" onClick={save} disabled={busy || !password} data-cr-oc-kq-guard-save="">
                                        {t(on ? 'ocfs2KqGuardTurnOnGo' : 'ocfs2KqGuardTurnOffGo')}
                                    </CrButton>
                                </>
                            )}>
                            <div className="cr-oc-stack">
                                <p className="cr-nc-hint">{t('ocfs2KqGuardHint')}</p>
                                <label className="cr-nn-typename" data-cr-oc-kq-guard-password="">
                                    <span>{t('ocfs2PasswordAgain')}</span>
                                    <input type="password" className="cr-input" value={password} disabled={busy} autoComplete="current-password"
                                        aria-label={t('ocfs2PasswordAgain')} onChange={e => setPassword(e.target.value)} />
                                </label>
                                {why && <CrNcState id="oc-kq-guard-send" kind="error">{why}</CrNcState>}
                            </div>
                        </CrUpdDialog>
                    )}
                </div>
            );
        }

        // a check of one kernel on one node: the node goes into maintenance and leaves the domain,
        // boots the kernel once, runs the checks and stays under watch for the soak; its guests come
        // back if asked. A check of the kernel the node runs reboots it into the same one
        function CrOcKqDialog({ clusterId, node, kernel, variant, onClose, onChanged }) {
            const { t } = useTranslation();
            const [soak, setSoak] = useState(String(CR_OC_SOAK_DEFAULT));
            const [back, setBack] = useState(true);
            const minutes = crOcSoakOf(soak);
            return (
                <CrOcsPlanned clusterId={clusterId} op="kernel-qualify" title={crFill(t('ocfs2KqTitle'), { kernel, node })}
                    form={{ node, kernel, soak_minutes: minutes, return_guests: back }} ready={minutes !== null} onClose={onClose} onChanged={onChanged}
                    intro={(
                        <CrNcState id="oc-kq-intro" kind="warning" data-cr-oc-kq-intro={variant}>
                            <p>{crFill(t(variant === 'running' ? 'ocfs2KqIntroRunning' : 'ocfs2KqIntro'), { kernel, node })}</p>
                            <CrOcKqHow />
                        </CrNcState>
                    )}>
                    <div className="cr-nc-form">
                        <CrNcField id="oc-kq-soak" label={t('ocfs2KqSoak')} hintTone={minutes === null ? 'error' : undefined}
                            hint={crFill(t(minutes === null ? 'ocfs2KqSoakBad' : 'ocfs2KqSoakHint'), { min: CR_OC_SOAK[0], max: CR_OC_SOAK[1] })}>
                            <input id="cr-nc-oc-kq-soak" type="number" min={CR_OC_SOAK[0]} max={CR_OC_SOAK[1]} className="cr-input" value={soak}
                                onChange={e => setSoak(e.target.value)} data-cr-oc-field="soak_minutes" />
                        </CrNcField>
                    </div>
                    <CrOcsCheck id="return_guests" checked={back} onChange={setBack} word={t('ocfs2KqReturnGuests')} hint={t('ocfs2KqReturnHint')} />
                </CrOcsPlanned>
            );
        }

        // a kernel check as it runs: its steps, the soak counting down, the checks, how it ended and
        // the pin a failure left. No clock of its own: the job is read every CR_OC_POLL while it
        // runs, and each read draws the countdown again
        function CrOcKqRun({ kq, state }) {
            const { t } = useTranslation();
            const now = Date.now() / 1000;
            const soaking = state === 'running' && kq.soakUntil !== null && kq.soakUntil > now;
            // the running kernel goes through the pin step too: pinned for good, the reboot comes back on it
            const steps = CR_OC_KQ_STEPS;
            // done after a check that passed went through every step, after a failure the result
            // says it; a step the list does not have is said on its own, an outcome with its code
            const at = kq.step === 'done' ? (kq.result === 'tested' ? steps.length : -1) : steps.indexOf(kq.step);
            const word = (s) => (Object.prototype.hasOwnProperty.call(CR_OC_KQ_STEP_WORD, s) ? t(CR_OC_KQ_STEP_WORD[s]) : s);
            const outcome = kq.step === 'did_not_boot' || kq.step === 'not_back' ? kq.step : '';
            const mark = (ok) => (ok === true ? ['success', 'ocfs2KqCheckOk'] : ok === false ? ['error', 'ocfs2KqCheckFailed'] : ['neutral', 'ocfs2KqCheckNotRun']);
            return (
                <div className="cr-oc-stack" data-cr-oc-kq-run={kq.result || state || ''}>
                    <p className="cr-strong">{crFill(t(kq.variant === 'running' ? 'ocfs2KqRunHeadRunning' : 'ocfs2KqRunHead'),
                                                     { node: kq.node || '?', kernel: kq.kernel || '?' })}</p>
                    <ol className="cr-bp-steps" data-cr-oc-kq-steps="">
                        {steps.map((s, n) => (
                            <li key={s} className="cr-bp-step" data-cr-oc-kq-step={s} data-state={at < 0 ? '' : n < at ? 'done' : n === at ? 'current' : ''}>
                                {`${n + 1} ${word(s)}`}
                            </li>
                        ))}
                    </ol>
                    {at < 0 && kq.step && kq.step !== 'done' && !outcome && (
                        <p className="cr-muted" data-cr-oc-kq-at={kq.step}>{crFill(t('ocfs2KqAt'), { step: word(kq.step) })}</p>
                    )}
                    {/* not back is the one to act on: the way out is the boot menu on the console of the node */}
                    {outcome && (
                        <CrNcState id="oc-kq-outcome" kind={outcome === 'not_back' ? 'error' : 'warning'} data-cr-oc-kq-outcome={outcome}>
                            {t(crOcCodeKey(outcome))}
                        </CrNcState>
                    )}
                    {soaking && (
                        <p data-cr-oc-kq-soak-left="">{crFill(t('ocfs2KqSoakLeft'), { left: crOcLeft(kq.soakUntil - now), at: crFmtTime(kq.soakUntil) })}</p>
                    )}
                    {kq.result === 'tested' && (
                        <CrNcState id="oc-kq-result" kind="info" data-cr-oc-kq-result="tested">{crFill(t('ocfs2KqTested'), { kernel: kq.kernel || '?' })}</CrNcState>
                    )}
                    {kq.result === 'bad' && (
                        <CrNcState id="oc-kq-result" kind="error" data-cr-oc-kq-result="bad">{crFill(t('ocfs2KqBad'), { kernel: kq.kernel || '?' })}</CrNcState>
                    )}
                    {kq.pinned && (
                        <CrNcState id="oc-kq-pinned" kind="warning" data-cr-oc-kq-pinned={kq.pinned.kernel}>
                            <p>{crFill(t('ocfs2KqPinnedBecause'), { kernel: kq.pinned.kernel, failed: kq.kernel || '?' })}</p>
                            {kq.pinned.reason && <p className="cr-muted">{kq.pinned.reason}</p>}
                        </CrNcState>
                    )}
                    {kq.checks.length > 0 && (
                        <ul className="cr-oc-items" data-cr-oc-kq-checks="">
                            {kq.checks.map(c => {
                                const m = mark(c.ok);
                                return (
                                    <li key={c.name} data-cr-oc-kq-check={c.name} data-cr-oc-kq-ok={c.ok === null ? '' : c.ok ? '1' : '0'}>
                                        <CrBadge tone={m[0]} dot={false}>{t(m[1])}</CrBadge>
                                        <span className="cr-strong">{crOcCheckWord(t, c.name)}</span>
                                        {c.detail && <span className="cr-muted">{c.detail}</span>}
                                    </li>
                                );
                            })}
                        </ul>
                    )}
                    <p className="cr-muted">{t('ocfs2KqCovers')}</p>
                </div>
            );
        }

        // --- guest disk hints and the drive fix ----------------------------------------------------

        // discard=on, or werror/rerror=stop, on the drives of the guests picked; a running guest
        // gets it at its next stop and start
        function CrOcDriveFixDialog({ clusterId, fix, vmids, onClose, onChanged }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [sel, setSel] = useState(() => vmids.slice(0, CR_OCS_FIX_MAX));
            const [busy, setBusy] = useState(false);
            const [why, setWhy] = useState('');
            const [jobId, setJobId] = useState('');
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const body = crOcsFixBody(fix, sel, vmids);
            const word = fix === 'discard' ? 'ocfs2DiscardFix' : 'ocfs2ErrorPolicyFix';
            const go = async () => {
                if (busy || jobId || !body) return;
                setBusy(true);
                setWhy('');
                const r = await crOcCall(getAuthHeaders, 'POST', `${crOcBase(clusterId)}/drive-fix`, body);
                if (!alive.current) return;
                setBusy(false);
                const id = r.ok ? String(r.data.job_id || '') : '';
                if (CR_OC_JOB_RE.test(id)) setJobId(id);
                else setWhy(r.ok ? t('ocfs2NoJob') : crOcWhy(t, r));
            };
            const flip = (v, on) => setSel(list => (on ? (list.length < CR_OCS_FIX_MAX ? [...list.filter(x => x !== v), v] : list) : list.filter(x => x !== v)));
            return (
                <CrUpdDialog id={`oc-drive-fix-${fix}`} title={t(word)} busy={busy} onCancel={onClose}
                    footer={(
                        <>
                            <CrButton onClick={onClose} disabled={busy} data-cr-oc-dialog-close="drive-fix">{t(jobId ? 'close' : 'cancel')}</CrButton>
                            {!jobId && <CrButton variant="primary" onClick={go} disabled={busy || !body} data-cr-oc-drive-fix-go={fix}>{t(word)}</CrButton>}
                        </>
                    )}>
                    {jobId ? <CrOcJob clusterId={clusterId} jobId={jobId} onEnd={(j) => { if (onChanged) onChanged(j); }} /> : (
                        <div className="cr-oc-stack" data-cr-oc-drive-fix={fix}>
                            <p className="cr-muted">{t(fix === 'discard' ? 'ocfs2DiscardFixIntro' : 'ocfs2ErrorPolicyFixIntro')}</p>
                            <div className="cr-oc-picks" role="group" aria-label={t('ocfs2HintShowVms')}>
                                {vmids.map(v => (
                                    <label key={v} className="cr-nn-ack" data-cr-oc-drive-fix-guest={v}>
                                        <input type="checkbox" checked={sel.includes(v)} disabled={busy} onChange={e => flip(v, e.target.checked)} />
                                        <span className="cr-mono">{v}</span>
                                    </label>
                                ))}
                            </div>
                            {why && <CrNcState id="oc-drive-fix" kind="error">{why}</CrNcState>}
                        </div>
                    )}
                </CrUpdDialog>
            );
        }

        // the disk hints of the look per datastore: what, how many disks, which guests on a click
        function CrOcHints({ clusterId, d, gate, full, onChanged }) {
            const { t } = useTranslation();
            const { user } = useAuth();
            const [open, setOpen] = useState({});
            const [dlg, setDlg] = useState(null);
            const can = crOcsCan(gate, user);
            const groups = crOcsHints(d);
            const mine = d.managed === true && full;
            if (!groups.length) return null;
            const rows = groups.flatMap(g => g.rows.map(h => ({ ...h, storage: g.storage, key: `${g.storage}|${h.code}` })));
            const flip = (h) => setOpen(o => ({ ...o, [h.key]: !o[h.key] }));
            const columns = [
                { key: 'sev', label: t('ocfs2HealthSev'), width: 90, sortValue: h => (h.severity in CR_OC_SEV_RANK ? CR_OC_SEV_RANK[h.severity] : 9),
                  render: h => { const sev = CR_OC_SEV[h.severity] || ['neutral', 'ocfs2SevInfo']; return <CrBadge tone={sev[0]}>{t(sev[1])}</CrBadge>; } },
                { key: 'store', label: t('ocfs2Datastore'), width: 120, mono: true, sortValue: h => h.storage || '', render: h => h.storage || '-' },
                { key: 'hint', label: t('ocfs2HintCol'), flex: true, min: 240, sortValue: h => h.message || h.code, text: h => h.message || h.code,
                  render: h => (
                      <span title={`${h.message || h.code} (${crFill(t('ocfs2HintCount'), { n: h.count })})`}>
                          {h.message || h.code}<span className="cr-muted">{` · ${crFill(t('ocfs2HintCount'), { n: h.count })}`}</span>
                      </span>
                  ) },
                { key: 'vms', label: t('ocfs2GuestsCol'), width: 100, sortValue: h => h.vmids.length,
                  render: h => (h.vmids.length > 0 ? (
                      <span {...crOcCellStop}>
                          <CrButton variant="ghost" className="cr-btn-xs" icon={<Icons.Monitor />} onClick={() => flip(h)} aria-expanded={!!open[h.key]}
                              title={t(open[h.key] ? 'ocfs2HintHideVms' : 'ocfs2HintShowVms')} data-cr-oc-hint-vms={h.code}>{h.vmids.length}</CrButton>
                      </span>
                  ) : <CrNcMissing />) },
                // the fix of a hint as one icon, the same place in every row; its words are its title
                { key: 'fix', label: '', menuLabel: t('actions'), width: 44, sortable: false, resizable: false,
                  render: h => (mine && can.fix && h.fix && h.vmids.length > 0 ? (
                      <span className="cr-oc-acts" {...crOcCellStop}>
                          <button type="button" className="cr-icon-btn" data-cr-oc-hint-fix={h.code}
                              title={t(h.fix === 'discard' ? 'ocfs2DiscardFix' : 'ocfs2ErrorPolicyFix')}
                              aria-label={t(h.fix === 'discard' ? 'ocfs2DiscardFix' : 'ocfs2ErrorPolicyFix')}
                              onClick={() => setDlg({ fix: h.fix, vmids: h.vmids })}>
                              <span className="cr-ico" aria-hidden="true"><Icons.Wrench /></span>
                          </button>
                      </span>
                  ) : null) },
            ];
            return (
                <CrNcSection id={`oc-hints-${d.domain}`} title={t('ocfs2Hints')} desc={t('ocfs2HintsDesc')} data-cr-oc-hints={d.domain}
                    badge={<span className="cr-muted cr-nn-count">{rows.length}</span>}>
                    <CrTable id="oc-hints" columns={columns} rows={rows} rowKey={h => h.key} rowHeight={30} ariaLabel={t('ocfs2Hints')}
                        searchable={rows.length > 12} showCount={false} columnMenu={false} expanded={open} onRowClick={h => { if (h.vmids.length) flip(h); }}
                        rowAttrs={h => ({ 'data-cr-oc-hint': h.code, 'data-cr-oc-sev': h.severity, 'data-cr-oc-hint-store': h.storage })}
                        renderExpanded={h => <span className="cr-mono" data-cr-oc-hint-vmids={h.code}>{h.vmids.join(', ')}</span>} />
                    {dlg && <CrOcDriveFixDialog clusterId={clusterId} fix={dlg.fix} vmids={dlg.vmids} onClose={() => setDlg(null)}
                        onChanged={(j) => { if (onChanged) onChanged(j); }} />}
                </CrNcSection>
            );
        }

        // --- guest disk timeouts ------------------------------------------------------------------

        // after a node crash the guests on the other nodes can wait the dead time plus the path
        // budget for their disks, longer than a guest's own SCSI timeout (30 s on Linux, 60 s on
        // Windows). The check reads the timeouts through the guest agent of up to
        // CR_OCS_TIMEOUT_MAX running guests on a click, never on its own; the fix sets the
        // recommended value in the guests picked, with the password
        function CrOcGuestTimeouts({ clusterId, d, gate, full, onChanged }) {
            const { t } = useTranslation();
            const { user, getAuthHeaders } = useAuth();
            const can = crOcsCan(gate, user);
            const [check, setCheck] = useState({ state: 'idle', body: null, why: '' });
            const [sel, setSel] = useState([]);
            const [password, setPassword] = useState('');
            const [busy, setBusy] = useState(false);
            const [why, setWhy] = useState('');
            const [result, setResult] = useState(null);
            // the check whose fix dialog is open: a new check or a result closes it
            const [asking, setAsking] = useState(null);
            // LW Dec 2026 - the running guests no call has checked yet: a call for the next batch lists only
            // those it was asked for, the rest stay here until a call takes them
            const [pending, setPending] = useState([]);
            const seq = useRef(0);
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const v = check.state === 'ok' ? check.body : null;
            const fixable = v ? v.checked.filter(crOcsTimeoutFixable) : [];
            const body = crOcsTimeoutBody(d.domain, sel, fixable, password);
            // rest: the guests a check left for another call, read on their own
            const read = async (rest) => {
                if (busy) return;
                const my = ++seq.current;
                const asked = Array.isArray(rest) && rest.length ? rest.slice(0, CR_OCS_TIMEOUT_MAX) : null;
                const only = asked ? `&guests=${asked.join(',')}` : '';
                setCheck({ state: 'loading', body: null, why: '' });
                setResult(null);
                setWhy('');
                const r = await crOcCall(getAuthHeaders, 'GET', `${crOcBase(clusterId)}/guest-timeouts?domain=${encodeURIComponent(d.domain)}${only}`,
                                         undefined, CR_OC_LIVE_MS);
                if (!alive.current || my !== seq.current) return;
                const got = r.ok ? crOcsTimeouts(r.data) : null;
                if (!got) {
                    setCheck({ state: 'error', body: null, why: r.ok ? t('ocfs2AnswerIncomplete') : crOcWhy(t, r) });
                    return;
                }
                setCheck({ state: 'ok', body: got, why: '' });
                setSel(got.checked.filter(crOcsTimeoutFixable).map(g => g.vmid).slice(0, CR_OCS_TIMEOUT_MAX));
                setPending(list => crOcsTimeoutPending(list, asked, got));
            };
            const fix = async () => {
                if (busy || !body || !can.timeoutsFix || check.state !== 'ok') return;
                setBusy(true);
                setWhy('');
                const r = await crOcCall(getAuthHeaders, 'POST', `${crOcBase(clusterId)}/guest-timeouts`, body, CR_OC_LIVE_MS);
                if (!alive.current) return;
                setBusy(false);
                setPassword('');
                const got = r.ok ? crOcsTimeoutResult(r.data) : null;
                if (!got) {
                    setWhy(r.ok ? t('ocfs2AnswerIncomplete') : crOcWhy(t, r));
                    return;
                }
                setResult(got);
                // the look's hint about short timeouts changes with it
                if (!got.job && onChanged) onChanged();
            };
            const flip = (vmid, on) => setSel(list => (on ? (list.length < CR_OCS_TIMEOUT_MAX && !list.includes(vmid) ? [...list, vmid] : list)
                : list.filter(x => x !== vmid)));
            if (d.managed !== true || !full || !can.timeouts) return null;
            const secs = (n) => (n != null ? crFill(t('ocfs2Seconds'), { n }) : t('ocfs2GuestTimeoutNa'));
            const rest = pending.slice(0, CR_OCS_TIMEOUT_MAX);
            const picked = fixable.filter(g => sel.includes(g.vmid));
            const open = !!v && asking === v && !result && fixable.length > 0 && can.timeoutsFix;
            const shut = () => { setAsking(null); setPassword(''); };
            const disks = (g) => g.disks.map(x => `${x.dev} ${secs(x.seconds)}`).join(', ') || '-';
            const columns = [
                { key: 'pick', label: '', menuLabel: t('ocfs2TimeoutPick'), width: 36, sortable: false, resizable: false,
                  render: g => (crOcsTimeoutFixable(g) ? (
                      <span {...crOcCellStop}>
                          <input type="checkbox" aria-label={String(g.vmid)} checked={sel.includes(g.vmid)}
                              disabled={busy || !can.timeoutsFix} onChange={e => flip(g.vmid, e.target.checked)}
                              data-cr-oc-timeout-pick={g.vmid} />
                      </span>
                  ) : null) },
                { key: 'guest', label: t('ocfs2GuestCol'), flex: true, min: 150, sortValue: g => g.vmid, text: g => `${g.vmid} ${g.name || ''}`,
                  render: g => (
                      <span title={`${g.vmid}${g.name ? ` ${g.name}` : ''}${g.node ? ` @ ${g.node}` : ''}`}>
                          <span className="cr-strong">{`${g.vmid}${g.name ? ` ${g.name}` : ''}`}</span>
                          {g.node && <span className="cr-muted">{` @ ${g.node}`}</span>}
                      </span>
                  ) },
                { key: 'os', label: t('ocfs2GuestOs'), width: 90, render: g => (g.os ? t(CR_OCS_OS_WORD[g.os]) : g.osText || <CrNcMissing />) },
                { key: 'disks', label: t('ocfs2GuestDisks'), width: 150, mono: true, sortable: false, render: g => <span title={disks(g)}>{disks(g)}</span> },
                { key: 'state', label: t('status'), flex: true, min: 140, sortValue: g => (g.ok ? 1 : 0),
                  render: g => (
                      <span title={g.reason || undefined}>
                          <CrBadge tone={g.ok ? 'success' : 'warning'}>{t(g.ok ? 'ocfs2GuestTimeoutOk' : 'ocfs2GuestTimeoutShort')}</CrBadge>
                          {g.reason && <span className="cr-muted">{` ${g.reason}`}</span>}
                      </span>
                  ) },
            ];
            return (
                <CrNcSection id={`oc-timeouts-${d.domain}`} title={t('ocfs2GuestTimeouts')} desc={t('ocfs2GuestTimeoutsDesc')} data-cr-oc-timeouts={d.domain}
                    badge={v && v.checked.length > 0 ? <span className="cr-muted cr-nn-count">{v.checked.length}</span> : null}
                    actions={(
                        <>
                            <CrButton icon={<Icons.Search />} onClick={() => read()} disabled={busy || check.state === 'loading'} data-cr-oc-timeouts-check={d.domain}>
                                {t(check.state === 'idle' ? 'ocfs2GuestTimeoutsCheck' : 'ocfs2GuestTimeoutsAgain')}
                            </CrButton>
                            {rest.length > 0 && (
                                <CrButton icon={<Icons.Search />} onClick={() => read(rest)} disabled={busy} data-cr-oc-timeouts-rest={rest.length}>
                                    {crFill(t('ocfs2GuestTimeoutsRest'), { n: rest.length })}
                                </CrButton>
                            )}
                            {/* the write for the guests ticked in the list, beside the read */}
                            {v && fixable.length > 0 && can.timeoutsFix && !result && (
                                <CrButton variant="primary" icon={<Icons.Wrench />} onClick={() => setAsking(v)} disabled={busy || !picked.length}
                                    data-cr-oc-timeouts-open="">
                                    {crFill(t('ocfs2GuestTimeoutsSetOpen'), { n: picked.length })}
                                </CrButton>
                            )}
                        </>
                    )}>
                    <details className="cr-nc-fold">
                        <summary>{t('ocfs2GuestTimeoutsWhy')}</summary>
                        <p className="cr-nc-hint">{crFill(t('ocfs2GuestTimeoutsIntro'), { max: CR_OCS_TIMEOUT_MAX })}</p>
                    </details>
                    {check.state === 'loading' && <CrNcState id={`oc-timeouts-${d.domain}`} kind="loading">{t('ocfs2GuestTimeoutsReading')}</CrNcState>}
                    {check.state === 'error' && <CrNcState id={`oc-timeouts-${d.domain}`} kind="error" onRetry={() => read()}>{check.why}</CrNcState>}
                    {v && (
                        <div className="cr-oc-stack" data-cr-oc-timeouts-read={v.recommended}>
                            <p className="cr-oc-clamp" title={v.stall != null ? crFill(t('ocfs2GuestTimeoutsStall'), { seconds: v.stall }) : undefined}>
                                <span className="cr-strong">{crFill(t('ocfs2GuestTimeoutsRecommended'), { n: v.recommended })}</span>
                                {v.stall != null && <span className="cr-muted">{` ${crFill(t('ocfs2GuestTimeoutsStall'), { seconds: v.stall })}`}</span>}
                            </p>
                            {!v.checked.length && !v.unchecked.length && <p className="cr-muted">{t('ocfs2GuestTimeoutsNone')}</p>}
                            {v.checked.length > 0 && (
                                <CrTable id="oc-timeouts" columns={columns} rows={v.checked} rowKey={g => g.vmid} rowHeight={30} ariaLabel={t('ocfs2GuestTimeouts')}
                                    searchable={v.checked.length > 12} showCount={false} columnMenu={false}
                                    rowAttrs={g => ({ 'data-cr-oc-timeout': g.vmid, 'data-cr-oc-timeout-ok': g.ok ? '1' : '0' })} />
                            )}
                            {v.unchecked.length > 0 && (
                                <ul className="cr-oc-items cr-oc-lines" data-cr-oc-timeouts-unchecked="">
                                    {v.unchecked.map(g => (
                                        <li key={g.vmid} data-cr-oc-timeout-unchecked={g.vmid} data-cr-oc-timeout-code={g.code} title={crOcsGuestWhy(t, g.code, g.reason)}>
                                            <CrBadge tone="neutral">{t('ocfs2NotRead')}</CrBadge>
                                            <span className="cr-strong">{g.vmid}</span>
                                            <span>{crOcsGuestWhy(t, g.code, g.reason)}</span>
                                        </li>
                                    ))}
                                </ul>
                            )}
                            {v.more > 0 && <p className="cr-muted">{crFill(t('ocfs2GuestTimeoutsMore'), { n: v.more })}</p>}
                            {fixable.length > 0 && !can.timeoutsFix && <p className="cr-muted" data-cr-oc-timeouts-no-fix="">{t('ocfs2GuestTimeoutsFixNo')}</p>}
                        </div>
                    )}
                    {result && result.job && <CrOcJob clusterId={clusterId} jobId={result.job} onEnd={(j) => { if (onChanged) onChanged(j); }} />}
                    {result && !result.job && (
                        <div className="cr-oc-stack" data-cr-oc-timeouts-result="">
                            {result.done.length > 0 && (
                                <CrNcState id={`oc-timeouts-done-${d.domain}`} kind="info">
                                    <p>{crFill(t('ocfs2GuestTimeoutsDone'), { list: result.done.join(', ') })}</p>
                                    {result.restart.length > 0 && <p data-cr-oc-timeouts-restart="">{crFill(t('ocfs2GuestTimeoutsRestart'), { list: result.restart.join(', ') })}</p>}
                                    {result.unchanged.length > 0 && <p className="cr-muted">{crFill(t('ocfs2GuestTimeoutsUnchanged'), { list: result.unchanged.join(', ') })}</p>}
                                </CrNcState>
                            )}
                            {result.failed.length > 0 && (
                                <ul className="cr-oc-items cr-oc-lines" data-cr-oc-timeouts-failed="">
                                    {result.failed.map(f => (
                                        <li key={f.vmid} data-cr-oc-timeout-failed={f.vmid} title={crOcsGuestWhy(t, f.code, f.reason)}>
                                            <CrBadge tone="error">{t('ocfs2GuestTimeoutFailed')}</CrBadge>
                                            <span className="cr-strong">{f.vmid}</span>
                                            <span>{crOcsGuestWhy(t, f.code, f.reason)}</span>
                                        </li>
                                    ))}
                                </ul>
                            )}
                            {!result.done.length && !result.failed.length && <p className="cr-muted">{t('ocfs2GuestTimeoutsNothing')}</p>}
                        </div>
                    )}
                    {why && !open && <CrNcState id={`oc-timeouts-send-${d.domain}`} kind="error">{why}</CrNcState>}
                    {open && (
                        <CrUpdDialog id="oc-timeouts-set" title={t('ocfs2GuestTimeoutsSetTitle')} busy={busy} onCancel={shut}
                            footer={(
                                <>
                                    <CrButton onClick={shut} disabled={busy} data-cr-oc-dialog-close="timeouts-set">{t('cancel')}</CrButton>
                                    <CrButton variant="primary" icon={<Icons.Wrench />} onClick={fix} disabled={busy || !body} data-cr-oc-timeouts-go="">
                                        {crFill(t('ocfs2GuestTimeoutsFix'), { n: picked.length })}
                                    </CrButton>
                                </>
                            )}>
                            <div className="cr-oc-stack" data-cr-oc-timeouts-fix="">
                                <p className="cr-strong">{crFill(t('ocfs2GuestTimeoutsRecommended'), { n: v.recommended })}</p>
                                <CrNcKv id={`oc-timeouts-set-${d.domain}`} rows={[
                                    { k: 'guests', label: t('ocfs2GuestsCol'), wide: true, value: picked.map(g => `${g.vmid}${g.name ? ` ${g.name}` : ''}`).join(', ') },
                                ]} />
                                <p className="cr-nc-hint">{crFill(t('ocfs2GuestTimeoutsFixIntro'), { n: v.recommended })}</p>
                                <label className="cr-nn-typename">
                                    <span>{t('ocfs2PasswordAgain')}</span>
                                    <input type="password" className="cr-input" value={password} disabled={busy} autoComplete="current-password"
                                        aria-label={t('ocfs2PasswordAgain')} onChange={e => setPassword(e.target.value)} data-cr-oc-timeouts-password="" />
                                </label>
                                {why && <CrNcState id={`oc-timeouts-send-${d.domain}`} kind="error">{why}</CrNcState>}
                            </div>
                        </CrUpdDialog>
                    )}
                </CrNcSection>
            );
        }

        // --- lock waits -----------------------------------------------------------------------------

        // the lock waits of one datastore for its table: none, how many wait and the oldest, or that
        // the kernel keeps no statistics. Explain reads them live on the node of the oldest wait
        function CrOcLockCell({ clusterId, d, ds, gate }) {
            const { t } = useTranslation();
            // LW Dec 2026 - the node of the oldest wait at the click: a status refresh that finds the oldest
            // elsewhere does not move an open dialog, a new Explain does
            const [open, setOpen] = useState('');
            const s = crOcsLockSummary(crOcsLocks(d, ds));
            const live = !!gate && gate.admin === true && gate.live === true;
            return (
                <span className="cr-oc-row" data-cr-oc-locks={ds.storeid} data-cr-oc-locks-state={s.state}>
                    {s.state === 'unknown' && <CrNcMissing />}
                    {s.state === 'none' && <span className="cr-muted">{t('ocfs2LocksNone')}</span>}
                    {s.state === 'nostats' && <span className="cr-muted">{t('ocfs2LocksNoStats')}</span>}
                    {s.state === 'waiting' && (
                        <CrBadge tone={crOcsLockTone(s.oldest)}
                            title={crFill(t('ocfs2LocksWaiting'), { n: s.waiting || 1, s: crOcAge(s.oldest) !== null ? crOcAge(s.oldest) : '?', node: s.node || '?' })}>
                            {crFill(t('ocfs2LocksWaitingShort'), { n: s.waiting || 1 })}
                        </CrBadge>
                    )}
                    {s.state === 'waiting' && live && s.node && (
                        <CrButton className="cr-btn-xs" icon={<Icons.Search />} onClick={() => setOpen(s.node)} data-cr-oc-locks-explain={ds.storeid}
                            title={t('ocfs2LocksExplain')} aria-label={t('ocfs2LocksExplain')} />
                    )}
                    {open && <CrOcLocksDialog clusterId={clusterId} storeid={ds.storeid} node={open} onClose={() => setOpen('')} />}
                </span>
            );
        }

        // the waiters of one datastore on one node, read live once on open and again on a click:
        // the file and guest, how long, the master node, who holds the lock
        function CrOcLocksDialog({ clusterId, storeid, node, onClose }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [st, setSt] = useState({ state: 'loading', body: null, why: '' });
            const alive = useRef(true);
            const seq = useRef(0);
            useEffect(() => () => { alive.current = false; }, []);
            const read = async () => {
                const my = ++seq.current;
                setSt({ state: 'loading', body: null, why: '' });
                const r = await crOcCall(getAuthHeaders, 'GET',
                    `${crOcBase(clusterId)}/datastores/${encodeURIComponent(storeid)}/locks?node=${encodeURIComponent(node)}`, undefined, CR_OC_LIVE_MS);
                if (!alive.current || my !== seq.current) return;
                if (r.ok && Array.isArray(r.data.waiters)) setSt({ state: 'ok', body: r.data, why: '' });
                else setSt({ state: 'error', body: null, why: r.ok ? t('ocfs2AnswerIncomplete') : crOcWhy(t, r) });
            };
            useEffect(() => { read(); }, []);
            const waiters = st.body ? crOcsWaiters(st.body) : [];
            const unread = st.body && Array.isArray(st.body.unread) ? st.body.unread.map(String) : [];
            const type = (w) => (CR_OCS_LOCK_TYPE[w.type] ? t(CR_OCS_LOCK_TYPE[w.type]) : `${t('ocfs2LockTypeOther')}${w.type ? ` (${w.type})` : ''}`);
            return (
                <CrUpdDialog id="oc-locks" title={crFill(t('ocfs2LocksTitle'), { storeid, node })} wide busy={false} onCancel={onClose}
                    footer={(
                        <>
                            <CrButton onClick={onClose} data-cr-oc-dialog-close="locks">{t('close')}</CrButton>
                            <CrButton icon={<Icons.RefreshCw />} onClick={read} disabled={st.state === 'loading'} data-cr-oc-locks-again="">{t('ocfs2LocksAgain')}</CrButton>
                        </>
                    )}>
                    <div className="cr-oc-stack" data-cr-oc-locks-dialog={storeid} data-cr-oc-locks-read={st.state}>
                        {st.state === 'loading' && <CrNcState id="oc-locks" kind="loading">{t('ocfs2LocksReading')}</CrNcState>}
                        {st.state === 'error' && <CrNcState id="oc-locks" kind="error" onRetry={read}>{st.why}</CrNcState>}
                        {st.body && st.body.stats === false && <CrNcState id="oc-locks-stats" kind="info">{t('ocfs2LocksNoStats')}</CrNcState>}
                        {unread.length > 0 && <CrNcState id="oc-locks-unread" kind="warning">{crFill(t('ocfs2LocksUnread'), { nodes: unread.join(', ') })}</CrNcState>}
                        {st.state === 'ok' && !waiters.length && <p className="cr-muted">{t('ocfs2LocksNoWaiters')}</p>}
                        {waiters.length > 0 && (
                            <div className="cr-table-scroll">
                                <table className="corp-datagrid cr-table cr-nn-table" aria-label={crFill(t('ocfs2LocksTitle'), { storeid, node })}>
                                    <thead>
                                        <tr>
                                            <th>{t('ocfs2LockFile')}</th>
                                            <th>{t('ocfs2LockType')}</th>
                                            <th style={{ width: 80 }}>{t('ocfs2LockWaits')}</th>
                                            <th style={{ width: 70 }}>{t('ocfs2LockWants')}</th>
                                            <th>{t('ocfs2LockMaster')}</th>
                                            <th>{t('ocfs2LockHeldBy')}</th>
                                            <th>{t('ocfs2LockQueued')}</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {waiters.map((w, i) => (
                                            <tr key={`${w.lock}-${i}`} data-cr-oc-waiter={w.lock}>
                                                <td>
                                                    <span className="cr-mono">{w.path || (w.inode !== null ? crFill(t('ocfs2LockInode'), { n: w.inode }) : w.lock)}</span>
                                                    {w.vmid !== null && <span className="cr-muted">{` VM ${w.vmid}`}</span>}
                                                </td>
                                                <td>{type(w)}</td>
                                                <td>{crOcAge(w.waitMs) !== null ? crFill(t('ocfs2Seconds'), { n: crOcAge(w.waitMs) }) : <CrNcMissing />}</td>
                                                <td>{w.wants || <CrNcMissing />}</td>
                                                <td>{w.master ? <span className="cr-mono">{w.master}</span> : <CrNcMissing />}</td>
                                                <td>{w.holders.length ? w.holders.join(', ') : <CrNcMissing />}</td>
                                                <td>{w.queued.length ? w.queued.join(', ') : <span className="cr-muted">{t('none')}</span>}</td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        )}
                    </div>
                </CrUpdDialog>
            );
        }

        // the volumes of a datastore as the server hands them: every field checked, nothing guessed
        function crOcsVolumes(list) {
            const num = (v) => (Number.isFinite(v) && v >= 0 ? v : null);
            return (Array.isArray(list) ? list : []).filter(v => v && typeof v.volid === 'string' && v.volid !== '').map(v => ({
                vmid: Number.isInteger(v.vmid) && v.vmid > 0 ? v.vmid : null, volid: v.volid,
                format: typeof v.format === 'string' ? v.format : '', size: num(v.size_bytes), alloc: num(v.allocated_bytes),
            }));
        }

        // the disks of one datastore that take the most space, as the status look read them last
        // (GET .../volumes: the server's cache, no node is asked), read once when it opens. Without
        // cluster.admin the server leaves out the guests this account may not see and counts them
        function CrOcVolumesDialog({ clusterId, d, ds, storeid, onClose }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [st, setSt] = useState({ state: 'loading', body: null, why: '' });
            const alive = useRef(true);
            const seq = useRef(0);
            useEffect(() => () => { alive.current = false; }, []);
            const read = async () => {
                const my = ++seq.current;
                setSt({ state: 'loading', body: null, why: '' });
                const r = await crOcCall(getAuthHeaders, 'GET', `${crOcBase(clusterId)}/datastores/${encodeURIComponent(storeid)}/volumes`);
                if (!alive.current || my !== seq.current) return;
                if (r.ok && Array.isArray(r.data.volumes)) setSt({ state: 'ok', body: r.data, why: '' });
                else setSt({ state: 'error', body: null, why: r.ok ? t('ocfs2AnswerIncomplete') : crOcWhy(t, r) });
            };
            useEffect(() => { read(); }, []);
            const b = st.body;
            const rows = b ? crOcsVolumes(b.volumes) : [];
            // the figures of the answer over the row's own: its size and its overcommit warning
            const s = { ...(d && ds ? crOcStore(d, ds) : {}), ...(b || {}) };
            const prov = b ? crOcProvisionedOf(s) : null;
            const size = Number.isFinite(s.size_bytes) ? s.size_bytes : null;
            const hidden = b && Number.isInteger(b.hidden) && b.hidden > 0 ? b.hidden : 0;
            const known = !!prov && (prov.prov != null || prov.count != null);
            const at = prov && prov.at != null ? crFmtDate(prov.at) || '?' : '?';
            return (
                <CrUpdDialog id="oc-volumes" title={crFill(t('ocfs2VolumesTitle'), { storeid })} wide busy={false} onCancel={onClose}
                    footer={<CrButton onClick={onClose} data-cr-oc-dialog-close="volumes">{t('close')}</CrButton>}>
                    <div className="cr-oc-stack" data-cr-oc-volumes-dialog={storeid} data-cr-oc-volumes-read={st.state}>
                        {st.state === 'loading' && <CrNcState id="oc-volumes" kind="loading" />}
                        {st.state === 'error' && <CrNcState id="oc-volumes" kind="error" onRetry={read}>{st.why}</CrNcState>}
                        {b && !known && (
                            <CrNcState id="oc-volumes-unknown" kind="info">
                                <p>{t('ocfs2VolumesUnknown')}</p>
                                {prov.why && <p className="cr-muted">{prov.why}</p>}
                            </CrNcState>
                        )}
                        {b && known && (
                            <p className={prov.high ? 'cr-nc-hint cr-nc-hint-warning' : 'cr-muted'} data-cr-oc-volumes-sum="">
                                {crFill(t('ocfs2Provisioned'), { prov: prov.prov != null ? crBytes(prov.prov) : '?', size: size != null ? crBytes(size) : '?',
                                                                  pct: prov.pct != null ? prov.pct : '?', alloc: prov.alloc != null ? crBytes(prov.alloc) : '?',
                                                                  n: prov.count != null ? prov.count : '?' })}
                            </p>
                        )}
                        {b && known && (
                            <p className="cr-muted" data-cr-oc-volumes-at={prov.stale ? 'stale' : 'ok'}>
                                {crFill(t(prov.stale ? 'ocfs2ProvisionedOld' : 'ocfs2ProvisionedRead'), { at })}
                            </p>
                        )}
                        {b && known && prov.count > rows.length + hidden && (
                            <p className="cr-muted" data-cr-oc-volumes-top="">{crFill(t('ocfs2VolumesTop'), { shown: rows.length + hidden, n: prov.count })}</p>
                        )}
                        {hidden > 0 && <p className="cr-muted" data-cr-oc-volumes-hidden="">{crFill(t('ocfs2VolumesHidden'), { n: hidden })}</p>}
                        {b && known && !rows.length && !hidden && <p className="cr-muted" data-cr-oc-volumes-none="">{t('ocfs2VolumesNone')}</p>}
                        {rows.length > 0 && (
                            <div className="cr-table-scroll">
                                <table className="corp-datagrid cr-table cr-nn-table" aria-label={crFill(t('ocfs2VolumesTitle'), { storeid })}>
                                    <thead>
                                        <tr>
                                            <th style={{ width: 70 }}>{t('ocfs2VolumeVm')}</th>
                                            <th>{t('ocfs2VolumeId')}</th>
                                            <th style={{ width: 70 }}>{t('ocfs2VolumeFormat')}</th>
                                            <th style={{ width: 90 }}>{t('ocfs2VolumeSize')}</th>
                                            <th style={{ width: 90 }}>{t('ocfs2VolumeAllocated')}</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {rows.map(v => (
                                            <tr key={v.volid} data-cr-oc-volume={v.volid}>
                                                <td>{v.vmid != null ? v.vmid : <CrNcMissing />}</td>
                                                <td><span className="cr-mono">{v.volid}</span></td>
                                                <td>{v.format || <CrNcMissing />}</td>
                                                <td>{v.size != null ? crBytes(v.size) : <CrNcMissing />}</td>
                                                <td>{v.alloc != null ? crBytes(v.alloc) : <CrNcMissing />}</td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        )}
                    </div>
                </CrUpdDialog>
            );
        }

        // --- the dialogs of a datastore row ---------------------------------------------------------

        function CrOcRescanDialog({ clusterId, ds, onClose, onChanged }) {
            const { t } = useTranslation();
            return (
                <CrOcsPlanned clusterId={clusterId} op="datastore-rescan" skip form={{ storeid: ds.storeid }} onClose={onClose} onChanged={onChanged}
                    title={crFill(t('ocfs2RescanTitle'), { name: ds.storeid })} intro={<p className="cr-muted">{t('ocfs2RescanIntro')}</p>} />
            );
        }

        function CrOcGrowDialog({ clusterId, ds, onClose, onChanged }) {
            const { t } = useTranslation();
            return (
                <CrOcsPlanned clusterId={clusterId} op="datastore-grow" skip form={{ storeid: ds.storeid }} onClose={onClose} onChanged={onChanged}
                    title={crFill(t('ocfs2GrowTitle'), { name: ds.storeid })}
                    intro={(
                        <>
                            <p className="cr-muted">{t('ocfs2GrowIntro')}</p>
                            <p className="cr-nc-hint cr-nc-hint-warning" data-cr-oc-grow-experimental="">{t('ocfs2GrowExperimental')}</p>
                        </>
                    )} />
            );
        }

        // more node slots: the datastore goes offline on every node for it
        function CrOcSlotsDialog({ clusterId, ds, onClose, onChanged }) {
            const { t } = useTranslation();
            const now = Number.isInteger(ds.slots) ? ds.slots : null;
            const min = Math.min(CR_OC_SLOTS_MAX, now === null ? 2 : now + 1);
            const [slots, setSlots] = useState(String(min));
            const [stop, setStop] = useState(false);
            const ok = crOcsSlotsOk(slots, now);
            return (
                <CrOcsPlanned clusterId={clusterId} op="datastore-slots" title={crFill(t('ocfs2SlotsTitle'), { name: ds.storeid })}
                    intro={<p className="cr-muted">{t('ocfs2SlotsIntro')}</p>} ready={ok}
                    form={{ storeid: ds.storeid, slots: parseInt(slots, 10), stop_guests: stop }} onClose={onClose} onChanged={onChanged}>
                    <div className="cr-nc-form">
                        <CrNcField id="oc-slots-new" label={t('ocfs2SlotsNew')} hintTone={ok ? undefined : 'error'}
                            hint={crFill(t(ok && now !== null ? 'ocfs2SlotsNow' : 'ocfs2SlotsBad'), { min, max: CR_OC_SLOTS_MAX, n: now })}>
                            <input id="cr-nc-oc-slots-new" type="number" min={min} max={CR_OC_SLOTS_MAX} className="cr-input" value={slots}
                                onChange={e => setSlots(e.target.value)} data-cr-oc-field="slots" />
                        </CrNcField>
                    </div>
                    <CrOcsCheck id="stop_guests" checked={stop} onChange={setStop} word={t('ocfs2SlotsStopGuests')} />
                </CrOcsPlanned>
            );
        }

        // a guided offline fsck: check changes nothing, repair fixes; the node is picked by PegaProx
        // unless one is named, and the datastore comes back by itself after a clean end
        function CrOcFsckDialog({ clusterId, d, ds, onClose, onChanged }) {
            const { t } = useTranslation();
            const nodes = crOcsMembers(d).filter(m => m.readable).map(m => m.node);
            const [mode, setMode] = useState('check');
            const [node, setNode] = useState('');
            const [remount, setRemount] = useState(true);
            const ok = (mode === 'check' || mode === 'repair') && (node === '' || nodes.includes(node));
            const radio = (m, word) => (
                <label className="cr-nn-ack" data-cr-oc-fsck-mode={m}>
                    <input type="radio" name="cr-oc-fsck-mode" checked={mode === m} onChange={() => setMode(m)} />
                    <span>{t(word)}</span>
                </label>
            );
            return (
                <CrOcsPlanned clusterId={clusterId} op="datastore-fsck" title={crFill(t('ocfs2FsckTitle'), { storeid: ds.storeid })}
                    intro={<p className="cr-muted">{t('ocfs2FsckIntro')}</p>} ready={ok}
                    form={{ storeid: ds.storeid, mode, node, remount }} onClose={onClose} onChanged={onChanged}>
                    <div className="cr-oc-stack" role="radiogroup" aria-label={t('ocfs2FsckMode')} data-cr-oc-field="mode">
                        {radio('check', 'ocfs2FsckModeCheck')}
                        {radio('repair', 'ocfs2FsckModeRepair')}
                    </div>
                    <div className="cr-nc-form">
                        <CrNcField id="oc-fsck-node" label={t('ocfs2FsckNode')}>
                            <select id="cr-nc-oc-fsck-node" className="cr-input" value={node} onChange={e => setNode(e.target.value)} data-cr-oc-field="node">
                                <option value="">{t('ocfs2FsckNodeAuto')}</option>
                                {nodes.map(n => <option key={n} value={n}>{n}</option>)}
                            </select>
                        </CrNcField>
                    </div>
                    <CrOcsCheck id="remount" checked={remount} onChange={setRemount} word={t('ocfs2FsckRemount')} />
                </CrOcsPlanned>
            );
        }

        // --- the support bundle -----------------------------------------------------------------------

        // POST starts the collection; while it runs the bundle is read every CR_OCS_BUNDLE_POLL and
        // not once after. The file comes with the auth headers as a Blob, never as a bare link
        function CrOcBundleDialog({ clusterId, d, onClose }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [id, setId] = useState('');
            const [bundle, setBundle] = useState(null);
            const [busy, setBusy] = useState(false);
            const [gone, setGone] = useState(false);
            const [why, setWhy] = useState('');
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const base = crOcBase(clusterId);
            useEffect(() => {
                if (!CR_OCS_BUNDLE_RE.test(id)) return undefined;
                let stop = false, timer = null;
                const poll = async () => {
                    const r = await crOcCall(getAuthHeaders, 'GET', `${base}/support-bundles/${id}`, undefined, 15000);
                    if (stop) return;
                    if (r.status === 404) { setGone(true); return; }
                    // LW Dec 2026 - a failed collection is a 200 with its error: crOcCall reads that as not ok,
                    // the bundle view of the asked id is taken all the same
                    const b = r.status === 200 && r.data ? crOcsBundle(r.data) : null;
                    if (b && b.id === id) {
                        setBundle(b);
                        if (b.state !== 'running') return;
                    }
                    timer = setTimeout(poll, b ? CR_OCS_BUNDLE_POLL : CR_OCS_BUNDLE_POLL * 3);
                };
                poll();
                return () => { stop = true; clearTimeout(timer); };
            }, [id]);
            const start = async () => {
                if (busy || id) return;
                setBusy(true);
                setWhy('');
                const r = await crOcCall(getAuthHeaders, 'POST', `${base}/support-bundles`, { domain: d.domain });
                if (!alive.current) return;
                setBusy(false);
                const bid = r.ok ? String(r.data.bundle_id || '') : '';
                if (CR_OCS_BUNDLE_RE.test(bid)) {
                    setBundle(crOcsBundle(r.data.bundle));
                    setId(bid);
                } else setWhy(r.ok ? t('ocfs2AnswerIncomplete') : crOcWhy(t, r));
            };
            const download = async () => {
                if (busy || !bundle || bundle.state !== 'done') return;
                setBusy(true);
                setWhy('');
                const ctrl = new AbortController();
                const timer = setTimeout(() => ctrl.abort(), CR_OC_LIVE_MS);
                try {
                    const res = await fetch(`${API_URL}${base}/support-bundles/${id}/download`, { credentials: 'include', headers: getAuthHeaders(), signal: ctrl.signal });
                    if (res.status === 404) { if (alive.current) setGone(true); return; }
                    const blob = res.ok ? await res.blob() : null;
                    if (!blob || !blob.size) throw new Error(res.ok ? t('ocfs2AnswerIncomplete') : `HTTP ${res.status}`);
                    const named = /filename="([A-Za-z0-9._-]{1,160})"/.exec(res.headers.get('Content-Disposition') || '');
                    const a = document.createElement('a');
                    a.href = URL.createObjectURL(blob);
                    a.download = named ? named[1] : `pegaprox-ocfs2-${d.domain}-${id}.tar.gz`;
                    document.body.appendChild(a);
                    a.click();
                    setTimeout(() => { a.remove(); URL.revokeObjectURL(a.href); }, 150);
                } catch (e) {
                    if (alive.current) setWhy(crFill(t('ocfs2BundleDownloadFailed'), { why: e && e.name === 'AbortError' ? t('ocfs2TimedOut') : String((e && e.message) || '') }));
                } finally {
                    clearTimeout(timer);
                    if (alive.current) setBusy(false);
                }
            };
            const b = bundle;
            return (
                <CrUpdDialog id="oc-bundle" title={crFill(t('ocfs2BundleTitle'), { domain: crOcsName(d) })} busy={busy} onCancel={onClose}
                    footer={(
                        <>
                            <CrButton onClick={onClose} disabled={busy} data-cr-oc-dialog-close="bundle">{t('close')}</CrButton>
                            {!id && <CrButton variant="primary" icon={<Icons.Archive />} onClick={start} disabled={busy} data-cr-oc-bundle-start="">{t('ocfs2BundleStart')}</CrButton>}
                            {b && b.state === 'done' && !gone && (
                                <CrButton variant="primary" icon={<Icons.Download />} onClick={download} disabled={busy} data-cr-oc-bundle-download="">{t('ocfs2BundleDownload')}</CrButton>
                            )}
                        </>
                    )}>
                    <div className="cr-oc-stack" data-cr-oc-bundle={b ? b.state : id ? 'started' : 'idle'}>
                        <p className="cr-muted">{t('ocfs2BundleIntro')}</p>
                        {gone && <CrNcState id="oc-bundle-gone" kind="warning">{t('ocfs2BundleGone')}</CrNcState>}
                        {!gone && id && (!b || b.state === 'running') && (
                            <CrNcState id="oc-bundle" kind="loading">{crFill(t('ocfs2BundleRunning'), { n: Object.keys(d.nodes || {}).length || '?' })}</CrNcState>
                        )}
                        {!gone && b && b.state === 'failed' && <CrNcState id="oc-bundle" kind="error">{crFill(t('ocfs2BundleFailed'), { why: b.error || '?' })}</CrNcState>}
                        {!gone && b && b.state === 'done' && (
                            <CrNcKv id="oc-bundle" rows={[
                                { k: 'ready', label: t('ocfs2BundleFile'), wide: true, value: crFill(t('ocfs2BundleReady'), { size: crBytes(b.size), sha: b.sha || '?' }) },
                                { k: 'expires', label: t('ocfs2BundleKept'), value: b.expires ? crFill(t('ocfs2BundleExpires'), { at: crFmtDate(b.expires) }) : null },
                            ]} />
                        )}
                        {b && b.nodes.length > 0 && (
                            <ul className="cr-oc-items" data-cr-oc-bundle-nodes="">
                                {b.nodes.map(n => (
                                    <li key={n.node} data-cr-oc-bundle-node={n.node} data-cr-oc-bundle-node-state={n.state}>
                                        {n.state === 'unreadable' || n.error ? crFill(t('ocfs2BundleNodeUnread'), { node: n.node })
                                            : n.cut ? crFill(t('ocfs2BundleNodeCut'), { node: n.node })
                                                : crFill(t('ocfs2BundleNodeDone'), { node: n.node, size: n.bytes !== null ? crBytes(n.bytes) : '?' })}
                                    </li>
                                ))}
                            </ul>
                        )}
                        {why && <CrNcState id="oc-bundle-send" kind="error">{why}</CrNcState>}
                    </div>
                </CrUpdDialog>
            );
        }

        // --- what the panel opens by kind -----------------------------------------------------------

        // the dialogs the datastore row and the domain header of the panel open here:
        // {kind, ds or storeid, node} as the panel's onOpen hands them on
        const CR_OCS_DIALOGS = ['node-add', 'bundle', 'rescan', 'grow', 'slots', 'fsck', 'locks'];

        function CrOcOpsDialog({ clusterId, d, open, onClose, onChanged }) {
            const o = open && typeof open === 'object' ? open : {};
            if (!d || !CR_OCS_DIALOGS.includes(o.kind)) return null;
            if (o.kind === 'node-add') return <CrOcNodeAddDialog clusterId={clusterId} d={d} onClose={onClose} onChanged={onChanged} />;
            if (o.kind === 'bundle') return <CrOcBundleDialog clusterId={clusterId} d={d} onClose={onClose} />;
            const sid = (o.ds && o.ds.storeid) || o.storeid;
            const ds = crOcList(d.datastores).find(s => s.storeid === sid);
            if (!ds) return null;
            if (o.kind === 'rescan') return <CrOcRescanDialog clusterId={clusterId} ds={ds} onClose={onClose} onChanged={onChanged} />;
            if (o.kind === 'grow') return <CrOcGrowDialog clusterId={clusterId} ds={ds} onClose={onClose} onChanged={onChanged} />;
            if (o.kind === 'slots') return <CrOcSlotsDialog clusterId={clusterId} ds={ds} onClose={onClose} onChanged={onChanged} />;
            if (o.kind === 'fsck') return <CrOcFsckDialog clusterId={clusterId} d={d} ds={ds} onClose={onClose} onChanged={onChanged} />;
            if (o.kind === 'locks' && CR_OC_NODE_RE.test(String(o.node || ''))) {
                return <CrOcLocksDialog clusterId={clusterId} storeid={ds.storeid} node={o.node} onClose={onClose} />;
            }
            return null;
        }
