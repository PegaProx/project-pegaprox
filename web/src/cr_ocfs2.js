        // ═══════════════════════════════════════════════════════════
        // Corporate Redesigned: OCFS2 shared datastores - LW Nov 2026
        // The OCFS2 domains of a cluster under Datacenter > Storage, below the multipath setup.
        // GET .../ocfs2/status is the background's cache and logs in nowhere: the panel reads it
        // (with cluster.admin the job list of the database along with it) when it opens, every
        // CR_OC_STATUS_EVERY and once a job of it ended. GET .../discover
        // logs in to every node, so it goes out once when the panel opens (the server keeps what
        // it found in memory, the status shows it from then on) and again only on a click. The
        // other reads that log in (/preflight, /luns, /plan) belong to the wizard and the dialogs
        // and go out on a click as well, never on a timer.
        // Every write is planned first and sends the digest of the plan on screen. What a plan
        // wants typed (the last 8 characters of each WWID it formats, a node or a datastore name)
        // comes from its confirm.type_text and nowhere else, and the routes that ask for it get
        // the password again. A job is read every CR_OC_POLL until it ends. Without cluster.admin
        // the panel is the read-only status; with the server switch off nothing on it writes.
        // LW Dec 2026: the datastore LUNs carry the heartbeat now, so a new domain is its first
        // datastore plus up to five small heartbeat LUNs, in one plan and one job. The sections of
        // the regions, the nodes, the heartbeat watch and the kernels, and the dialogs of grow,
        // slots, fsck and the support bundle live in cr_ocfs2_ops.js; each gets
        // {clusterId, d, gate, full, onChanged}. A new domain picks its dead time and the nodes it
        // may grow to, which sets the slots of every datastore it formats.
        // ═══════════════════════════════════════════════════════════

        const CR_OC_POLL = 2000;
        const CR_OC_STATUS_EVERY = 60000;
        // while the server looks at a domain again after a job, the status is read this often
        const CR_OC_REFRESH_MS = 5000;
        // /discover, /luns, /preflight and /plan log in to every node they name
        const CR_OC_LIVE_MS = 240000;
        const CR_OC_SEND_MS = 60000;
        const CR_OC_NODES = [3, 8];
        // heartbeat LUNs a new domain takes besides its datastore LUN. Below three region LUNs
        // the domain runs on one region, which wants the admin's word, so the wizard starts with
        // two small free LUNs ticked
        const CR_OC_HB = [0, 5];
        const CR_OC_HB_PICK = 2;
        const CR_OC_HB_SMALL = 16 * 1024 ** 3;
        const CR_OC_REGIONS_MIN = 3;
        const CR_OC_SLOTS_MAX = 255;
        // a datastore is formatted for the nodes its domain may grow to: twice the nodes it has, or
        // the planned ones plus 8, whichever is more (ocfs2_flows). Every slot keeps a journal of up
        // to 128 MiB, and the journals may take 5 % of the LUN, with 1 GiB for the allocator on top
        const CR_OC_PLAN_MAX = 32;
        const CR_OC_SLOTS_SPARE = 8;
        const CR_OC_JOURNAL = 128 * 1024 ** 2;
        const CR_OC_JOURNAL_SHARE = 20;
        const CR_OC_ALLOC_RESERVE = 1024 ** 3;
        const CR_OC_DEAD_TIMES = ['standard', 'fast'];
        const CR_OC_TEXT_MAX = 64;
        const CR_OC_FILL = [80, 95];
        // the overcommit warning of a datastore in % of its size (ocfs2_state); empty is none
        const CR_OC_OVERCOMMIT = [100, 1000];
        // what a new datastore may get for space allocation, metadata first: each image has its full
        // length from the start, which keeps it clear of the kernel issue of growing images. Thin
        // goes out only with the admin's word (thin_ack)
        const CR_OC_PREALLOC = ['metadata', 'falloc', 'full', 'off'];
        const CR_OC_PREFS = ['auto', 'prefer', 'exclude'];
        const CR_OC_GUIDE = 'https://github.com/PegaProx/project-pegaprox/blob/main/docs/ocfs2.md';
        // what the defaults of the status stand for when it sends none
        const CR_OC_DEFAULTS = { snapshot_mode: 'internal', preallocation: 'metadata', guest_trim: false, space_reclaim: 'daily',
                                 fill_limit: 90, region_target: 4, region_targets: [3, 4, 5], aio_autofix: true, ha_maintenance: true,
                                 dead_time: 'standard' };
        // the allowlists of ocfs2_state; the server checks whatever is sent again
        const CR_OC_JOB_RE = /^[0-9a-f]{16}$/;
        const CR_OC_DIGEST_RE = /^[0-9a-f]{64}$/;
        const CR_OC_STOREID_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,62}[A-Za-z0-9]$/;
        const CR_OC_NODE_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
        const CR_OC_WWID_RE = /^[0-9A-Za-z][0-9A-Za-z._:-]{1,127}$/;
        const CR_OC_CONTROL = /[\x00-\x1f\x7f]/;

        const CR_OC_SEV_RANK = { refusal: 0, critical: 1, warning: 2, info: 3 };
        const CR_OC_SEV = { refusal: ['error', 'ocfs2SevRefusal'], critical: ['error', 'ocfs2SevCritical'],
                            warning: ['warning', 'ocfs2SevWarning'], info: ['info', 'ocfs2SevInfo'] };
        const CR_OC_STATE = { ok: ['success', 'ocfs2StateOk'], warning: ['warning', 'ocfs2StateWarning'],
                              critical: ['error', 'ocfs2StateCritical'], unknown: ['neutral', 'ocfs2StateUnknown'],
                              pending: ['neutral', 'ocfs2StatePending'] };
        const CR_OC_JOB = { running: ['info', 'ocfs2JobRunning'], done: ['success', 'ocfs2JobDone'], failed: ['error', 'ocfs2JobFailed'],
                            partial: ['warning', 'ocfs2JobPartial'], interrupted: ['warning', 'ocfs2JobInterrupted'] };
        const CR_OC_STEP_WORD = { pre: 'ocfs2StepPre', domain: 'ocfs2StepDomain', lun: 'ocfs2StepLun', options: 'ocfs2StepOptions',
                                  kernel: 'ocfs2StepKernel', plan: 'ocfs2StepPlan', job: 'ocfs2StepJob' };
        // '' is the import's "as the storage it takes over has it"
        const CR_OC_PREALLOC_WORD = { off: ['ocfs2PreallocOff', 'ocfs2PreallocOffHint'], falloc: ['ocfs2PreallocFalloc', 'ocfs2PreallocFallocHint'],
                                      full: ['ocfs2PreallocFull', 'ocfs2PreallocFullHint'],
                                      metadata: ['ocfs2PreallocMetadata', 'ocfs2PreallocMetadataHint'], '': ['ocfs2PreallocKeep', 'ocfs2PreallocKeepHint'] };
        const CR_OC_PREF_WORD = { auto: 'ocfs2RegionPrefAuto', prefer: 'ocfs2RegionPrefPrefer', exclude: 'ocfs2RegionPrefExclude' };
        const CR_OC_DEAD_WORD = { standard: ['ocfs2DeadStandard', 'ocfs2DeadStandardHint'], fast: ['ocfs2DeadFast', 'ocfs2DeadFastHint'] };
        // the codes of plans, looks and refusals that get a headline in the UI's language. The
        // server's own sentence follows it: it names the guest, node or job the headline cannot
        const CR_OC_CODES = {
            guest_permission: 'ocfs2CodeGuestPermission',
            regions_pending_taken: 'ocfs2CodeRegionsPendingTaken',
            region_files_rewritten: 'ocfs2CodeRegionFilesRewritten',
            // one region more or one fewer, so that only one of two arrays carries half
            regions_odd_for_two_arrays: 'ocfs2CodeRegionsOddForTwo',
            // a change that keeps two regions, which tolerate no failure, as one does
            regions_two: 'ocfs2CodeRegionsTwo',
            // the failed bit a removed region leaves, and a heartbeat LUN taken back without mkfs
            heartbeat_failed_bit_stale: 'ocfs2CodeFailedBitStale',
            failed_bit_cleared: 'ocfs2CodeFailedBitCleared',
            failed_bit_stays: 'ocfs2CodeFailedBitStays',
            heartbeat_lun_former_region: 'ocfs2CodeHbFormerRegion',
            heartbeat_lun_label_shared: 'ocfs2CodeHbLabelShared',
            // a node only a failed region keeps live, which Repair regions lets go, and region
            // numbers that differ between the nodes, in the look and in a plan
            heartbeat_node_held: 'ocfs2CodeNodeHeld',
            region_frees_held_node: 'ocfs2CodeFreesHeldNode',
            heartbeat_region_numbers_differ: 'ocfs2CodeRegionNumbersDiffer',
            region_order_numbers: 'ocfs2CodeRegionOrderNumbers',
            region_numbers_differ: 'ocfs2CodeRegionNumbersAfter',
            dead_time_fast_refused: 'ocfs2CodeDeadFastRefused',
            dead_time_fast_possible: 'ocfs2CodeDeadFastPossible',
            dead_time_fast_unbacked: 'ocfs2CodeDeadFastUnbacked',
            window_guests_running: 'ocfs2CodeWindowGuests',
            dead_time_unchanged: 'ocfs2CodeDeadTimeUnchanged',
            plan_nodes_below_nodes: 'ocfs2CodePlanNodesBelow',
            slots_planned: 'ocfs2CodeSlotsPlanned',
            slots_short_of_plan: 'ocfs2CodeSlotsShort',
            guest_timeouts_unchecked: 'ocfs2CodeGuestTimeoutsUnchecked',
            guest_timeouts_short: 'ocfs2CodeGuestTimeoutsShort',
            OCFS2_READ_BUSY: 'ocfs2CodeReadBusy',
            // the kernel check of one node: what keeps it from starting, what a new domain does
            // about its kernels, the pin guard, and how a run ends
            kq_node_not_healthy: 'ocfs2CodeKqNodeNotHealthy',
            kq_too_few_members: 'ocfs2CodeKqTooFew',
            kq_node_in_maintenance: 'ocfs2CodeKqInMaintenance',
            kq_job_running: 'ocfs2CodeKqJobRunning',
            kq_kernel_unknown: 'ocfs2CodeKqKernelUnknown',
            kq_kernel_not_installed: 'ocfs2CodeKqKernelMissing',
            kq_kernel_not_ready: 'ocfs2CodeKqKernelNotReady',
            kq_kernel_bad: 'ocfs2CodeKqKernelBad',
            kq_kernel_tested: 'ocfs2CodeKqKernelTested',
            kq_next_boot_pinned: 'ocfs2CodeKqNextBootPinned',
            kq_pin_unreadable: 'ocfs2CodeKqPinUnreadable',
            kq_capacity: 'ocfs2CodeKqCapacity',
            kq_no_target: 'ocfs2CodeKqNoTarget',
            kq_support_note: 'ocfs2CodeKqSupport',
            kq_way_out: 'ocfs2CodeKqWayOut',
            kq_after_setup: 'ocfs2CodeKqAfterSetup',
            kq_later: 'ocfs2CodeKqLater',
            kq_running: 'ocfs2CodeKqRunning',
            kq_not_back: 'ocfs2CodeKqNotBack',
            kq_interrupted: 'ocfs2CodeKqInterrupted',
            kernel_check_pending: 'ocfs2CodeKqPending',
            kernels_unreadable: 'ocfs2CodeKqKernelsUnreadable',
            jobs_unreadable: 'ocfs2CodeKqJobsUnreadable',
            kernel_pin_guard_on: 'ocfs2CodeKqGuardOn',
            kernel_pin_guard_off: 'ocfs2CodeKqGuardOff',
            kernel_pin_guard_due: 'ocfs2CodeKqGuardDue',
            kernel_pin_guard_pinned: 'ocfs2CodeKqGuardPinned',
            kernel_pin_guard_nothing: 'ocfs2CodeKqGuardNothing',
            kernel_pin_failed: 'ocfs2CodeKqPinFailed',
            kernel_pin_admin: 'ocfs2CodeKqPinAdmin',
            guard_changed: 'ocfs2CodeKqGuardChanged',
            did_not_boot: 'ocfs2CodeKqDidNotBoot',
            not_back: 'ocfs2CodeKqNotBack',
            // disks that grow at their end, which the current kernels can lose writes of
            preallocation_exposes_writes: 'ocfs2CodePreallocExposes',
            preallocation_off_needs_ack: 'ocfs2CodeThinNeedsAck',
            // the write barriers of a datastore: the look, the refusal of off without the word, the plans
            write_barrier_off: 'ocfs2CodeBarrierOff',
            write_barrier_off_acknowledged: 'ocfs2CodeBarrierOffAck',
            write_barrier_off_needs_ack: 'ocfs2CodeBarrierNeedsAck',
            write_barrier_planned: 'ocfs2CodeBarrierPlanned',
            write_barrier_after_import: 'ocfs2CodeBarrierAfterImport',
            write_barrier_kept_off: 'ocfs2CodeBarrierKeptOff',
            images_growing: 'ocfs2CodeImagesGrowing',
            snapshots_expose_writes: 'ocfs2CodeSnapshotsExpose',
            kernel_known_issue: 'ocfs2CodeKernelIssue',
            kq_known_issue: 'ocfs2CodeKernelIssue',
            // the VM start guard: what the status finds, and what its plan says
            vm_runs_twice: 'ocfs2CodeVmRunsTwice',
            vm_start_unguarded: 'ocfs2CodeVmUnguarded',
            vm_start_guard_not_running: 'ocfs2CodeVmGuardNotRunning',
            vm_start_guard_waiting: 'ocfs2CodeVmGuardWaiting',
            vm_start_guard_differs: 'ocfs2CodeVmGuardDiffers',
            vm_start_own_hookscript: 'ocfs2CodeVmOwnHookscript',
            vm_start_guard_off: 'ocfs2CodeVmGuardOff',
            vm_guard_off: 'ocfs2CodeVmGuardOff',
            vm_guard_nothing: 'ocfs2CodeVmGuardNothing',
            vm_guard_left: 'ocfs2CodeVmGuardLeft',
            vm_start_hookscript_on_datastore: 'ocfs2CodeVmOnDatastore',
            vm_start_guard_storage: 'ocfs2CodeVmGuardStorage',
            vm_start_snippet_missing: 'ocfs2CodeVmSnippetMissing',
        };
        // why a fast dead time is possible or not, as the status and the plans name it
        const CR_OC_FAST_WHY = { spread: 'ocfs2FastWhySpread', measured: 'ocfs2FastWhyMeasured', not_spread: 'ocfs2FastWhyNotSpread',
                                 no_gain: 'ocfs2FastWhyNoGain', budget_unknown: 'ocfs2FastWhyBudgetUnknown',
                                 budget_exceeded: 'ocfs2FastWhyBudgetExceeded', budget_assumed: 'ocfs2FastWhyBudgetAssumed' };
        // what a typed text that is no WWID stands for, per op; the text itself is the plan's
        const CR_OC_TYPE_WORD = { 'node-dead': ['ocfs2TypeNodeName', 'node'], 'datastore-slots': ['ocfs2TypeStore', 'storeid'],
                                  'datastore-fsck': ['ocfs2TypeStore', 'storeid'], 'dead-time': ['ocfs2DeadFastTyped', 'text'] };

        // the minutes a node stays under watch after the checks of its kernel
        const CR_OC_SOAK = [15, 1440];
        const CR_OC_SOAK_DEFAULT = 60;
        // ocfs2_kernels.RELEASE_RE: only a whole release can be booted into and checked
        const CR_OC_RELEASE_RE = /^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-pve$/;
        // ocfs2_kernels.STATES, and not_ready for a kernel without the initrd or modules OCFS2 needs
        const CR_OC_KERNEL_WORD = { tested: 'ocfs2KernelTested', patch: 'ocfs2KernelPatch', untested: 'ocfs2KernelUntested',
                                    bad: 'ocfs2KernelBad', not_ready: 'ocfs2KernelNotReady', unknown: 'ocfs2StateUnknown' };
        const CR_OC_KERNEL_TONE = { tested: 'success', patch: 'info', untested: 'warning', bad: 'error', not_ready: 'error' };
        // where a rating comes from (the shipped list, an admin, a check on this cluster, the bad
        // list), and for the next boot where the boot tools take it from
        const CR_OC_KERNEL_SOURCE = { shipped: 'ocfs2KernelSrcShipped', admin: 'ocfs2KernelSrcAdmin', cluster: 'ocfs2KernelSrcCluster',
                                      bad: 'ocfs2KernelSrcBad', 'next-boot-pin': 'ocfs2KernelSrcNextPin', pin: 'ocfs2KernelSrcPin',
                                      grub: 'ocfs2KernelSrcGrub', newest: 'ocfs2KernelSrcNewest' };
        // the checks of a run in the order they go, and its steps. A check of the running kernel
        // pins it as well, so the reboot comes back on it
        const CR_OC_KQ_CHECK_WORD = { modules: 'ocfs2KqCheckModules', o2cb: 'ocfs2KqCheckO2cb', regions: 'ocfs2KqCheckRegions',
                                      mount: 'ocfs2KqCheckMount', mixed_kernels: 'ocfs2KqCheckMixed', odirect: 'ocfs2KqCheckOdirect',
                                      cross_io: 'ocfs2KqCheckCrossIo', lock_pingpong: 'ocfs2KqCheckLocks', reflink: 'ocfs2KqCheckReflink',
                                      punch_hole: 'ocfs2KqCheckPunchHole', kmsg: 'ocfs2KqCheckKmsg', remount: 'ocfs2KqCheckRemount',
                                      soak: 'ocfs2KqCheckSoak' };
        const CR_OC_KQ_CHECKS = Object.keys(CR_OC_KQ_CHECK_WORD);
        const CR_OC_KQ_STEPS = ['maintenance', 'leave', 'pin', 'reboot', 'checks', 'soak', 'finish'];
        // plan: the job reads its plan again before the first step; failed: a check failed and the
        // node goes back to the kernel it ran; stopped: it ended short of that. done ends both
        // ways; did_not_boot and not_back are codes of their own
        const CR_OC_KQ_STEP_WORD = { plan: 'ocfs2StepPlan', maintenance: 'ocfs2KqStepMaintenance', leave: 'ocfs2KqStepLeave', pin: 'ocfs2KqStepPin',
                                     reboot: 'ocfs2KqStepReboot', checks: 'ocfs2KqStepChecks', soak: 'ocfs2KqStepSoak',
                                     finish: 'ocfs2KqStepFinish', failed: 'ocfs2KqStepBack', stopped: 'ocfs2KqStepStopped' };
        // why a pin holds a node on its kernel, where the status names it by its code: a failed
        // check, or the pin guard while the next boot is not checked
        const CR_OC_PIN_WHY = { failed: 'ocfs2KqPinFailed', guard: 'ocfs2KqPinGuard' };
        // why a new domain has no node for a check right after setup (kernel_check_reason)
        const CR_OC_CHECK_WHY = { kernel_tested: 'ocfs2KqWhyTested', domain_small: 'ocfs2KqWhySmall', no_node: 'ocfs2KqWhyNoNode' };

        const crOcBase = (cid) => `/clusters/${encodeURIComponent(cid)}/ocfs2`;
        const crOcLast8 = (wwid) => String(wwid || '').slice(-8);
        const crOcText = (v) => typeof v === 'string' && v.trim().length <= CR_OC_TEXT_MAX && !CR_OC_CONTROL.test(v);
        // an array label goes into a comma list of the plan's query
        const crOcLabel = (v) => crOcText(v) && v.trim() !== '' && !v.includes(',');
        // a guest of aio.pending: drives still on io_uring, and drives set already that wait for a stop and start
        const crOcDrives = (g) => (Array.isArray(g && g.drives) ? g.drives.map(String) : []);
        const crOcWaiting = (g) => (Array.isArray(g && g.waiting) ? g.waiting.map(String) : []);
        const crOcList = (v) => (Array.isArray(v) ? v.filter(x => x && typeof x === 'object') : []);
        const crOcFlag = (v) => (v ? 1 : 0);
        const crOcBool = (v) => !!v;
        // the regions of a set that may stall without a fence: o2hb fences on half of them
        const crOcTolerance = (n) => (Number.isInteger(n) && n > 0 ? Math.ceil(n / 2) - 1 : 0);
        // WWIDs out of a list the server sends as strings or as { wwid }
        const crOcWwids = (v) => (Array.isArray(v) ? v : []).map(x => (typeof x === 'string' ? x : x && typeof x.wwid === 'string' ? x.wwid : ''))
            .filter(w => CR_OC_WWID_RE.test(w));
        // own keys only: a code called constructor is none of ours
        const crOcCodeKey = (code) => (typeof code === 'string' && Object.prototype.hasOwnProperty.call(CR_OC_CODES, code) ? CR_OC_CODES[code] : '');

        // the nodes a domain is planned to grow to, as typed: a whole number from the nodes it has
        // now up to CR_OC_PLAN_MAX, else null
        function crOcPlanOf(v, nodes) {
            const text = typeof v === 'number' ? String(v) : typeof v === 'string' ? v.trim() : '';
            const n = /^[0-9]{1,3}$/.test(text) ? parseInt(text, 10) : NaN;
            return Number.isInteger(n) && n >= Math.max(1, nodes) && n <= CR_OC_PLAN_MAX ? n : null;
        }

        // the slots mkfs gets for a plan, the floor of the slots field
        const crOcSlotsFor = (nodes, plan) => Math.min(CR_OC_SLOTS_MAX, Math.max(2 * nodes, (plan == null ? nodes : plan) + CR_OC_SLOTS_SPARE));

        // what the journals of a slot count take, and the smallest LUN they fit on
        const crOcJournal = (slots) => ({ journal: slots * CR_OC_JOURNAL, min: slots * CR_OC_JOURNAL * CR_OC_JOURNAL_SHARE + CR_OC_ALLOC_RESERVE });

        // the dead time of a domain or of a plan: { mode, threshold, seconds, fast_allowed,
        // fast_why, budget_s } and fast_seconds, what the fast one would give. A mode it does not
        // know is none; fast is true or false only where the server said so
        function crOcDeadTime(raw) {
            const v = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : null;
            if (!v || !CR_OC_DEAD_TIMES.includes(v.mode)) return null;
            const secs = (x) => (Number.isFinite(x) && x >= 0 ? x : null);
            return { mode: v.mode, threshold: Number.isInteger(v.threshold) ? v.threshold : null, seconds: secs(v.seconds),
                     fast: typeof v.fast_allowed === 'boolean' ? v.fast_allowed : null,
                     why: typeof v.fast_why === 'string' ? v.fast_why.trim() : '', budget: secs(v.budget_s),
                     fastSeconds: secs(v.fast_seconds) };
        }

        // why a fast dead time is possible or not, in the UI's words; a reason it does not know as given
        function crOcFastWhy(t, why) {
            const key = typeof why === 'string' && Object.prototype.hasOwnProperty.call(CR_OC_FAST_WHY, why) ? CR_OC_FAST_WHY[why] : '';
            return key ? t(key) : why || '?';
        }

        // the line that says it: possible with how many seconds, or not, and why
        const crOcFastLine = (t, dt) => crFill(t(dt.fast ? 'ocfs2DeadFastAllowed' : 'ocfs2DeadFastNot'),
                                               { why: crOcFastWhy(t, dt.why), seconds: dt.fastSeconds != null ? dt.fastSeconds : '?' });

        // the status keeps it at the top of the domain, or an item module keeps it in its view
        function crOcDeadTimeOf(d) {
            const top = crOcDeadTime(d && d.dead_time);
            if (top) return top;
            const views = d && d.views && typeof d.views === 'object' ? d.views : {};
            const k = Object.keys(views).sort().find(m => views[m] && typeof views[m] === 'object' && crOcDeadTime(views[m].dead_time));
            return k ? crOcDeadTime(views[k].dead_time) : null;
        }

        // the nodes a domain was planned for, where the status says it; never below the nodes it has
        function crOcPlanStored(d, nodes) {
            const o = d && d.options && typeof d.options === 'object' ? d.options : {};
            const v = [d && d.plan_nodes, o.plan_nodes].find(x => Number.isInteger(x));
            return Number.isInteger(v) ? Math.min(CR_OC_PLAN_MAX, Math.max(v, nodes)) : nodes;
        }

        // one request: { ok, status, data, error, code, timedOut, away }, error being the server's own
        // sentence. ok needs a JSON object without an error in it: an empty body is never an answer
        async function crOcCall(getAuthHeaders, method, path, body, timeoutMs = CR_OC_SEND_MS) {
            const ctrl = new AbortController();
            const timer = setTimeout(() => ctrl.abort(), timeoutMs);
            try {
                const res = await fetch(`${API_URL}${path}`, {
                    method, credentials: 'include', signal: ctrl.signal,
                    headers: { ...getAuthHeaders(), ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
                    body: body !== undefined ? JSON.stringify(body) : undefined,
                });
                // a body that stalls until the timer aborts it is a timeout, not an answer without JSON
                const data = await res.json().catch(e => { if (e && e.name === 'AbortError') throw e; return null; });
                const said = !!data && typeof data === 'object';
                return {
                    ok: res.ok && said && !data.error, status: res.status, data,
                    error: said && typeof data.error === 'string' ? data.error.trim() : '',
                    code: said && typeof data.code === 'string' ? data.code : '',
                    away: res.status === 503 && said && data.code === 'HA_ACTIVE_UNREACHABLE',
                };
            } catch (e) {
                return { ok: false, status: 0, data: null, error: '', code: '', timedOut: !!(e && e.name === 'AbortError') };
            } finally {
                clearTimeout(timer);
            }
        }

        function crOcWhy(t, r) {
            if (!r) return t('ocfs2NoAnswer');
            if (r.away) return t('ocfs2LeaderAway');
            if (r.code === 'switched_off') return r.error || t('ocfs2SwitchedOffShort');
            if (r.timedOut) return t('ocfs2TimedOut');
            const key = crOcCodeKey(r.code);
            if (key) return r.error ? `${t(key)}: ${r.error}` : t(key);
            return r.error || (r.status ? `HTTP ${r.status}` : t('ocfs2NoAnswer'));
        }

        // what the routes let this account do. The panel stands on the status, which is
        // storage.view: without it the panel shows nothing and asks no node, cluster.admin or not.
        // Every other read and write is cluster.admin; a domain, its nodes, its heartbeat regions
        // and the node scripts take the Admin role, a datastore storage.create, storage.delete or
        // storage.config on top. A standby writes nothing, and nothing writes while the server
        // switch is off, except a fill limit: that is a database value of PegaProx alone.
        // switches is the status' own { enabled, online_grow, online_regions, fast_clone }
        function crOcGate(user, haReadOnly, switches) {
            const sw = switches && typeof switches === 'object' ? switches : {};
            const perms = Array.isArray(user && user.permissions) ? user.permissions : [];
            const role = !!user && user.role === 'admin';
            const has = (p) => role || perms.includes(p);
            const view = has('storage.view');
            const admin = view && has('cluster.admin');
            const on = sw.enabled === true;
            const live = !haReadOnly;
            const write = admin && live && on;
            const config = write && has('storage.config');
            return {
                view, admin, on, live, write, config,
                domain: write && role, scripts: write && role, regions: write && role,
                create: write && has('storage.create'), remove: write && has('storage.delete'),
                // rescan and grow have a switch of their own on top
                grow: config && sw.online_grow === true,
                onlineRegions: on && sw.online_regions === true,
                fill: admin && live && has('storage.config'),
                kernels: role && live,
                bundle: admin && live,
                recover: write && has('vm.migrate') && has('vm.stop') && has('vm.start'),
            };
        }

        // the defaults of the status, each taken only in a shape the forms know
        function crOcDefaults(raw) {
            const d = raw && typeof raw === 'object' ? raw : {};
            const one = (k, ok) => (ok(d[k]) ? d[k] : CR_OC_DEFAULTS[k]);
            const targets = Array.isArray(d.region_targets) && d.region_targets.length > 0
                && d.region_targets.every(n => Number.isInteger(n) && n >= 1 && n <= 32) ? d.region_targets.slice() : CR_OC_DEFAULTS.region_targets;
            return {
                snapshot_mode: one('snapshot_mode', v => v === 'internal' || v === 'volume-chain'),
                preallocation: one('preallocation', v => CR_OC_PREALLOC.includes(v)),
                guest_trim: one('guest_trim', v => typeof v === 'boolean'),
                space_reclaim: one('space_reclaim', v => v === 'daily' || v === 'off'),
                fill_limit: one('fill_limit', v => Number.isInteger(v) && v >= CR_OC_FILL[0] && v <= CR_OC_FILL[1]),
                region_targets: targets,
                region_target: targets.includes(d.region_target) ? d.region_target
                    : targets.includes(CR_OC_DEFAULTS.region_target) ? CR_OC_DEFAULTS.region_target : targets[0],
                aio_autofix: one('aio_autofix', v => typeof v === 'boolean'),
                ha_maintenance: one('ha_maintenance', v => typeof v === 'boolean'),
                dead_time: one('dead_time', v => CR_OC_DEAD_TIMES.includes(v)),
            };
        }

        // --- the plans and the writes ---------------------------------------------------------------

        // the query of GET /plan: a list goes comma separated, every value encoded on its own
        function crOcPlanQuery(op, params) {
            const parts = [`op=${encodeURIComponent(op)}`];
            Object.keys(params || {}).forEach(k => {
                const v = params[k];
                if (v === undefined || v === null) return;
                const text = Array.isArray(v) ? v.map(x => encodeURIComponent(String(x))).join(',') : encodeURIComponent(String(v));
                parts.push(`${encodeURIComponent(k)}=${text}`);
            });
            return `?${parts.join('&')}`;
        }

        // the optional fields of a plan or a write go out only where they say something: left out,
        // the server takes its default for the plan and for the write alike, so the digests match
        function crOcWith(base, extra) {
            const out = { ...base };
            Object.keys(extra).forEach(k => {
                const v = extra[k];
                if (v === undefined || v === null || v === '' || v === false || v === 0 || (Array.isArray(v) && !v.length)) return;
                out[k] = v;
            });
            return out;
        }

        // the datastore part of create, import and a new domain. flag makes a checkbox what the
        // request takes: 0 or 1 in the query of a plan, true or false in a body. The planned nodes
        // always go along: left out, the server would take the nodes of today
        function crOcStoreFields(f, flag, withSlots) {
            const out = { wwid: f.wwid, storeid: f.storeid, snapshot_mode: f.snapshot_mode, guest_trim: flag(f.guest_trim),
                          space_reclaim: f.space_reclaim, plan_nodes: f.plan_nodes };
            if (withSlots) out.slots = f.slots;
            // the word for thin goes along with thin only, so another mode plans the same with or without it
            return crOcWith(out, { preallocation: f.preallocation, array: typeof f.array === 'string' ? f.array.trim() : '',
                                   thin_ack: f.preallocation === 'off' && f.thin_ack === true ? flag(true) : '' });
        }

        // what a new domain does about its kernels. Both always go along, so a plan and its write
        // never differ: unsaid, the server sets up no check after setup and the pin guard on
        const crOcKernelFields = (f, flag) => ({ kernel_check: f.kernel_check === 'later' ? 'later' : 'after',
                                                 kernel_pin_guard: flag(f.kernel_pin_guard !== false) });

        // what a plan is asked for, per op, from the values on screen
        const CR_OC_PARAMS = {
            'domain-create': (f) => crOcWith({
                nodes: f.nodes, name: f.name.trim(), packages: crOcFlag(f.packages), aio_autofix: crOcFlag(f.aio_autofix),
                ha_maintenance: crOcFlag(f.ha_maintenance), ...crOcStoreFields(f, crOcFlag, true), region_target: f.region_target,
                dead_time: f.dead_time, ...crOcKernelFields(f, crOcFlag),
            }, { hb: f.hb.map(h => h.wwid), arrays: f.hb.map(h => h.array.trim()), primary_array: f.primary_array,
                 placement_ack: crOcFlag(f.placement_ack), single_region_ack: crOcFlag(f.single_region_ack) }),
            'domain-delete': () => ({}),
            'datastore-create': (f) => crOcWith({ ...crOcStoreFields(f, crOcFlag, true), region_pref: f.region_pref },
                                                { placement_ack: crOcFlag(f.placement_ack) }),
            'datastore-import': (f) => crOcWith({ ...crOcStoreFields(f, crOcFlag, false), region_pref: f.region_pref },
                                                { placement_ack: crOcFlag(f.placement_ack) }),
            'datastore-delete': (f) => crOcWith({ storeid: f.storeid },
                                                { keep_as_heartbeat: crOcFlag(f.keep_as_heartbeat), placement_ack: crOcFlag(f.placement_ack) }),
            'datastore-mount': (f) => crOcWith({ storeid: f.storeid }, { release: crOcFlag(f.release) }),
            'scripts-update': () => ({}),
            'heartbeat-add': (f) => crOcWith({ wwid: f.wwid }, { array: typeof f.array === 'string' ? f.array.trim() : '',
                                                                placement_ack: crOcFlag(f.placement_ack) }),
            'heartbeat-release': (f) => crOcWith({ wwids: f.wwids }, { placement_ack: crOcFlag(f.placement_ack) }),
            'regions-apply': (f) => crOcWith({}, { region_target: f.region_target, primary_array: f.primary_array,
                                                   placement_ack: crOcFlag(f.placement_ack), adopt: crOcFlag(f.adopt),
                                                   absent_ok: crOcFlag(f.absent_ok), offline: crOcFlag(f.offline) }),
            'node-add': (f) => ({ node: f.node, packages: crOcFlag(f.packages) }),
            'node-remove': (f) => ({ node: f.node }),
            'node-dead': (f) => ({ node: f.node }),
            // the leave runs inside the maintenance of the node; its plan is only read
            'maint-leave': (f) => ({ node: f.node }),
            'maint-rejoin': (f) => ({ node: f.node }),
            'datastore-rescan': (f) => ({ storeid: f.storeid }),
            'datastore-grow': (f) => ({ storeid: f.storeid }),
            'datastore-slots': (f) => ({ storeid: f.storeid, slots: f.slots, stop_guests: crOcFlag(f.stop_guests) }),
            'datastore-fsck': (f) => crOcWith({ storeid: f.storeid, mode: f.mode, remount: crOcFlag(f.remount) }, { node: f.node }),
            'datastore-evacuate': (f) => ({ storeid: f.storeid }),
            // the guests and the node they start on: the route takes both, and nothing else
            'guests-recover': (f) => ({ guests: f.guests, target: f.target }),
            'dead-time': (f) => ({ dead_time: f.dead_time }),
            // the guests come back unless told not to, as the route has it
            'kernel-qualify': (f) => ({ node: f.node, kernel: f.kernel, soak_minutes: f.soak_minutes, return_guests: crOcFlag(f.return_guests !== false) }),
            'vm-guard': () => ({}),
        };

        function crOcPlanParams(op, f) {
            const fn = CR_OC_PARAMS[op];
            return fn ? fn(f || {}) : {};
        }

        // the write a plan is agreed to with, field for field as its route takes it; agreed holds
        // the digest of the plan on screen, the password and what was typed
        const crOcAt = (sid) => `/datastores/${encodeURIComponent(sid)}`;
        const crOcNodeAt = (node) => `/domain/nodes/${encodeURIComponent(node)}`;
        const CR_OC_WRITES = {
            'domain-create': (f, a) => ({ method: 'POST', path: '/domain', body: crOcWith({
                nodes: f.nodes, name: f.name.trim(), packages: !!f.packages, aio_autofix: !!f.aio_autofix,
                ha_maintenance: !!f.ha_maintenance, ...crOcStoreFields(f, crOcBool, true), region_target: f.region_target,
                dead_time: f.dead_time, ...crOcKernelFields(f, crOcBool), digest: a.digest, password: a.password, typed: a.typed,
            }, { hb: f.hb.map(h => ({ wwid: h.wwid, array: h.array.trim() })), primary_array: f.primary_array,
                 placement_ack: !!f.placement_ack, single_region_ack: !!f.single_region_ack }) }),
            'domain-delete': (f, a) => ({ method: 'DELETE', path: '/domain', body: { digest: a.digest, password: a.password } }),
            'datastore-create': (f, a) => ({ method: 'POST', path: '/datastores', body: crOcWith({
                ...crOcStoreFields(f, crOcBool, true), region_pref: f.region_pref, digest: a.digest, password: a.password, typed: a.typed,
            }, { placement_ack: !!f.placement_ack }) }),
            'datastore-import': (f, a) => ({ method: 'POST', path: '/datastores/import', body: crOcWith({
                ...crOcStoreFields(f, crOcBool, false), region_pref: f.region_pref, digest: a.digest, password: a.password,
            }, { placement_ack: !!f.placement_ack }) }),
            'datastore-delete': (f, a) => ({ method: 'DELETE', path: crOcAt(f.storeid), body: crOcWith(
                { digest: a.digest, password: a.password }, { keep_as_heartbeat: !!f.keep_as_heartbeat, placement_ack: !!f.placement_ack }) }),
            // the password goes along only to release a datastore whose last check was not clean
            'datastore-mount': (f, a) => ({ method: 'POST', path: `${crOcAt(f.storeid)}/mount`,
                                            body: f.release ? { digest: a.digest, release: true, password: a.password } : { digest: a.digest } }),
            'scripts-update': (f, a) => ({ method: 'POST', path: '/scripts', body: { digest: a.digest } }),
            'heartbeat-add': (f, a) => ({ method: 'POST', path: '/heartbeat-luns', body: crOcWith(
                { wwid: f.wwid, digest: a.digest, password: a.password, typed: a.typed },
                { array: typeof f.array === 'string' ? f.array.trim() : '', placement_ack: !!f.placement_ack }) }),
            'heartbeat-release': (f, a) => ({ method: 'POST', path: '/heartbeat-luns/release', body: crOcWith(
                { wwids: f.wwids, digest: a.digest, password: a.password }, { placement_ack: !!f.placement_ack }) }),
            'regions-apply': (f, a) => ({ method: 'POST', path: '/regions', body: crOcWith({ digest: a.digest, password: a.password, typed: a.typed }, {
                region_target: f.region_target, primary_array: f.primary_array, placement_ack: !!f.placement_ack,
                adopt: !!f.adopt, absent_ok: !!f.absent_ok, offline: !!f.offline }) }),
            'node-add': (f, a) => ({ method: 'POST', path: '/domain/nodes',
                                     body: { node: f.node, packages: !!f.packages, digest: a.digest, password: a.password } }),
            'node-remove': (f, a) => ({ method: 'DELETE', path: crOcNodeAt(f.node), body: { digest: a.digest, password: a.password } }),
            'node-dead': (f, a) => ({ method: 'POST', path: `${crOcNodeAt(f.node)}/dead`,
                                      body: { digest: a.digest, password: a.password, typed: a.typed } }),
            'maint-rejoin': (f, a) => ({ method: 'POST', path: `${crOcNodeAt(f.node)}/rejoin`, body: { digest: a.digest } }),
            'datastore-rescan': (f, a) => ({ method: 'POST', path: `${crOcAt(f.storeid)}/rescan`, body: { digest: a.digest } }),
            'datastore-grow': (f, a) => ({ method: 'POST', path: `${crOcAt(f.storeid)}/grow`, body: { digest: a.digest, password: a.password } }),
            'datastore-slots': (f, a) => ({ method: 'POST', path: `${crOcAt(f.storeid)}/slots`, body: {
                slots: f.slots, stop_guests: !!f.stop_guests, digest: a.digest, password: a.password, typed: a.typed } }),
            'datastore-fsck': (f, a) => ({ method: 'POST', path: `${crOcAt(f.storeid)}/fsck`, body: crOcWith({
                mode: f.mode, remount: !!f.remount, digest: a.digest, password: a.password, typed: a.typed }, { node: f.node }) }),
            // moving disks formats and removes nothing: the digest alone, as for a rescan
            'datastore-evacuate': (f, a) => ({ method: 'POST', path: `${crOcAt(f.storeid)}/evacuate`, body: { digest: a.digest } }),
            'guests-recover': (f, a) => ({ method: 'POST', path: '/guests-recover',
                                           body: { guests: f.guests, target: f.target, digest: a.digest, password: a.password } }),
            'dead-time': (f, a) => ({ method: 'POST', path: '/domain/dead-time',
                                      body: { dead_time: f.dead_time, digest: a.digest, password: a.password, typed: a.typed } }),
            'kernel-qualify': (f, a) => ({ method: 'POST', path: '/kernel-qualify', body: {
                node: f.node, kernel: f.kernel, soak_minutes: f.soak_minutes, return_guests: f.return_guests !== false,
                digest: a.digest, password: a.password } }),
            'vm-guard': (f, a) => ({ method: 'POST', path: '/vm-guard', body: { digest: a.digest, password: a.password } }),
        };
        // the routes that always want the password again; the plan's confirm.password adds the rest
        const CR_OC_PASSWORD = ['domain-create', 'domain-delete', 'datastore-create', 'datastore-import', 'datastore-delete',
                                'heartbeat-add', 'heartbeat-release', 'regions-apply', 'node-add', 'node-remove', 'node-dead',
                                'datastore-grow', 'datastore-slots', 'datastore-fsck', 'guests-recover', 'dead-time', 'kernel-qualify',
                                'vm-guard'];

        // the LUNs a write formats, in the order their WWIDs are typed: the datastore LUN and the
        // heartbeat LUNs of a new domain, the LUN of a new datastore or heartbeat LUN. null for
        // an op that formats none. A heartbeat LUN taken back is not formatted, but its plan
        // asks for its last characters all the same
        function crOcFormats(op, f) {
            if (op === 'domain-create') return [f.wwid, ...f.hb.map(h => h.wwid)];
            if (op === 'datastore-create' || op === 'heartbeat-add') return [f.wwid];
            return null;
        }

        // the LUNs a repair with the domain down formats: PegaProx picks them, so the plan names
        // them (facts.regions.formats), in the order their WWIDs are typed. null where it formats
        // none and asks nothing; a plan that asks a text without naming its LUNs names none ([])
        function crOcPlanFormats(op, plan) {
            if (op !== 'regions-apply') return null;
            const r = plan && plan.facts && plan.facts.regions && typeof plan.facts.regions === 'object' ? plan.facts.regions : {};
            const luns = Array.isArray(r.formats) ? r.formats : [];
            if (!luns.length && !(crOcTyped(plan) || []).length) return null;
            return luns.every(w => typeof w === 'string' && CR_OC_WWID_RE.test(w)) ? luns : [];
        }

        // the facts of an Add heartbeat LUN plan that takes back a heartbeat LUN the domain had before
        const crOcTakenBack = (facts) => !!facts && typeof facts === 'object' && typeof facts.former_region === 'string' && facts.former_region !== '';

        // what the plan asks to be typed: the server's list and nothing else; null when the
        // answer carries none, which no dialog takes for "nothing to type"
        function crOcTyped(plan) {
            const c = plan && plan.confirm && typeof plan.confirm === 'object' ? plan.confirm : null;
            return c && Array.isArray(c.type_text) ? c.type_text.map(String) : null;
        }

        // what the plan asks to be typed, whether it fits the write on screen, and whether the
        // password goes along. A plan that formats other LUNs than the ones picked here, or none
        // while one is formatted, is not the write this dialog shows. lun: the texts are the last
        // characters of the LUNs in of; otherwise of holds the texts themselves. A new domain with
        // the fast dead time may ask for one text more after its LUNs, the admin's word that the
        // measured path budget holds
        function crOcConfirm(op, f, plan) {
            const c = plan && plan.confirm && typeof plan.confirm === 'object' ? plan.confirm : {};
            const asked = crOcTyped(plan);
            const luns = crOcFormats(op, f) || crOcPlanFormats(op, plan);
            const want = luns ? luns.map(crOcLast8) : null;
            const more = op === 'domain-create' && f.dead_time === 'fast' ? 1 : 0;
            const same = !!asked && (!want || (asked.length >= want.length && asked.length <= want.length + more
                                               && want.every((x, i) => asked[i] === x)));
            return { asked: asked || [], same, lun: !!luns, of: luns || asked || [],
                     password: CR_OC_PASSWORD.includes(op) || c.password === true };
        }

        // Start goes only for a plan of this write without a refusal and with its digest, every text
        // typed as asked and the password where it goes along
        function crOcArmed(op, f, plan, typed, password) {
            if (!plan || plan.op !== op || plan.ok !== true || !CR_OC_DIGEST_RE.test(String(plan.digest || ''))) return false;
            if (crOcList(plan.refusals).length) return false;
            const c = crOcConfirm(op, f, plan);
            if (!c.same || !c.asked.every((x, i) => String((typed || [])[i] || '').trim() === x)) return false;
            return !c.password || (typeof password === 'string' && password !== '');
        }

        // the arrays a plan's regions name at half or more: both of an even split over two arrays
        // (half_on_arrays), else the one (half_on_array), else the primary one picked
        function crOcHalves(r) {
            const o = r && typeof r === 'object' ? r : {};
            const both = (Array.isArray(o.half_on_arrays) ? o.half_on_arrays : []).filter(a => typeof a === 'string' && a !== '');
            if (both.length) return both.slice(0, 2);
            const one = [o.half_on_array, o.primary_array].find(a => typeof a === 'string' && a !== '');
            return one ? [one] : [];
        }

        // the word of a placement verdict: spread, one array, half or more on one array or half on
        // each of two, a single region. arrays: what crOcHalves gives, by the names the UI shows
        function crOcVerdict(t, verdict, arrays) {
            const v = String(verdict || '');
            const names = (Array.isArray(arrays) ? arrays : []).filter(Boolean);
            if (v === 'spread') return t('ocfs2VerdictSpread');
            if (v === 'one_array') return t('ocfs2VerdictOneArray');
            if (v === 'single') return t('ocfs2VerdictSingle');
            if (v.startsWith('half_on') && names.length === 2) return crFill(t('ocfs2VerdictHalfOnBoth'), { a: names[0], b: names[1] });
            if (v.startsWith('half_on')) return crFill(t('ocfs2VerdictHalfOn'), { array: names[0] || v.slice(8) || '?' });
            return null;
        }

        // what the placement acknowledgement accepts: the outage of one array, or of either array of
        // an even split. The box sends a plain yes, the server keeps it for the arrays of its plan
        function crOcAckWord(t, arrays, none) {
            const names = (Array.isArray(arrays) ? arrays : []).filter(Boolean);
            if (names.length === 2) return crFill(t('ocfs2PlacementAckBoth'), { a: names[0], b: names[1] });
            return crFill(t('ocfs2PlacementAck'), { array: names[0] || none || '?' });
        }

        // --- what the status says -----------------------------------------------------------------

        // the job that runs: on a domain, or on the cluster while it has none yet (a domain being
        // set up), which the status names at its top
        function crOcRunningId(body) {
            const b = body && typeof body === 'object' ? body : {};
            return [b.job_id, ...crOcList(b.domains).map(d => d.job_id)].find(id => CR_OC_JOB_RE.test(String(id || ''))) || '';
        }

        // the nodes whose scripts are not the shipped ones: another version, or the look's
        // scripts_outdated (a node that answered with none at all). null alone also stands for a
        // node the look did not read, which is not known to drift
        function crOcDrift(d) {
            const s = d && d.scripts && typeof d.scripts === 'object' ? d.scripts : null;
            if (!s || s.shipped == null) return [];
            const have = s.nodes && typeof s.nodes === 'object' ? s.nodes : {};
            const told = crOcList(d.items).filter(i => i.code === 'scripts_outdated').map(i => String(i.node || ''));
            return Object.keys(have).filter(n => (have[n] != null && have[n] !== s.shipped) || told.includes(n)).sort();
        }

        // the chip text of one node: its version, and where it drifts with the shipped number,
        // that it runs another build of it (the stamp compares the files, not the number)
        function crOcScriptLabel(t, d, n, drift) {
            const s = d && d.scripts && typeof d.scripts === 'object' ? d.scripts : {};
            const v = s.nodes && typeof s.nodes === 'object' ? s.nodes[n] : null;
            if (v == null) return `${n} ${drift.includes(n) ? t('none') : t('ocfs2NotRead')}`;
            return drift.includes(n) && v === s.shipped ? `${n} ${v} (${t('ocfs2ScriptsOtherBuild')})` : `${n} ${v}`;
        }

        // the chip of one node: '1' runs the shipped scripts, '0' drifts, '' is not known
        function crOcScriptState(d, n, drift) {
            if (drift.includes(n)) return '0';
            const s = d && d.scripts && typeof d.scripts === 'object' ? d.scripts : {};
            const v = s.nodes && typeof s.nodes === 'object' ? s.nodes[n] : null;
            return v != null && v === s.shipped ? '1' : '';
        }

        // the one-click fix asks for the io_uring drives of the guests picked. A drive set already
        // only waits for its stop and start, and the server refuses a guest that has none left
        function crOcFixBody(pending, picked) {
            return crOcList(pending).filter(g => picked.includes(Number(g.vmid)) && crOcDrives(g).length > 0)
                .map(g => ({ vmid: Number(g.vmid), drives: crOcDrives(g) }));
        }

        // fixed_recently is one entry per drive, newest first; the panel says it once per guest,
        // each drive with the aio its fix wrote: native, or threads where the cache mode is not a
        // direct one. Anything else is left out rather than guessed
        function crOcFixedByGuest(list) {
            const out = [];
            crOcList(list).forEach(r => {
                const vmid = Number(r.vmid);
                if (!Number.isInteger(vmid)) return;
                let g = out.find(x => x.vmid === vmid);
                if (!g) { g = { vmid, drives: [] }; out.push(g); }
                if (typeof r.drive === 'string' && r.drive && !g.drives.some(x => x.drive === r.drive)) {
                    g.drives.push({ drive: r.drive, mode: r.new === 'native' || r.new === 'threads' ? r.new : '' });
                }
            });
            return out;
        }

        // only the flags changed here go out, and only where they differ from what the last status
        // read stored: sending back a flag as this panel once read it could undo what another
        // admin saved in the meantime
        const CR_OC_DOMAIN_FLAGS = ['aio_autofix', 'ha_maintenance', 'ha_expected', 'pause_on_error'];
        function crOcOptionsBody(edits, stored) {
            const out = {};
            CR_OC_DOMAIN_FLAGS.forEach(k => { if (typeof edits[k] === 'boolean' && edits[k] !== stored[k]) out[k] = edits[k]; });
            return out;
        }

        // the same for the options of a datastore: the fill limit a whole number, the overcommit
        // warning one or null for none, guest TRIM, subclusters and write barriers a flag,
        // allocation and reclamation a word
        const CR_OC_STORE_FIELDS = ['fill_limit', 'preallocation', 'guest_trim', 'space_reclaim', 'subclusters', 'overcommit_warn',
                                    'write_barrier'];
        const CR_OC_STORE_FLAGS = ['guest_trim', 'subclusters', 'write_barrier'];
        function crOcStoreOptionsBody(edits, stored) {
            const out = {};
            CR_OC_STORE_FIELDS.forEach(k => {
                const v = edits[k];
                const ok = k === 'fill_limit' ? Number.isInteger(v) : k === 'overcommit_warn' ? v === null || Number.isInteger(v)
                    : CR_OC_STORE_FLAGS.includes(k) ? typeof v === 'boolean' : typeof v === 'string' && v !== '';
                if (ok && v !== stored[k]) out[k] = v;
            });
            return out;
        }

        // one option of a datastore form changed. A volume chain takes no disk that reserves its size
        // (each snapshot could reserve it again), so picking it drops falloc and full to metadata
        function crOcStoreSet(o, k, v) {
            const out = { ...o, [k]: v };
            if (k === 'snapshot_mode' && v === 'volume-chain' && (out.preallocation === 'falloc' || out.preallocation === 'full')) out.preallocation = 'metadata';
            return out;
        }

        // a datastore as the status tells it: its own fields over what an item module of the look
        // keeps for it in its view (views[module].datastores, by storeid or as a list of { storeid })
        function crOcStore(d, ds) {
            const out = {};
            const views = d && d.views && typeof d.views === 'object' ? d.views : {};
            Object.keys(views).sort().forEach(k => {
                const v = views[k] && typeof views[k] === 'object' ? views[k].datastores : null;
                const e = Array.isArray(v) ? v.find(x => x && x.storeid === ds.storeid) : v && typeof v === 'object' ? v[ds.storeid] : null;
                if (e && typeof e === 'object') Object.assign(out, e);
            });
            return { ...out, ...ds };
        }

        // the options a datastore has stored: the status' options first, then the fields beside them
        function crOcStoredOptions(s) {
            const o = s && s.options && typeof s.options === 'object' ? s.options : {};
            const pick = (k) => (o[k] !== undefined && o[k] !== null ? o[k] : s ? s[k] : undefined);
            const fill = Number.isInteger(pick('fill_limit')) ? pick('fill_limit') : Number.isInteger(s && s.fill_limit_pct) ? s.fill_limit_pct : null;
            return { fill_limit: fill, preallocation: typeof pick('preallocation') === 'string' ? pick('preallocation') : '',
                     guest_trim: pick('guest_trim') === true, space_reclaim: pick('space_reclaim') === 'off' ? 'off' : 'daily',
                     subclusters: pick('subclusters') === true,
                     overcommit_warn: Number.isInteger(pick('overcommit_warn')) ? pick('overcommit_warn') : null,
                     // a status from before the option has none: it is no barriers, not an unknown
                     write_barrier: o.write_barrier === true, barrier_ack: o.barrier_ack === true };
        }

        // LW Dec 2026 - the nodes the last look saw with the datastore mounted with write barriers (on) or
        // without them (the view of ocfs2_datapath, cluster.admin only); none where that view is not there
        function crOcBarrierNodes(s, on) {
            const nodes = s && s.barrier && typeof s.barrier === 'object' && s.barrier.nodes && typeof s.barrier.nodes === 'object'
                ? s.barrier.nodes : {};
            return Object.keys(nodes).filter(n => CR_OC_NODE_RE.test(n) && nodes[n] && nodes[n].barrier === on).sort();
        }

        // the fill level the lock goes by: used plus the local alloc windows held for the nodes
        // (effective_pct), plain df where the status has nothing better. Locked is what the status
        // says, never worked out here
        function crOcFillOf(s) {
            const plain = Number.isFinite(s.size_bytes) && s.size_bytes > 0 && Number.isFinite(s.used_bytes) ? (s.used_bytes * 100) / s.size_bytes : null;
            const eff = Number.isFinite(s.effective_pct) ? s.effective_pct : null;
            return { pct: eff != null ? eff : plain, effective: eff != null, locked: s.locked === true,
                     limit: crOcStoredOptions(s).fill_limit, reserve: Number.isFinite(s.reserve_bytes) ? s.reserve_bytes : null };
        }

        // what the disks on a datastore are promised against its size, as the status look read it
        // last (at most every quarter hour): a figure the status does not know stays null and is
        // never shown as 0. over: past the size; high: past the datastore's overcommit warning
        function crOcProvisionedOf(s) {
            const num = (v) => (Number.isFinite(v) && v >= 0 ? v : null);
            const pct = num(s.provisioned_pct);
            const warn = crOcStoredOptions(s).overcommit_warn;
            return { prov: num(s.provisioned_bytes), alloc: num(s.allocated_bytes), pct,
                     count: Number.isInteger(s.volume_count) && s.volume_count >= 0 ? s.volume_count : null,
                     at: num(s.provisioned_at), stale: s.provisioned_stale === true,
                     why: typeof s.provisioned_why === 'string' ? s.provisioned_why : '',
                     warn, over: pct != null && pct > 100, high: pct != null && warn != null && pct > warn };
        }

        // an unfinished node or region change as the status names it to cluster.admin: what it
        // is, the op that finishes it and, for a node being added, the remove that takes it back.
        // While its job still runs there is nothing to finish
        function crOcPending(d) {
            const p = d && d.pending && typeof d.pending === 'object' ? d.pending : null;
            if (!p || p.job_running === true) return null;
            if (p.kind === 'regions') return { kind: 'regions', node: '', finish: { op: 'regions-apply', form: {} }, back: null };
            const node = typeof p.node === 'string' && CR_OC_NODE_RE.test(p.node) ? p.node : '';
            if (!node || !['add', 'remove', 'dead'].includes(p.kind)) return { kind: String(p.kind || ''), node, finish: null, back: null };
            return { kind: p.kind, node, finish: { op: `node-${p.kind}`, form: p.kind === 'add' ? { node, packages: false } : { node } },
                     back: p.kind === 'add' ? { op: 'node-remove', form: { node } } : null };
        }

        // the nodes the items of a look name with one code, each once
        function crOcNamed(d, code) {
            const out = [];
            crOcList(d && d.items).forEach(i => {
                if (i.code === code && typeof i.node === 'string' && CR_OC_NODE_RE.test(i.node) && !out.includes(i.node)) out.push(i.node);
            });
            return out.sort();
        }

        // the array of a LUN as GET /luns names it: { label, source }, source probe, admin or unknown
        function crOcArrayOf(lun) {
            const a = lun && lun.array && typeof lun.array === 'object' ? lun.array : null;
            return { label: a && typeof a.label === 'string' ? a.label.trim() : '',
                     source: a && ['probe', 'admin'].includes(a.source) ? a.source : 'unknown' };
        }

        // the heartbeat LUNs a new domain starts with: the smallest free LUNs of up to
        // CR_OC_HB_SMALL besides its datastore LUN, each with the array PegaProx detected
        function crOcHbPick(rows, data, n) {
            return crOcList(rows).filter(l => l.eligible === true && l.wwid !== data && Number.isFinite(l.size_bytes) && l.size_bytes <= CR_OC_HB_SMALL)
                .sort((a, b) => a.size_bytes - b.size_bytes || (a.wwid < b.wwid ? -1 : a.wwid > b.wwid ? 1 : 0))
                .slice(0, n).map(l => ({ wwid: l.wwid, array: crOcArrayOf(l).label }));
        }

        // the Proxmox VE storages that are a datastore of a domain PegaProx manages. Their remove
        // unmounts them on every node first, so the storage list offers no plain Delete for them
        function crOcManagedStores(body) {
            const out = [];
            crOcList(body && typeof body === 'object' ? body.domains : null).filter(d => d.managed === true)
                .forEach(d => crOcList(d.datastores).forEach(s => {
                    if (typeof s.storeid === 'string' && s.storeid && !out.includes(s.storeid)) out.push(s.storeid);
                }));
            return out.sort();
        }

        // --- the kernels --------------------------------------------------------------------------

        // a state the UI has a word for; anything else is unknown, never one of the calm ones
        const crOcKernelState = (s) => (typeof s === 'string' && Object.prototype.hasOwnProperty.call(CR_OC_KERNEL_WORD, s) ? s : 'unknown');
        const crOcKernelSource = (s) => (typeof s === 'string' && Object.prototype.hasOwnProperty.call(CR_OC_KERNEL_SOURCE, s)
            ? CR_OC_KERNEL_SOURCE[s] : '');
        // a check of a run in the UI's words; one this panel does not know by its name
        const crOcCheckWord = (t, name) => (Object.prototype.hasOwnProperty.call(CR_OC_KQ_CHECK_WORD, name) ? t(CR_OC_KQ_CHECK_WORD[name]) : String(name));

        // the pins a node boots by: the kernel it is pinned to, the one it boots once at its next
        // reboot, whether PegaProx or an administrator pinned it, and why. Neither is no pin
        function crOcPin(v) {
            const p = v && typeof v === 'object' && !Array.isArray(v) ? v : null;
            const str = (x) => (typeof x === 'string' ? x.trim() : '');
            if (!p || (!str(p.kernel) && !str(p.next_boot_kernel))) return null;
            return { kernel: str(p.kernel), once: str(p.next_boot_kernel), by: p.by === 'pegaprox' || p.by === 'admin' ? p.by : '',
                     reason: str(p.reason) };
        }

        // the kernels of one node, each with its state and source. The status calls the next one
        // next_boot, the watch's view next; a node whose next boot is not known has none
        function crOcKernelOf(v) {
            const e = v && typeof v === 'object' && !Array.isArray(v) ? v : {};
            const str = (x) => (typeof x === 'string' ? x : '');
            const next = str(e.next_boot) || str(e.next);
            return { running: str(e.running), state: crOcKernelState(e.running_state), source: str(e.running_source),
                     next, nextState: next ? crOcKernelState(e.next_state) : 'unknown', nextSource: str(e.next_source),
                     pin: crOcPin(e.pin), note: str(e.note) };
        }

        // the pins of a node as one line. An administrator's pin is theirs, PegaProx never changes
        // it; one PegaProx set says why (a check failed, or the pin guard holds the node while its
        // next boot is not checked), by its code in the UI's words or in the server's sentence
        function crOcPinLine(t, pin) {
            if (!pin) return '';
            const out = [];
            if (pin.kernel) {
                const code = Object.prototype.hasOwnProperty.call(CR_OC_PIN_WHY, pin.reason) ? CR_OC_PIN_WHY[pin.reason] : '';
                const head = crFill(t(pin.by === 'admin' ? 'ocfs2KqPinAdmin' : code || (pin.by === 'pegaprox' ? 'ocfs2KqPinOurs' : 'ocfs2KqPinned')),
                                    { kernel: pin.kernel });
                out.push(pin.by === 'pegaprox' && pin.reason && !code ? `${head}: ${pin.reason}` : head);
            }
            if (pin.once) out.push(crFill(t('ocfs2KqPinOnce'), { kernel: pin.once }));
            return out.join('; ');
        }

        // { node: kernels } as rows by node name. A node the look could not read (null) is a row
        // too, with nothing known of it
        function crOcKernelRows(map) {
            const m = map && typeof map === 'object' && !Array.isArray(map) ? map : {};
            return Object.keys(m).filter(n => CR_OC_NODE_RE.test(n) && (m[n] === null || (typeof m[n] === 'object' && !Array.isArray(m[n]))))
                .sort().map(n => ({ node: n, ...crOcKernelOf(m[n]) }));
        }

        // a new domain on a kernel nobody checked OCFS2 with here. A plan without kernels said
        // nothing about them, which is no check either
        const crOcUnchecked = (rows) => !rows.length || rows.some(r => r.state !== 'tested');

        // the node a check right after setup takes, or the code of why there is none
        function crOcCheckNode(facts) {
            const f = facts && typeof facts === 'object' ? facts : {};
            const node = typeof f.kernel_check_node === 'string' && CR_OC_NODE_RE.test(f.kernel_check_node) ? f.kernel_check_node : '';
            return { node, why: !node && typeof f.kernel_check_reason === 'string' ? f.kernel_check_reason.trim() : '' };
        }

        // why there is none in the UI's words; a code it does not know as the server named it
        const crOcCheckWhy = (t, why) => (Object.prototype.hasOwnProperty.call(CR_OC_CHECK_WHY, why) ? t(CR_OC_CHECK_WHY[why]) : why);

        // minutes for a check: a whole number from CR_OC_SOAK[0] to CR_OC_SOAK[1], else null
        function crOcSoakOf(v) {
            const text = typeof v === 'number' ? String(v) : typeof v === 'string' ? v.trim() : '';
            const n = /^[0-9]{1,4}$/.test(text) ? parseInt(text, 10) : NaN;
            return n >= CR_OC_SOAK[0] && n <= CR_OC_SOAK[1] ? n : null;
        }

        // what a kernel-qualify job says of its run: the checks in the order they go (ok true,
        // false, or null for not run), how it ended, the pin a failure left behind and when the
        // soak ends (epoch seconds). A job without it is none
        function crOcKq(job) {
            const k = job && job.kq && typeof job.kq === 'object' && !Array.isArray(job.kq) ? job.kq : null;
            if (!k) return null;
            const str = (x) => (typeof x === 'string' ? x : '');
            const at = (n) => { const i = CR_OC_KQ_CHECKS.indexOf(n); return i < 0 ? CR_OC_KQ_CHECKS.length : i; };
            const checks = crOcList(k.checks).filter(c => typeof c.name === 'string' && c.name)
                .map(c => ({ name: c.name, ok: c.ok === true ? true : c.ok === false ? false : null, detail: str(c.detail) }))
                .sort((a, b) => at(a.name) - at(b.name));
            const p = k.pinned && typeof k.pinned === 'object' && typeof k.pinned.kernel === 'string' && k.pinned.kernel ? k.pinned : null;
            return { node: str(k.node), kernel: str(k.kernel), variant: k.variant === 'running' ? 'running' : 'candidate', step: str(k.step),
                     soakUntil: Number.isFinite(k.soak_until) && k.soak_until > 0 ? k.soak_until : null, checks,
                     result: k.result === 'tested' || k.result === 'bad' ? k.result : null,
                     pinned: p ? { kernel: p.kernel, reason: str(p.reason).trim() } : null };
        }

        // seconds as h:mm:ss, m:ss below an hour
        function crOcLeft(s) {
            const n = Number.isFinite(s) ? Math.max(0, Math.floor(s)) : 0;
            const two = (v) => String(v).padStart(2, '0');
            const h = Math.floor(n / 3600), m = Math.floor((n % 3600) / 60);
            return h ? `${h}:${two(m)}:${two(n % 60)}` : `${m}:${two(n % 60)}`;
        }

        // the heartbeat from the look: the worst heartbeat item; not known while a node or the look
        // could not be read, which never reads as fine
        function crOcHeartbeat(d) {
            // the kernel's own heartbeat lines (kmsg_hb_*) are heartbeat findings as well
            const hb = crOcList(d.items).filter(i => /^(heartbeat_|kmsg_hb_|o2cb_not_running$)/.test(String(i.code || '')));
            if (hb.some(i => i.severity === 'critical')) return 'critical';
            if (hb.some(i => i.severity === 'warning')) return 'warning';
            const nodes = d.nodes && typeof d.nodes === 'object' ? Object.values(d.nodes) : [];
            if (d.state === 'unknown' || d.state === 'pending' || d.stale || !nodes.length || nodes.some(n => !n || !n.readable)) return 'unknown';
            return 'ok';
        }

        // where a datastore is mounted, per node of its domain: true, false, or null where the
        // status does not say (no look yet). mounted_on names the nodes read with it mounted; a
        // node the look could not read, or whose mounts it did not read (mounts_unread), is
        // missing from it as well, which is no "not mounted"
        function crOcMounts(d, ds) {
            const on = Array.isArray(ds.mounted_on) ? ds.mounted_on : null;
            const unread = Array.isArray(ds.mounts_unread) ? ds.mounts_unread : [];
            const nodes = d.nodes && typeof d.nodes === 'object' ? d.nodes : {};
            return Object.keys(nodes).sort(crCompare).map(n => {
                const read = !!nodes[n] && nodes[n].readable === true && !unread.includes(n);
                return { node: n, on: !on ? null : on.includes(n) ? true : read ? false : null };
            });
        }

        // --- the view: what the tiles, the tabs and the attention line say ---------------------------

        // the kind of a running job as a phrase for "A job runs on this cluster: {kind}."; a kind
        // without a word reads as the server names it
        const CR_OC_JOB_KIND = {
            'domain-create': 'ocfs2KindDomainCreate', 'domain-delete': 'ocfs2KindDomainDelete',
            'datastore-create': 'ocfs2KindDatastoreCreate', 'datastore-import': 'ocfs2KindDatastoreImport',
            'datastore-delete': 'ocfs2KindDatastoreDelete', 'datastore-mount': 'ocfs2KindDatastoreMount',
            'datastore-rescan': 'ocfs2KindDatastoreRescan', 'datastore-grow': 'ocfs2KindDatastoreGrow',
            'datastore-evacuate': 'ocfs2KindDatastoreEvacuate', 'datastore-fsck': 'ocfs2KindDatastoreFsck',
            'datastore-slots': 'ocfs2KindDatastoreSlots', 'datastore-options': 'ocfs2KindDatastoreOptions',
            'domain-options': 'ocfs2KindDomainOptions', 'scripts-update': 'ocfs2KindScriptsUpdate',
            'heartbeat-add': 'ocfs2KindHeartbeatAdd', 'heartbeat-release': 'ocfs2KindHeartbeatRelease',
            'regions-apply': 'ocfs2KindRegionsApply', 'node-add': 'ocfs2KindNodeAdd', 'node-remove': 'ocfs2KindNodeRemove',
            'node-dead': 'ocfs2KindNodeDead', 'maint-leave': 'ocfs2KindMaintLeave', 'maint-rejoin': 'ocfs2KindMaintRejoin',
            'maint-packages': 'ocfs2KindMaintPackages', 'dead-time': 'ocfs2KindDeadTime', 'guests-recover': 'ocfs2KindGuestsRecover',
            'kernel-qualify': 'ocfs2KindKernelQualify', 'kernel-guard': 'ocfs2KindKernelGuard', 'aio-fix': 'ocfs2KindAioFix',
            'guest-timeouts': 'ocfs2KindGuestTimeouts', 'vm-guard': 'ocfs2KindVmGuard',
        };
        const crOcKindWord = (t, kind) => (Object.prototype.hasOwnProperty.call(CR_OC_JOB_KIND, kind) ? t(CR_OC_JOB_KIND[kind]) : String(kind || ''));

        // the topic of a finding, by how its code starts
        const CR_OC_TOPIC = [
            [/^(heartbeat_|hb_|region|o2cb|failed_bit)/, 'ocfs2TopicHeartbeat'],
            [/^(kernel|kq_|guard)/, 'ocfs2TopicKernel'],
            [/^(paths_|san_|multipath|mtu|o2net|iscsi|net)/, 'ocfs2TopicNetwork'],
            [/^(datastore_|preallocation|images_|snapshot|space_reclaim|fill|slots|fsck|lun_|journal|localalloc)/, 'ocfs2TopicDatastores'],
            [/^(guest|aio|ha_|disk_|vm_)/, 'ocfs2TopicGuests'],
            [/^(node_|pve|cluster_|domain_|maint|scripts|packages)/, 'ocfs2TopicNodes'],
        ];
        function crOcTopic(code) {
            const c = typeof code === 'string' ? code : '';
            const hit = CR_OC_TOPIC.find(x => x[0].test(c));
            return hit ? hit[1] : 'ocfs2TopicOther';
        }

        // the findings of a look, one row per severity, code and datastore with the nodes that
        // reported it; an item without a code stays alone. What the look could not read comes last
        const CR_OC_ATTENTION = ['refusal', 'critical', 'warning'];
        function crOcHealthRows(d) {
            const rows = [];
            const by = {};
            crOcList(d && d.items).forEach((i, n) => {
                const code = typeof i.code === 'string' ? i.code : '';
                const sev = Object.prototype.hasOwnProperty.call(CR_OC_SEV_RANK, i.severity) ? i.severity : 'info';
                const storage = typeof i.storage === 'string' ? i.storage : '';
                const key = code ? `${sev}|${code}|${storage}` : `item-${n}`;
                let r = by[key];
                if (!r) {
                    r = by[key] = { key, code, sev, storage, nodes: [], msgs: [], head: crOcCodeKey(code), topic: crOcTopic(code) };
                    rows.push(r);
                }
                const node = typeof i.node === 'string' ? i.node : '';
                if (node && !r.nodes.includes(node)) r.nodes.push(node);
                r.msgs.push({ node, text: String(i.message || code || '') });
            });
            crOcList(d && d.unknown).forEach((u, n) => {
                const node = typeof u.node === 'string' ? u.node : '';
                rows.push({ key: `unread-${n}`, code: 'unread', sev: 'unread', storage: '', nodes: node ? [node] : [],
                            msgs: [{ node: '', text: [u.what, u.node, u.why].filter(Boolean).join(' · ') }], head: '', topic: 'ocfs2TopicOther' });
            });
            const rank = (r) => (r.sev === 'unread' ? 4 : CR_OC_SEV_RANK[r.sev]);
            rows.forEach(r => r.nodes.sort());
            return rows.sort((a, b) => rank(a) - rank(b) || (a.topic < b.topic ? -1 : a.topic > b.topic ? 1 : 0)
                                       || (a.head || a.code).localeCompare(b.head || b.code));
        }

        // the state a domain shows in its header and the switch: the look's own, raised to what its
        // findings say. A look that found nothing to rate (unknown, pending) keeps its word
        const CR_OC_STATE_RANK = { ok: 0, warning: 1, critical: 2 };
        function crOcWorstState(d) {
            const st = d && Object.prototype.hasOwnProperty.call(CR_OC_STATE, d.state) ? d.state : 'unknown';
            if (!Object.prototype.hasOwnProperty.call(CR_OC_STATE_RANK, st)) return st;
            const att = crOcHealthRows(d).filter(r => CR_OC_ATTENTION.includes(r.sev));
            const found = att.some(r => r.sev !== 'warning') ? 'critical' : att.length ? 'warning' : 'ok';
            return CR_OC_STATE_RANK[found] > CR_OC_STATE_RANK[st] ? found : st;
        }

        // the figures of the six tiles. A figure the status does not carry stays null, never 0;
        // the parts of cr_ocfs2_ops.js add theirs where that file is in the bundle
        function crOcSummary(d, rows) {
            const num = (v) => (Number.isFinite(v) ? v : null);
            const items = crOcList(d && d.items);
            const stores = crOcList(d && d.datastores).filter(s => s.storeid).map(s => crOcStore(d, s));
            const sized = stores.filter(s => num(s.size_bytes) !== null && s.size_bytes > 0 && num(s.used_bytes) !== null);
            const size = sized.length && sized.length === stores.length ? sized.reduce((x, s) => x + s.size_bytes, 0) : null;
            const used = size !== null ? sized.reduce((x, s) => x + s.used_bytes, 0) : null;
            const look = [];
            let bad = false;
            let warn = false;
            stores.forEach(s => {
                const off = !!s.offline && typeof s.offline === 'object';
                const missing = crOcMounts(d, s).some(m => m.on === false);
                if (s.locked === true || off) bad = true;
                if (missing || crOcProvisionedOf(s).high || items.some(i => i.storage === s.storeid
                    && (i.code === 'preallocation_exposes_writes' || i.code === 'images_growing'))) warn = true;
                if (s.locked === true || off || missing) look.push(s.storeid);
            });
            const members = typeof crOcsMembers === 'function' ? crOcsMembers(d)
                : Object.keys((d && d.nodes) || {}).map(n => ({ node: n, readable: !!d.nodes[n] && d.nodes[n].readable === true }));
            const hb = typeof crOcsHeartbeat === 'function' ? crOcsHeartbeat(d) : null;
            const worst = hb ? hb.reduce((w, n) => (n.worst !== null && (w === null || n.worst > w) ? n.worst : w), null) : null;
            const dead = crOcDeadTimeOf(d);
            const deadMs = hb ? hb.map(n => n.deadMs).find(x => x !== null) : null;
            const regions = typeof crOcsRegions === 'function' ? crOcsRegions(d) : null;
            const kn = typeof crOcsKernelNodes === 'function' ? crOcsKernelNodes(d) : null;
            const attention = (rows || []).filter(r => CR_OC_ATTENTION.includes(r.sev));
            return {
                stores: { n: stores.length, size, used, pct: size ? (used * 100) / size : null, look, tone: bad ? 'error' : warn ? 'warning' : '' },
                nodes: { read: members.filter(m => m.readable).length, all: members.length,
                         unread: members.filter(m => !m.readable).map(m => m.node).sort(), out: crOcNamed(d, 'maint_node_out') },
                heartbeat: { state: crOcHeartbeat(d), worst,
                             seconds: dead && dead.seconds != null ? dead.seconds : deadMs ? Math.round(deadMs / 1000) : null },
                regions: regions ? { count: regions.count, max: regions.max, arrays: regions.arrays.length, tolerance: regions.tolerance,
                                     verdict: regions.verdict } : null,
                kernels: kn ? { tested: kn.nodes.filter(r => r.state === 'tested').length, all: kn.nodes.length, unchecked: crOcUnchecked(kn.nodes) } : null,
                health: { attention: attention.length, notes: (rows || []).filter(r => r.sev === 'info').length,
                          unread: (rows || []).filter(r => r.sev === 'unread').length,
                          worst: attention.some(r => r.sev !== 'warning') ? 'error' : attention.length ? 'warning' : '' },
            };
        }

        // the tabs a domain shows: Datastores, Nodes, Heartbeat and Health always, the others when
        // their section has something to show or to offer. o: { full, mine, gate, can }
        // what the status look says of the VM start guard (core/ocfs2_vmguard.py): its lists for a
        // cluster.admin, their counts for anybody else; null where the look has none
        function crOcVmGuardOf(d) {
            const views = d && d.views && typeof d.views === 'object' ? d.views : {};
            const v = views.ocfs2_vmguard;
            if (!v || typeof v !== 'object') return null;
            const n = (x) => (Array.isArray(x) ? x.length : Number.isInteger(x) && x >= 0 ? x : 0);
            return { on: v.switch === true ? true : v.switch === false ? false : null, guarded: n(v.guarded),
                     unguarded: n(v.unguarded), running: n(v.running_unguarded), own: n(v.own), twice: n(v.twice),
                     moved: n(v.on_datastore) };
        }

        function crOcTabList(d, o) {
            const can = (o && o.can) || {};
            const gate = (o && o.gate) || {};
            const full = !!(o && o.full);
            const mine = !!(o && o.mine);
            const aio = d && d.aio && typeof d.aio === 'object' ? d.aio : null;
            const hints = typeof crOcsHints === 'function' ? crOcsHints(d) : [];
            const kernels = (typeof crOcsKernelNodes === 'function' && !!crOcsKernelNodes(d)) || (can.kernels === true && full && d.managed === true)
                || typeof (d && d.kernel_pin_guard) === 'boolean';
            const guests = (aio && (crOcList(aio.pending).length > 0 || crOcFixedByGuest(aio.fixed_recently).length > 0)) || hints.length > 0
                || (mine && can.timeouts === true) || (mine && !!crOcVmGuardOf(d));
            const settings = mine && ((!!d.options && typeof d.options === 'object')
                || (gate.domain === true && !crOcList(d.datastores).filter(s => s.storeid).length));
            return ['oc-datastores', 'oc-nodes', 'oc-heartbeat', kernels && 'oc-kernels', guests && 'oc-guests', 'oc-health',
                    settings && 'oc-settings'].filter(Boolean);
        }

        // --- the dialogs: their width, the line of a choice, and why a LUN cannot be picked ---------------

        // a choice card says its word and one line; the whole hint is its title and sits in the fold
        // under its group
        const CR_OC_LINE = {
            ocfs2SnapInternalHint: 'ocfs2SnapInternalLine', ocfs2SnapChainHint: 'ocfs2SnapChainLine',
            ocfs2PreallocOffHint: 'ocfs2PreallocOffLine', ocfs2PreallocFallocHint: 'ocfs2PreallocFallocLine',
            ocfs2PreallocFullHint: 'ocfs2PreallocFullLine', ocfs2PreallocMetadataHint: 'ocfs2PreallocMetadataLine',
            ocfs2PreallocKeepHint: 'ocfs2PreallocKeepLine', ocfs2DeadStandardHint: 'ocfs2DeadStandardLine', ocfs2DeadFastHint: 'ocfs2DeadFastLine',
        };
        const crOcLine = (hint) => (Object.prototype.hasOwnProperty.call(CR_OC_LINE, hint) ? CR_OC_LINE[hint] : hint);

        // the ops whose dialogs hold tables (LUNs, nodes, guests, regions) get the wide dialog
        const CR_OC_WIDE = ['domain-create', 'datastore-create', 'datastore-import', 'datastore-delete', 'heartbeat-add', 'heartbeat-release',
                            'regions-apply', 'node-add', 'guests-recover'];

        // a refusal of a LUN in a few words, for its one line in the picker; the headline and the
        // message stay one click away
        const CR_OC_LUN_WHY = {
            lun_is_region: 'ocfs2LunWhyIsRegion', lun_mounted: 'ocfs2LunWhyMounted', lun_used_elsewhere: 'ocfs2LunWhyUsedElsewhere',
            lun_in_domain: 'ocfs2LunWhyInDomain', lun_has_signature: 'ocfs2LunWhySignature', lun_has_ocfs2: 'ocfs2LunWhyHasOcfs2',
            lun_has_partition_table: 'ocfs2LunWhyPartitions', lun_is_lvm_pv: 'ocfs2LunWhyLvm', lun_has_holders: 'ocfs2LunWhyHolders',
            lun_in_storage_cfg: 'ocfs2LunWhyStorageCfg', lun_target_in_pve_iscsi: 'ocfs2LunWhyPveIscsi', lun_single_path: 'ocfs2LunWhySinglePath',
            lun_no_active_path: 'ocfs2LunWhyNoPath', lun_missing: 'ocfs2LunWhyMissing', lun_missing_on_node: 'ocfs2LunWhyMissingOn',
            lun_too_small: 'ocfs2LunWhyTooSmall', lun_size_differs: 'ocfs2LunWhySizeDiffers', lun_size_unknown: 'ocfs2LunWhySizeUnknown',
            lun_identity_differs: 'ocfs2LunWhyIdentity', lun_unreadable: 'ocfs2LunWhyUnreadable', lun_twice: 'ocfs2LunWhyTwice',
            lun_other_cluster_unreadable: 'ocfs2LunWhyOtherCluster',
        };
        const crOcLunWhy = (code) => (Object.prototype.hasOwnProperty.call(CR_OC_LUN_WHY, code) ? CR_OC_LUN_WHY[code] : '');

        // the refusals of one LUN, one per code, worst first: the nodes that gave it and the message
        // of the first one ({ code, severity, node: 'pve1, pve2', message, all })
        function crOcLunRefusals(list) {
            const rank = (i) => (Object.prototype.hasOwnProperty.call(CR_OC_SEV_RANK, i.severity) ? CR_OC_SEV_RANK[i.severity] : 9);
            const out = [];
            crOcList(list).forEach(i => {
                const code = typeof i.code === 'string' ? i.code : '';
                const node = typeof i.node === 'string' ? i.node : '';
                const text = String(i.message || code || '');
                const hit = code && out.find(x => x.code === code);
                if (!hit) {
                    out.push({ code, severity: i.severity, nodes: node ? [node] : [], message: text, all: [text] });
                    return;
                }
                if (node && !hit.nodes.includes(node)) hit.nodes.push(node);
                if (!hit.all.includes(text)) hit.all.push(text);
                if (rank(i) < rank(hit)) hit.severity = i.severity;
            });
            return out.map(x => ({ code: x.code, severity: x.severity, node: x.nodes.join(', '), message: x.message, all: x.all }))
                .sort((a, b) => rank(a) - rank(b));
        }

        // --- the parts ----------------------------------------------------------------------------

        // the sections and dialogs of cr_ocfs2_ops.js, looked up where they render: a bundle built
        // without that file shows the panel without them instead of failing on the first domain
        function crOcPart(name) {
            const parts = {
                CrOcRegions: typeof CrOcRegions === 'function' && CrOcRegions,
                CrOcNodes: typeof CrOcNodes === 'function' && CrOcNodes,
                CrOcHeartbeat: typeof CrOcHeartbeat === 'function' && CrOcHeartbeat,
                CrOcNetwork: typeof CrOcNetwork === 'function' && CrOcNetwork,
                CrOcKernels: typeof CrOcKernels === 'function' && CrOcKernels,
                CrOcHints: typeof CrOcHints === 'function' && CrOcHints,
                CrOcLockCell: typeof CrOcLockCell === 'function' && CrOcLockCell,
                CrOcNodeAddDialog: typeof CrOcNodeAddDialog === 'function' && CrOcNodeAddDialog,
                CrOcHbAddDialog: typeof CrOcHbAddDialog === 'function' && CrOcHbAddDialog,
                CrOcBundleDialog: typeof CrOcBundleDialog === 'function' && CrOcBundleDialog,
                CrOcRescanDialog: typeof CrOcRescanDialog === 'function' && CrOcRescanDialog,
                CrOcGrowDialog: typeof CrOcGrowDialog === 'function' && CrOcGrowDialog,
                CrOcSlotsDialog: typeof CrOcSlotsDialog === 'function' && CrOcSlotsDialog,
                CrOcFsckDialog: typeof CrOcFsckDialog === 'function' && CrOcFsckDialog,
                CrOcLocksDialog: typeof CrOcLocksDialog === 'function' && CrOcLocksDialog,
                CrOcVolumesDialog: typeof CrOcVolumesDialog === 'function' && CrOcVolumesDialog,
                CrOcGuestTimeouts: typeof CrOcGuestTimeouts === 'function' && CrOcGuestTimeouts,
                CrOcKqRun: typeof CrOcKqRun === 'function' && CrOcKqRun,
            };
            return parts[name] || null;
        }

        // what the choices of a group mean, in full: one fold under the group. rows: [[word, hint]];
        // summary: the line of the fold, "What these mean" by default
        function CrOcMeans({ rows, summary }) {
            const { t } = useTranslation();
            return (
                <details className="cr-nc-fold">
                    <summary>{summary || t('ocfs2WhatTheseMean')}</summary>
                    <dl className="cr-oc-means">
                        {rows.map(([w, h]) => (
                            <React.Fragment key={w}>
                                <dt>{t(w)}</dt>
                                <dd>{t(h)}</dd>
                            </React.Fragment>
                        ))}
                    </dl>
                </details>
            );
        }

        // items of a plan or of a look, the worst first
        function CrOcItems({ id, items, empty }) {
            const { t } = useTranslation();
            const rank = (i) => (i.severity in CR_OC_SEV_RANK ? CR_OC_SEV_RANK[i.severity] : 9);
            const list = crOcList(items).slice().sort((a, b) => rank(a) - rank(b));
            if (!list.length) return empty ? <p className="cr-muted" data-cr-oc-items-empty={id}>{empty}</p> : null;
            // one callout per tone: what refuses or is critical, the warnings, the notes
            const tone = (i) => (i.severity === 'refusal' || i.severity === 'critical' ? 'error' : i.severity === 'warning' ? 'warning' : 'info');
            const groups = ['error', 'warning', 'info'].map(k => [k, list.filter(i => tone(i) === k)]).filter(([, g]) => g.length > 0);
            return (
                <div className="cr-oc-stack" data-cr-oc-items={id}>
                    {groups.map(([k, g]) => (
                        <CrNcState key={k} id={`oc-items-${id}-${k}`} kind={k}>
                            <ul className="cr-oc-items">
                                {g.map((i, n) => (
                                    <li key={`${i.code}-${n}`} data-cr-oc-item={i.code || ''} data-cr-oc-sev={i.severity || ''}>
                                        {i.node && <span className="cr-mono">{String(i.node)}</span>}
                                        {crOcCodeKey(i.code) && <span className="cr-strong" data-cr-oc-item-head="">{t(crOcCodeKey(i.code))}</span>}
                                        {/* nodes that gave one code with other words: each of them, not only the first */}
                                        {Array.isArray(i.all) && i.all.length > 1
                                            ? <span>{i.all.map((m, x) => <React.Fragment key={x}>{x > 0 && <br />}<span data-cr-oc-item-msg="">{String(m)}</span></React.Fragment>)}</span>
                                            : <span>{String(i.message || i.code || '')}</span>}
                                    </li>
                                ))}
                            </ul>
                        </CrNcState>
                    ))}
                </div>
            );
        }

        // the numbers a plan worked out. The plan of a domain or of a new datastore works its own
        // rows out, so a gap there says "not reported"; the other ops show what they report
        function CrOcFacts({ op, facts }) {
            const { t } = useTranslation();
            const f = facts && typeof facts === 'object' ? facts : {};
            const num = (v) => (Number.isFinite(v) ? v : null);
            const bytes = (v) => (Number.isFinite(v) ? crBytes(v) : null);
            const secs = (v) => (Number.isFinite(v) ? crFill(t('ocfs2Seconds'), { n: v }) : null);
            const pairs = (o) => (o && typeof o === 'object' && !Array.isArray(o)
                ? Object.keys(o).sort(crCompare).map(k => `${k} ${o[k] && typeof o[k] === 'object' ? o[k].free : o[k]}`).join(', ') || null : null);
            const words = (v) => (Array.isArray(v) ? v.filter(x => typeof x === 'string' || Number.isFinite(x)).join(', ') || null
                : typeof v === 'string' && v ? v : null);
            const yes = (v) => (v === true ? t('yes') : v === false ? t('no') : null);
            const store = (s, opt) => {
                const la = num(s.localalloc_mb);
                return [
                    { k: 'size', label: t('size'), value: bytes(s.size_bytes) },
                    { k: 'min', label: t('ocfs2MinSize'), value: bytes(s.min_size_bytes) },
                    { k: 'plan', label: t('ocfs2PlanNodes'), value: num(s.plan_nodes), opt: true },
                    { k: 'slots', label: t('ocfs2Slots'), value: num(s.slots) },
                    { k: 'journal', label: t('ocfs2Journals'), value: bytes(s.journal_bytes) },
                    { k: 'localalloc', label: t('ocfs2LocalAlloc'), wide: true, value: la == null ? null
                        : crFill(t('ocfs2LocalAllocValue'), { mb: la, cost: bytes(s.localalloc_cost_bytes) || '?' }) },
                    { k: 'snapshots', label: t('ocfs2Snapshots'), value: s.snapshot_mode === 'volume-chain' ? t('ocfs2SnapChainShort')
                        : s.snapshot_mode === 'internal' ? t('ocfs2SnapInternalShort') : null },
                    { k: 'prealloc', label: t('ocfs2Prealloc'), opt: true,
                      value: s.preallocation && CR_OC_PREALLOC_WORD[s.preallocation] ? t(CR_OC_PREALLOC_WORD[s.preallocation][0]) : null },
                    { k: 'trim', label: t('ocfs2GuestTrimShort'), value: yes(s.guest_trim), opt: true },
                    { k: 'reclaim', label: t('ocfs2ReclaimShort'), value: s.space_reclaim === 'daily' ? t('yes') : s.space_reclaim === 'off' ? t('no') : null, opt: true },
                ].map(r => (opt ? { ...r, opt: true } : r));
            };
            const node = [
                { k: 'number', label: t('ocfs2NodeNumber'), value: num(f.number) },
                { k: 'ip', label: t('ocfs2NodeAddress'), value: words(f.address), mono: true },
                { k: 'after', label: t('ocfs2NodesAfter'), value: words(f.nodes_after), wide: true },
            ];
            let rows = [];
            if (op === 'domain-create') {
                // the dead time the plan picked; the flat numbers beside it go first where both are there
                const dt = crOcDeadTime(f.dead_time);
                const first = (a, b) => (a != null ? a : b);
                rows = [
                    { k: 'cluster', label: t('ocfs2ClusterName'), value: f.cluster_name, mono: true },
                    { k: 'deadmode', label: t('ocfs2DeadTimeMode'), value: dt ? t(CR_OC_DEAD_WORD[dt.mode][0]) : null, opt: true },
                    { k: 'threshold', label: t('ocfs2Threshold'), value: first(num(f.threshold), dt && dt.threshold) },
                    { k: 'dead', label: t('ocfs2DeadTime'), value: secs(first(num(f.dead_time_s), dt && dt.seconds)) },
                    { k: 'budget', label: t('ocfs2PathBudget'), value: secs(first(num(f.budget_s), dt && dt.budget)) },
                    { k: 'fast', label: t('ocfs2DeadFastShort'), wide: true, opt: true, value: dt && dt.fast !== null ? crOcFastLine(t, dt) : null },
                    { k: 'numbers', label: t('ocfs2NodeNumbers'), value: pairs(f.numbers), wide: true },
                    { k: 'placement', label: t('ocfs2Placement'), value: pairs(f.placement), wide: true, opt: true },
                    // the first datastore: its facts beside the domain's, or of their own
                    ...store(f.datastore && typeof f.datastore === 'object' ? { plan_nodes: f.plan_nodes, ...f.datastore } : f, true),
                    { k: 'kqnode', label: t('ocfs2KqAfterNode'), value: crOcCheckNode(f).node || null, mono: true, opt: true },
                ];
            } else if (op === 'datastore-create' || op === 'datastore-import') {
                rows = store(f, op === 'datastore-import');
            } else if (op === 'node-add') {
                rows = [...node, { k: 'initiator', label: t('ocfs2Initiator'), value: words(f.initiator), mono: true, wide: true },
                        { k: 'fc', label: t('ocfs2FcPorts'), value: words(f.fc_ports), mono: true, wide: true },
                        { k: 'slots', label: t('ocfs2FreeSlots'), value: pairs(f.free_slots || f.slots), wide: true },
                        { k: 'budget', label: t('ocfs2PathBudget'), value: secs(f.budget_s) },
                        { k: 'threshold', label: t('ocfs2Threshold'), value: num(f.threshold) }];
            } else if (op === 'node-remove' || op === 'node-dead') {
                rows = [...node, { k: 'mounted', label: t('ocfs2FactMounted'), value: words(f.mounted), wide: true },
                        { k: 'storages', label: t('ocfs2FactStorages'), value: words(f.storages), wide: true }];
            } else if (op === 'datastore-rescan' || op === 'datastore-grow') {
                const per = f.nodes && typeof f.nodes === 'object' && !Array.isArray(f.nodes) ? Object.keys(f.nodes).sort(crCompare)
                    .filter(n => f.nodes[n] && typeof f.nodes[n] === 'object')
                    .map(n => crFill(t('ocfs2FactPathsOf'), { node: n, size: bytes(f.nodes[n].size_bytes) || '?',
                                                             n: num(f.nodes[n].paths_active) == null ? '?' : f.nodes[n].paths_active,
                                                             of: num(f.nodes[n].paths_total) == null ? '?' : f.nodes[n].paths_total })).join(', ') : '';
                rows = [{ k: 'lun', label: t('ocfs2FactLunSize'), value: bytes(f.lun_size_bytes) },
                        { k: 'fs', label: t('ocfs2FactFsSize'), value: bytes(f.fs_size_bytes) },
                        { k: 'target', label: t('ocfs2FactTarget'), value: bytes(f.target_bytes) },
                        { k: 'growth', label: t('ocfs2FactGrowth'), value: bytes(f.growth_bytes) },
                        { k: 'tunefs', label: t('ocfs2FactTunefsNode'), value: words(f.tunefs_node), mono: true },
                        { k: 'localalloc', label: t('ocfs2LocalAlloc'), value: num(f.localalloc_mb_now) != null && num(f.localalloc_mb_new) != null
                            && f.localalloc_mb_new !== f.localalloc_mb_now ? `${f.localalloc_mb_now} MB > ${f.localalloc_mb_new} MB` : null },
                        { k: 'paths', label: t('ocfs2FactPaths'), value: per || null, wide: true }];
            } else if (op === 'datastore-slots') {
                const guests = crOcList(f.guests).map(g => `${g.vmid}${g.name ? ` ${g.name}` : ''}${g.node ? ` (${g.node})` : ''}`).join(', ');
                rows = [{ k: 'now', label: t('ocfs2FactSlotsNow'), value: num(f.slots_now) },
                        { k: 'new', label: t('ocfs2FactSlotsNew'), value: num(f.slots_new) },
                        { k: 'journals', label: t('ocfs2FactJournalsAdded'), value: bytes(f.journal_bytes_added) },
                        { k: 'size', label: t('size'), value: bytes(f.size_bytes) },
                        { k: 'downtime', label: t('ocfs2FactDowntime'), value: secs(f.estimate_s) },
                        { k: 'guests', label: t('ocfs2FactGuests'), value: guests || null, wide: true }];
            } else if (op === 'datastore-fsck') {
                rows = [{ k: 'mode', label: t('ocfs2FactCheckMode'), value: f.mode === 'repair' ? t('ocfs2FsckRepairShort')
                            : f.mode === 'check' ? t('ocfs2FsckCheckShort') : null },
                        { k: 'node', label: t('ocfs2FactCheckNode'), value: words(f.node), mono: true },
                        { k: 'remount', label: t('ocfs2FactRemount'), value: yes(f.remount) },
                        { k: 'size', label: t('size'), value: bytes(f.size_bytes) },
                        { k: 'storages', label: t('ocfs2FactStorages'), value: words(f.storages), wide: true },
                        { k: 'stopped', label: t('ocfs2FactGuestsStopped'), value: typeof f.guests_stopped === 'boolean'
                            ? yes(f.guests_stopped) : words(f.guests_stopped), wide: true }];
            } else if (op === 'datastore-mount') {
                const off = f.offline && typeof f.offline === 'object' ? f.offline : {};
                rows = [{ k: 'offline', label: t('ocfs2FactOfflineFor'), value: off.reason === 'slots' ? t('ocfs2DatastoreOfflineSlots')
                            : off.reason === 'fsck' ? t('ocfs2DatastoreOffline') : null },
                        { k: 'clean', label: t('ocfs2FactLastCheck'), value: yes(off.clean) },
                        { k: 'nodes', label: t('nodes'), value: words(f.nodes), wide: true }];
            } else if (op === 'heartbeat-add') {
                // a former heartbeat LUN keeps its label: nothing is formatted
                rows = [{ k: 'size', label: t('size'), value: bytes(f.size_bytes) },
                        { k: 'label', label: t(crOcTakenBack(f) ? 'ocfs2FactHbTakenBack' : 'ocfs2FactHbLabel'), value: words(f.label), mono: true }];
            } else if (op === 'dead-time') {
                // the dead time the domain has, and the one the change gives it
                const dt = crOcDeadTime(f.dead_time);
                const said = (mode, seconds, threshold) => (CR_OC_DEAD_TIMES.includes(mode) ? `${t(CR_OC_DEAD_WORD[mode][0])}, ${crFill(t('ocfs2DeadTimeValue'),
                    { seconds: Number.isFinite(seconds) ? seconds : '?', threshold: Number.isInteger(threshold) ? threshold : '?' })}` : null);
                rows = [{ k: 'before', label: t('ocfs2DeadTimeBefore'), value: said(f.mode_before, f.dead_time_s_before, f.threshold_before) },
                        { k: 'after', label: t('ocfs2DeadTimeAfter'), value: dt ? said(dt.mode, dt.seconds, dt.threshold) : null },
                        { k: 'fast', label: t('ocfs2DeadFastShort'), wide: true, value: dt && dt.fast !== null ? crOcFastLine(t, dt) : null }];
            } else if (op === 'heartbeat-release') {
                // the release says it with the regions it moves
                const reg = f.regions && typeof f.regions === 'object' ? f.regions : {};
                rows = [{ k: 'releasable', label: t('ocfs2FactReleasable'), value: num(reg.releasable) }];
            } else if (op === 'kernel-qualify') {
                // others: the members that stay in the domain, by name or as a count
                const checks = Array.isArray(f.checks) ? f.checks.filter(c => typeof c === 'string').map(c => crOcCheckWord(t, c)).join(', ') : '';
                rows = [{ k: 'node', label: t('ocfs2Node'), value: words(f.node), mono: true },
                        { k: 'kernel', label: t('ocfs2KqCandidate'), value: words(f.kernel), mono: true },
                        { k: 'running', label: t('ocfs2KqRunning'), value: words(f.running), mono: true },
                        { k: 'variant', label: t('ocfs2KqVariant'), wide: true, value: f.variant === 'running' ? t('ocfs2KqVariantRunning')
                            : f.variant === 'candidate' ? t('ocfs2KqVariantCandidate') : null },
                        { k: 'soak', label: t('ocfs2KqSoak'), value: num(f.soak_minutes) == null ? null : crFill(t('ocfs2KqMinutes'), { n: f.soak_minutes }) },
                        { k: 'return', label: t('ocfs2KqReturnGuests'), value: yes(f.return_guests) },
                        { k: 'guests', label: t('ocfs2KqGuests'), value: num(f.guests) },
                        { k: 'others', label: t('ocfs2KqOthers'), value: num(f.others) != null ? f.others : words(f.others), wide: true },
                        { k: 'checks', label: t('ocfs2KqChecks'), value: checks || null, wide: true }];
            }
            // a row of an op whose facts this panel only partly knows shows only where it says something
            const full = op === 'domain-create' || op === 'datastore-create';
            rows = rows.filter(r => (full && !r.opt) || (r.value != null && r.value !== ''));
            if (!rows.length) return null;
            return <CrNcKv id={`oc-facts-${op}`} rows={rows} />;
        }

        // the heartbeat regions of a plan: how many before and after and how many may stall, the
        // arrays, and each region with what it is and whether the plan adds or removes it
        function CrOcRegionMoves({ regions }) {
            const { t } = useTranslation();
            const r = regions && typeof regions === 'object' && !Array.isArray(regions) ? regions : null;
            if (!r) return null;
            const before = crOcList(r.before), after = crOcList(r.after);
            const id = (x) => String(x.uuid || x.wwid || '');
            const arrays = r.arrays && typeof r.arrays === 'object' ? r.arrays : {};
            const arrayName = (k) => (arrays[k] && typeof arrays[k].label === 'string' && arrays[k].label) || (k ? String(k) : '');
            // none is the least that may stall: past it the next write timeout fences, which the failed bits say
            const count = (n, tol) => (Number.isInteger(n)
                ? `${n} (${crFill(t('ocfs2RegionsTolerance'), { n: Number.isInteger(tol) ? Math.max(0, tol) : crOcTolerance(n) })})` : null);
            const per = r.per_array_after && typeof r.per_array_after === 'object' ? Object.keys(r.per_array_after).sort(crCompare)
                .map(k => `${arrayName(k)} ${r.per_array_after[k]}`).join(', ') : '';
            // the failed bits each running node counts now and after the change; the counts above
            // take them off already. A node without any is left out
            const fb = r.failed_bits && typeof r.failed_bits === 'object' && !Array.isArray(r.failed_bits) ? r.failed_bits : {};
            const nums = (v) => (Array.isArray(v) ? v.filter(Number.isInteger) : []);
            const said = (v) => (nums(v).length ? nums(v).join(', ') : t('none'));
            const bits = Object.keys(fb).sort(crCompare).filter(n => fb[n] && typeof fb[n] === 'object' && (nums(fb[n].before).length || nums(fb[n].after).length))
                .map(n => (nums(fb[n].after).length ? crFill(t('ocfs2FailedBitsOf'), { node: n, before: said(fb[n].before), after: said(fb[n].after) })
                    : crFill(t('ocfs2FailedBitsCleared'), { node: n, before: said(fb[n].before) }))).join('; ');
            const rows = [
                // a new domain has no regions before it: nothing to say there
                { k: 'before', label: t('ocfs2RegionsBefore'), value: before.length > 0 || r.count_before > 0 ? count(r.count_before, r.tolerance_before) : null },
                { k: 'after', label: t('ocfs2RegionsAfter'), value: count(r.count_after, r.tolerance_after) },
                { k: 'arrays', label: t('ocfs2Placement'), value: per || null, wide: true,
                  note: crOcVerdict(t, r.verdict_after, crOcHalves(r).map(arrayName)) },
                { k: 'failedbits', label: t('ocfs2FailedBits'), value: bits || null, wide: true },
            ].filter(x => x.value != null && x.value !== '');
            // nothing is marked added on a new domain: every region is new there
            const list = [...after.map(x => ({ x, change: before.length && !before.some(b => id(b) === id(x)) ? 'add' : '' })),
                          ...before.filter(b => !after.some(a => id(a) === id(b))).map(x => ({ x, change: 'remove' }))];
            const role = (x) => (x.role === 'datastore' ? crFill(t('ocfs2RegionRoleDatastore'), { storeid: x.storeid || '?' })
                : x.former_storeid ? crFill(t('ocfs2RegionRoleKept'), { storeid: x.former_storeid }) : t('ocfs2RegionRoleHeartbeat'));
            return (
                <div className="cr-oc-stack cr-oc-regions" data-cr-oc-region-moves={String(r.outcome || '')}>
                    <h4 className="cr-nn-sub">{t('ocfs2RegionsTitle')}</h4>
                    {rows.length > 0 && <CrNcKv id="oc-region-moves" rows={rows} />}
                    {list.length > 0 && (
                        <div className="cr-table-scroll">
                            <table className="corp-datagrid cr-table cr-nn-table" aria-label={t('ocfs2RegionsTitle')}>
                                <thead>
                                    <tr><th>{t('ocfs2Wwid')}</th><th>{t('ocfs2RegionRole')}</th><th>{t('ocfs2ArrayCol')}</th><th style={{ width: 90 }} /></tr>
                                </thead>
                                <tbody>
                                    {list.map(({ x, change }) => (
                                        <tr key={`${change}-${id(x)}`} className="cr-oc-region-row" data-change={change} data-cr-oc-region={x.wwid || ''}>
                                            <td><span className="cr-mono">{String(x.wwid || '')}</span></td>
                                            <td>{role(x)}</td>
                                            <td>{arrayName(x.array) || <CrNcMissing />}</td>
                                            <td>{change && <CrBadge tone={change === 'add' ? 'success' : 'neutral'} dot={false}>
                                                {t(change === 'add' ? 'ocfs2RegionsAdded' : 'ocfs2RegionsRemoved')}</CrBadge>}</td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    )}
                </div>
            );
        }

        function CrOcPlanView({ op, plan, compact }) {
            const { t } = useTranslation();
            const steps = crOcList(plan.steps);
            const facts = plan.facts && typeof plan.facts === 'object' ? plan.facts : {};
            return (
                <div className="cr-oc-stack" data-cr-oc-plan={op} data-cr-oc-plan-ok={plan.ok === true ? '1' : '0'}>
                    {plan.ok !== true && <CrNcState id={`oc-refused-${op}`} kind="error">{t('ocfs2PlanRefused')}</CrNcState>}
                    <CrOcItems id="refusals" items={plan.refusals} />
                    <CrOcItems id="warnings" items={plan.warnings} />
                    <CrOcItems id="infos" items={plan.infos} />
                    <CrOcFacts op={op} facts={facts} />
                    <CrOcRegionMoves regions={facts.regions} />
                    {/* a long job folds its steps: the paths and region IDs of the server sit there */}
                    {!compact && steps.length > 0 && (
                        <details className="cr-nc-fold" open={steps.length <= 6}>
                            <summary>{crFill(t('ocfs2StepsFold'), { n: steps.length })}</summary>
                            <ol className="cr-oc-plan-steps" data-cr-oc-plan-steps="" aria-label={t('ocfs2PlanSteps')}>
                                {steps.map((s, i) => <li key={s.id || i} data-cr-oc-plan-step={s.id || ''}>{String(s.text || s.id || '')}</li>)}
                            </ol>
                        </details>
                    )}
                </div>
            );
        }

        function CrOcSteps({ steps, at }) {
            const { t } = useTranslation();
            const here = steps.indexOf(at);
            return (
                <ol className="cr-bp-steps" data-cr-oc-steps="">
                    {steps.map((s, n) => (
                        <li key={s} className="cr-bp-step" data-cr-oc-step={s} data-state={n < here ? 'done' : n === here ? 'current' : ''}>
                            {`${n + 1} ${t(CR_OC_STEP_WORD[s])}`}
                        </li>
                    ))}
                </ol>
            );
        }

        // the acknowledgement a placement asks for when half or more of the regions would sit on
        // one array, or half on each of two; ticking it changes the plan, so the dialog around it
        // plans again
        function CrOcAck({ plan, on, busy, onChange }) {
            const { t } = useTranslation();
            const r = plan && plan.facts && plan.facts.regions && typeof plan.facts.regions === 'object' ? plan.facts.regions : null;
            if (!on && !(r && r.ack_needed === true)) return null;
            const arrays = r && r.arrays && typeof r.arrays === 'object' ? r.arrays : {};
            const name = (k) => (arrays[k] && typeof arrays[k].label === 'string' && arrays[k].label) || k;
            return (
                <label className="cr-nn-ack cr-oc-ack" data-cr-oc-ack="">
                    <input type="checkbox" checked={!!on} disabled={busy} onChange={e => onChange(e.target.checked)} />
                    <span>{crOcAckWord(t, crOcHalves(r).map(name))}</span>
                </label>
            );
        }

        // --- the job log ----------------------------------------------------------------------------

        // a job, read every CR_OC_POLL while it runs and not once after it ended. lost: the server
        // does not know it (another instance, or it aged out); stale: the last read got no answer
        function useCrOcJob(getAuthHeaders, clusterId, jobId) {
            const [view, setView] = useState({ job: null, lost: false, stale: false });
            useEffect(() => {
                setView({ job: null, lost: false, stale: false });
                if (!jobId || !CR_OC_JOB_RE.test(jobId)) return undefined;
                let gone = false, timer = null;
                const poll = async () => {
                    const r = await crOcCall(getAuthHeaders, 'GET', `${crOcBase(clusterId)}/jobs/${jobId}`, undefined, 15000);
                    if (gone) return;
                    // a job that failed names why in its error, which crOcCall takes for a refusal:
                    // the view of this very job is the answer whatever it carries
                    const told = r.status === 200 && !!r.data && typeof r.data === 'object' && r.data.id === jobId;
                    if (told && typeof r.data.state === 'string') {
                        setView({ job: r.data, lost: false, stale: false });
                        if (r.data.state !== 'running') return;
                    } else if (r.status === 404) {
                        setView(v => ({ ...v, lost: true, stale: false }));
                        return;
                    } else {
                        setView(v => ({ ...v, stale: true }));
                    }
                    timer = setTimeout(poll, r.ok ? CR_OC_POLL : CR_OC_POLL * 3);
                };
                poll();
                return () => { gone = true; clearTimeout(timer); };
            }, [clusterId, jobId]);
            return view;
        }

        const crOcStepTone = (s) => (/^(ok|done)$/.test(s) ? 'success' : /^(failed|error)$/.test(s) ? 'error'
            : /^(warning|skipped|partial)$/.test(s) ? 'warning' : 'neutral');

        // the step log as the server keeps it (no secrets in it); onEnd once, with the job that ended
        function CrOcJob({ clusterId, jobId, onEnd }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const { job, lost, stale } = useCrOcJob(getAuthHeaders, clusterId, jobId);
            const box = useRef(null);
            const told = useRef(false);
            const steps = job ? crOcList(job.steps) : [];
            // a kernel check shows its run above the log
            const kq = crOcKq(job);
            const KqRun = kq ? crOcPart('CrOcKqRun') : null;
            useEffect(() => { if (box.current) box.current.scrollTop = box.current.scrollHeight; }, [steps.length]);
            useEffect(() => {
                if (!job || job.state === 'running' || told.current) return;
                told.current = true;
                if (onEnd) onEnd(job);
            }, [job && job.state]);
            const st = job ? (CR_OC_JOB[job.state] || ['neutral', 'ocfs2StateUnknown']) : null;
            return (
                <div className="cr-oc-stack" data-cr-oc-job={job ? job.state : 'loading'} data-cr-oc-job-id={jobId}>
                    <div className="cr-oc-row">
                        {job && job.state === 'running' && <Icons.RotateCw className="w-4 h-4 animate-spin" />}
                        <span className="cr-muted">{t('status')}:</span>
                        {st ? <CrBadge tone={st[0]}>{t(st[1])}</CrBadge> : <span className="cr-muted">{t('loading')}</span>}
                        {job && job.kind && <span className="cr-mono">{String(job.kind)}</span>}
                    </div>
                    {lost && <CrNcState id="oc-job-lost" kind="warning">{t('ocfs2JobLost')}</CrNcState>}
                    {stale && !lost && <p className="cr-nc-hint cr-nc-hint-warning" data-cr-oc-job-stale="">{t('ocfs2JobStale')}</p>}
                    {KqRun && <KqRun kq={kq} state={job.state} />}
                    <ol ref={box} className="cr-oc-log" data-cr-oc-log="">
                        {steps.length === 0 && <li className="cr-muted">{t('ocfs2JobNoSteps')}</li>}
                        {steps.map((s, i) => (
                            <li key={i} data-cr-oc-log-step={s.step || ''} data-cr-oc-log-state={s.state || ''}>
                                <span className="cr-muted">{crFmtTime(s.at)}</span>
                                <span className="cr-strong">{String(s.step || '')}</span>
                                {s.state && <CrBadge tone={crOcStepTone(String(s.state))} dot={false}>{String(s.state)}</CrBadge>}
                                {s.message && <span className="cr-oc-log-msg">{String(s.message)}</span>}
                            </li>
                        ))}
                    </ol>
                    {job && job.state !== 'running' && job.error && <CrNcState id="oc-job-error" kind="error">{String(job.error)}</CrNcState>}
                </div>
            );
        }

        // --- a planned write ------------------------------------------------------------------------

        // from the plan to the end of its job: the plan read once for exactly the values on screen
        // (again on a click), what it asks to be typed, the password, Start, then the job log.
        // extra(plan, sending) puts what a dialog adds below the plan (a choice that plans again);
        // onBusy tells the dialog around it that a Start is on its way, which keeps it open
        function CrOcFlow({ clusterId, op, form, intro, extra, onJob, onEnd, onBusy }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [plan, setPlan] = useState({ state: 'loading', body: null, why: '' });
            const [typed, setTyped] = useState([]);
            const [password, setPassword] = useState('');
            const [sending, setSending] = useState(false);
            const [why, setWhy] = useState('');
            const [jobId, setJobId] = useState('');
            const seq = useRef(0);
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const base = crOcBase(clusterId);

            const read = async () => {
                const my = ++seq.current;
                setPlan({ state: 'loading', body: null, why: '' });
                setTyped([]);
                setWhy('');
                const r = await crOcCall(getAuthHeaders, 'GET', `${base}/plan${crOcPlanQuery(op, crOcPlanParams(op, form))}`, undefined, CR_OC_LIVE_MS);
                if (!alive.current || my !== seq.current) return;
                const p = r.data;
                if (r.ok && p.op === op && CR_OC_DIGEST_RE.test(String(p.digest || ''))) setPlan({ state: 'ok', body: p, why: '' });
                else setPlan({ state: 'error', body: null, why: r.ok ? t('ocfs2PlanIncomplete') : crOcWhy(t, r) });
            };
            useEffect(() => { read(); }, []);

            const p = plan.body;
            const c = p ? crOcConfirm(op, form, p) : null;
            const armed = !!p && crOcArmed(op, form, p, typed, password);
            const lose = c && (c.asked.length > 0 || /-(delete|remove|dead)$/.test(op) || op === 'heartbeat-release');

            const start = async () => {
                if (sending || jobId || !armed) return;
                const req = CR_OC_WRITES[op](form, { digest: p.digest, password, typed: c.asked.map((_, i) => String(typed[i] || '').trim()) });
                setSending(true);
                setWhy('');
                if (onBusy) onBusy(true);
                // the server answers once the job holds the claim; the job reads the plan again itself
                // and ends failed, with the reason, where it no longer holds
                const r = await crOcCall(getAuthHeaders, req.method, `${base}${req.path}`, req.body);
                if (onBusy) onBusy(false);
                if (!alive.current) return;
                setPassword('');
                setSending(false);
                const id = r.ok ? String(r.data.job_id || '') : '';
                if (CR_OC_JOB_RE.test(id)) {
                    setJobId(id);
                    if (onJob) onJob(id);
                    return;
                }
                setWhy(r.ok ? t('ocfs2NoJob') : crOcWhy(t, r));
            };

            if (jobId) return <CrOcJob clusterId={clusterId} jobId={jobId} onEnd={onEnd} />;
            // a LUN that gets formatted, a node or a datastore by its whole name, else the text itself.
            // A heartbeat LUN taken back is typed the same way, but nothing formats it
            const label = (i) => {
                if (c.lun && i < c.of.length && op === 'heartbeat-add' && crOcTakenBack(p.facts)) return crFill(t('ocfs2TypeLast8Back'), { wwid: c.of[i] || '' });
                if (c.lun && i < c.of.length) return crFill(t('ocfs2TypeLast8'), { wwid: c.of[i] || '' });
                if (c.lun) return crFill(t('ocfs2DeadFastTyped'), { text: c.asked[i] });
                const w = CR_OC_TYPE_WORD[op];
                return w ? crFill(t(w[0]), { [w[1]]: c.asked[i] }) : crFill(t('ocfs2TypeText'), { text: c.asked[i] });
            };
            return (
                <div className="cr-oc-stack" data-cr-oc-flow={op}>
                    {intro}
                    {plan.state === 'loading' && <CrNcState id={`oc-plan-${op}`} kind="loading">{t('ocfs2PlanReading')}</CrNcState>}
                    {plan.state === 'error' && <CrNcState id={`oc-plan-${op}`} kind="error" onRetry={read}>{plan.why}</CrNcState>}
                    {p && <CrOcPlanView op={op} plan={p} />}
                    {p && extra ? extra(p, sending) : null}
                    {p && p.ok === true && !c.same && (
                        <CrNcState id={`oc-other-luns-${op}`} kind="error" data-cr-oc-other-luns="">{t('ocfs2PlanOtherLuns')}</CrNcState>
                    )}
                    {p && p.ok === true && c.same && (c.asked.length > 0 || c.password) && (
                        <div className="cr-oc-stack" data-cr-oc-confirm={op}>
                            {c.asked.map((x, i) => (
                                <label key={i} className="cr-nn-typename" data-cr-oc-typed={i}>
                                    <span>{label(i)}</span>
                                    <input type="text" className="cr-input cr-nc-mono-input" value={typed[i] || ''} disabled={sending}
                                        autoComplete="off" spellCheck={false} aria-label={label(i)} data-cr-oc-typed-input={i}
                                        onChange={e => { const v = e.target.value; setTyped(list => { const out = list.slice(); out[i] = v; return out; }); }} />
                                </label>
                            ))}
                            {c.password && (
                                <label className="cr-nn-typename" data-cr-oc-password="">
                                    <span>{t('ocfs2PasswordAgain')}</span>
                                    <input type="password" className="cr-input" value={password} disabled={sending} autoComplete="current-password"
                                        aria-label={t('ocfs2PasswordAgain')} onChange={e => setPassword(e.target.value)} data-cr-oc-password-input="" />
                                </label>
                            )}
                        </div>
                    )}
                    {why && <CrNcState id={`oc-send-${op}`} kind="error">{why}</CrNcState>}
                    {/* Plan again and Start sit in the footer of the dialog around the flow */}
                    {plan.state !== 'loading' && (
                        <CrUpdFoot>
                            <div className="cr-oc-actions">
                                <CrButton icon={<Icons.RefreshCw />} onClick={read} disabled={sending} data-cr-oc-replan={op}>{t('ocfs2PlanAgain')}</CrButton>
                                {p && (
                                    <CrButton variant={lose ? 'danger' : 'primary'} onClick={start} title={!armed && !sending ? t(p.ok !== true ? 'ocfs2PlanRefused' : 'ocfs2StartNeeds') : undefined}
                                        disabled={!armed || sending} data-cr-oc-start={op}>
                                        {sending ? t('ocfs2Starting') : t('ocfs2Start')}
                                    </CrButton>
                                )}
                            </div>
                        </CrUpdFoot>
                    )}
                </div>
            );
        }

        // --- what the wizard and the datastore dialog pick from -------------------------------------

        // a LUN of GET /luns in a body of its own: one line with its size, who makes it, its paths
        // and whether it can be used; the paths per node and every refusal once a click away. A
        // dialog that takes a LUN for a reason of its own (a former heartbeat LUN) names it in tag,
        // which stands instead of refused only while no refusal is left; one that is left wins
        function CrOcLunRow({ lun, nodes, control, extra, tag }) {
            const { t } = useTranslation();
            const [open, setOpen] = useState(false);
            const per = lun.nodes && typeof lun.nodes === 'object' ? lun.nodes : {};
            const paths = nodes.map(n => {
                const e = per[n] || {};
                const there = e.present === true && Number.isFinite(e.active_paths);
                return { node: n, there, ok: there && e.active_paths >= 2, active: there ? e.active_paths : 0,
                         total: there && Number.isFinite(e.total_paths) ? e.total_paths : 0,
                         word: there ? crFill(t('ocfs2PathsOn'), { node: n, n: e.active_paths, of: Number.isFinite(e.total_paths) ? e.total_paths : '?' })
                             : crFill(t('ocfs2LunMissingOn'), { node: n }) };
            });
            const on = paths.filter(p => p.there).length;
            const refusals = lun.eligible !== true ? crOcLunRefusals(lun.refusals) : [];
            const kind = tag && !refusals.length ? 'tag' : lun.eligible === true ? 'free' : 'refused';
            const worst = refusals[0];
            const why = !worst ? '' : crOcLunWhy(worst.code) ? t(crOcLunWhy(worst.code)) : crOcCodeKey(worst.code) ? t(crOcCodeKey(worst.code)) : worst.message;
            return (
                <tbody data-cr-oc-lun={lun.wwid} data-cr-oc-eligible={lun.eligible === true ? '1' : '0'}>
                    <tr>
                        <td>{control}</td>
                        <td>
                            <span className="cr-mono" title={lun.wwid}>{lun.wwid}</span>
                            {extra}
                        </td>
                        <td>{Number.isFinite(lun.size_bytes) ? crBytes(lun.size_bytes) : <CrNcMissing />}</td>
                        <td><span title={[lun.vendor, lun.model].filter(Boolean).join(' ')}>{[lun.vendor, lun.model].filter(Boolean).join(' ') || <CrNcMissing />}</span></td>
                        <td>
                            <span title={paths.map(p => p.word).join('\n')}>
                                <CrBadge tone={paths.some(p => !p.ok) ? 'warning' : 'success'}>
                                    {crFill(t('ocfs2LunPathsSum'), { on, all: nodes.length, a: paths.reduce((x, p) => x + p.active, 0),
                                                                     b: paths.reduce((x, p) => x + p.total, 0) })}
                                </CrBadge>
                            </span>
                        </td>
                        <td>
                            <span className="cr-oc-row cr-oc-line">
                                <span data-cr-oc-lun-badge={kind}>
                                    {kind === 'tag' ? <CrBadge tone="info">{tag}</CrBadge>
                                        : kind === 'free' ? <CrBadge tone="success">{t('ocfs2LunFree')}</CrBadge>
                                            : <CrBadge tone="error">{t('ocfs2LunRefused')}</CrBadge>}
                                </span>
                                {why && <span className="cr-oc-why" data-cr-oc-lun-why="" title={worst.all.join('\n')}>{why}</span>}
                                {refusals.length > 1 && <span className="cr-muted">{`+${refusals.length - 1}`}</span>}
                                {/* with refusals it counts them; without, it opens the paths per node */}
                                <CrButton variant="ghost" className="cr-btn-xs" aria-expanded={open} onClick={() => setOpen(o => !o)} data-cr-oc-lun-more={lun.wwid}
                                    title={refusals.length ? t('ocfs2PathsAndReasons') : paths.map(p => p.word).join('\n')}
                                    icon={open ? <Icons.ChevronUp /> : <Icons.ChevronDown />}>
                                    {refusals.length ? crFill(t('ocfs2LunDetails'), { n: refusals.length }) : t('ocfs2LunPathsCol')}
                                </CrButton>
                            </span>
                        </td>
                    </tr>
                    {/* the paths per node and each refusal once; in the DOM while folded */}
                    <tr className="cr-oc-lun-detail" hidden={!open}>
                        <td colSpan={6}>
                            <div className="cr-oc-stack">
                                <span className="cr-oc-row cr-oc-wrap">
                                    {paths.map(p => (
                                        <span key={p.node} data-cr-oc-paths={p.node}>
                                            <CrBadge tone={!p.there ? 'error' : p.ok ? 'success' : 'warning'}>{p.word}</CrBadge>
                                        </span>
                                    ))}
                                </span>
                                {refusals.length > 0 && <CrOcItems id={`lun-${lun.wwid}`} items={refusals} />}
                            </div>
                        </td>
                    </tr>
                </tbody>
            );
        }

        function CrOcLunTable({ id, luns, nodes, render, extra, tag }) {
            const { t } = useTranslation();
            return (
                <div className="cr-table-scroll">
                    <table className="corp-datagrid cr-table cr-nn-table cr-oc-luns" aria-label={t('ocfs2Luns')} data-cr-oc-luns={id}>
                        <colgroup>
                            <col style={{ width: 32 }} />
                            <col />
                            <col style={{ width: 90 }} />
                            <col style={{ width: 140 }} />
                            <col style={{ width: 150 }} />
                            <col />
                        </colgroup>
                        <thead>
                            <tr>
                                <th />
                                <th>{t('ocfs2Wwid')}</th>
                                <th>{t('size')}</th>
                                <th>{t('ocfs2Vendor')}</th>
                                <th>{t('ocfs2LunPathsCol')}</th>
                                <th>{t('ocfs2LunUsable')}</th>
                            </tr>
                        </thead>
                        {luns.map(l => <CrOcLunRow key={l.wwid} lun={l} nodes={nodes} control={render(l)} extra={extra ? extra(l) : null}
                                                   tag={tag ? tag(l) : null} />)}
                    </table>
                </div>
            );
        }

        // the LUNs of some nodes, read once when asked for (GET /luns logs in to each of them)
        function useCrOcLuns(clusterId, nodes) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [luns, setLuns] = useState({ state: 'idle', rows: [], why: '', key: '' });
            const alive = useRef(true);
            const seq = useRef(0);
            useEffect(() => () => { alive.current = false; }, []);
            const key = nodes.join(',');
            const read = async () => {
                const my = ++seq.current;
                setLuns({ state: 'loading', rows: [], why: '', key });
                const r = await crOcCall(getAuthHeaders, 'GET', `${crOcBase(clusterId)}/luns?nodes=${nodes.map(encodeURIComponent).join(',')}`,
                                         undefined, CR_OC_LIVE_MS);
                // only the last read counts: an answer for the nodes picked before arriving late
                // would put their LUNs under the nodes picked now
                if (!alive.current || my !== seq.current) return;
                if (r.ok && Array.isArray(r.data.luns)) {
                    setLuns({ state: 'ok', rows: r.data.luns.filter(l => l && CR_OC_WWID_RE.test(String(l.wwid || ''))), why: '', key });
                } else {
                    setLuns({ state: 'error', rows: [], why: r.ok ? t('ocfs2AnswerIncomplete') : crOcWhy(t, r), key });
                }
            };
            return { luns, read, fresh: luns.key === key };
        }

        function CrOcLunState({ luns, onRead }) {
            const { t } = useTranslation();
            if (luns.state === 'loading') return <CrNcState id="oc-luns" kind="loading">{t('ocfs2LunsReading')}</CrNcState>;
            if (luns.state === 'error') return <CrNcState id="oc-luns" kind="error" onRetry={onRead}>{luns.why}</CrNcState>;
            if (luns.state === 'ok' && !luns.rows.length) return <CrNcState id="oc-luns" kind="warning" onRetry={onRead}>{t('ocfs2NoLuns')}</CrNcState>;
            return null;
        }

        // the array or controller a LUN lives on: what PegaProx detected, and the label the admin
        // may put over it. required: a label has to be there (a heartbeat LUN of a new domain)
        function CrOcArrayField({ lun, label, value, required, onChange }) {
            const { t } = useTranslation();
            const det = crOcArrayOf(lun);
            const bad = value.trim() === '' ? required : !crOcLabel(value);
            // what was detected stays said beside a name typed over it; nothing detected is said
            // only while no name is there
            const said = det.label ? crFill(t('ocfs2ArrayDetected'), { label: det.label,
                                                                    source: t(det.source === 'admin' ? 'ocfs2ArraySourceAdmin' : 'ocfs2ArraySourceProbe') })
                : value.trim() === '' ? t('ocfs2ArrayUnknown') : '';
            return (
                <label className="cr-nn-typename cr-oc-array-edit" data-cr-oc-array={lun.wwid}>
                    <span>{label}</span>
                    <input type="text" className="cr-input" value={value} maxLength={CR_OC_TEXT_MAX} aria-label={label}
                        onChange={e => onChange(e.target.value)} data-cr-oc-array-input={lun.wwid} />
                    {(bad || said) && <span className={bad ? 'cr-nc-hint cr-nc-hint-warning' : 'cr-muted'}>{bad ? t('ocfs2HbNeed') : said}</span>}
                </label>
            );
        }

        // the options of a datastore: its storage id, the nodes its domain may grow to and the slots
        // that makes, the snapshot mode, how its disks take space and whether freed space goes back
        // to the array. keep: an import, which may leave the allocation as the storage it takes
        // over has it and formats nothing. lunSize: the LUN picked, which the journals have to fit
        function CrOcStoreOptions({ opt, set, nodes, withSlots, keep, lunSize }) {
            const { t } = useTranslation();
            const plan = crOcPlanOf(opt.plan_nodes, nodes);
            const min = crOcSlotsFor(nodes, plan);
            const slots = parseInt(opt.slots, 10);
            const sidBad = opt.storeid !== '' && !CR_OC_STOREID_RE.test(opt.storeid);
            const slotsBad = withSlots && !(String(slots) === String(opt.slots).trim() && slots >= min && slots <= CR_OC_SLOTS_MAX);
            const cost = withSlots && !slotsBad ? crOcJournal(slots) : null;
            const small = !!cost && Number.isFinite(lunSize) && lunSize < cost.min;
            const chain = opt.snapshot_mode === 'volume-chain';
            // a new plan takes the slots it needs: raised by hand again afterwards if wanted
            const planTo = (v) => {
                set('plan_nodes', v);
                const p = crOcPlanOf(v, nodes);
                if (withSlots && p !== null) set('slots', String(crOcSlotsFor(nodes, p)));
            };
            const mode = (m, word, hint) => (
                <label className="cr-nn-ack" data-cr-oc-snap={m} title={t(hint)}>
                    <input type="radio" name="cr-oc-snap" checked={opt.snapshot_mode === m} onChange={() => set('snapshot_mode', m)} />
                    <span><span className="cr-strong">{t(word)}</span><span className="cr-oc-explain">{t(crOcLine(hint))}</span></span>
                </label>
            );
            const alloc = (m) => {
                const w = CR_OC_PREALLOC_WORD[m];
                const no = chain && (m === 'falloc' || m === 'full');
                return (
                    <label key={m || 'keep'} className="cr-nn-ack" data-cr-oc-prealloc={m || 'keep'} title={t(w[1])}>
                        <input type="radio" name="cr-oc-prealloc" checked={opt.preallocation === m} disabled={no} onChange={() => set('preallocation', m)} />
                        <span><span className="cr-strong">{t(w[0])}</span><span className="cr-oc-explain">{t(no ? 'ocfs2PreallocChainNo' : crOcLine(w[1]))}</span></span>
                    </label>
                );
            };
            return (
                <div className="cr-oc-stack">
                    <div className="cr-nc-form">
                        <CrNcField id="oc-storeid" label={t('ocfs2StoreId')} hint={sidBad ? t('ocfs2StoreIdBad') : t('ocfs2StoreIdHint')}
                            hintTone={sidBad ? 'error' : undefined}>
                            <input id="cr-nc-oc-storeid" type="text" className="cr-input cr-nc-mono-input" value={opt.storeid} autoComplete="off"
                                spellCheck={false} onChange={e => set('storeid', e.target.value.trim())} data-cr-oc-field="storeid" />
                        </CrNcField>
                        <CrNcField id="oc-plan-nodes" label={t('ocfs2PlanNodes')} hintTone={plan === null ? 'error' : undefined}
                            hint={plan === null ? crFill(t('ocfs2PlanNodesBad'), { min: nodes, max: CR_OC_PLAN_MAX })
                                : t(withSlots ? 'ocfs2PlanNodesHint' : 'ocfs2PlanNodesImportHint')}>
                            <input id="cr-nc-oc-plan-nodes" type="number" min={nodes} max={CR_OC_PLAN_MAX} className="cr-input" value={opt.plan_nodes}
                                onChange={e => planTo(e.target.value)} data-cr-oc-field="plan_nodes" />
                        </CrNcField>
                        {withSlots && (
                            <CrNcField id="oc-slots" label={t('ocfs2Slots')} hintTone={slotsBad ? 'error' : undefined}
                                hint={crFill(t(slotsBad ? 'ocfs2SlotsBad' : 'ocfs2SlotsHint'), { min, max: CR_OC_SLOTS_MAX })}>
                                <input id="cr-nc-oc-slots" type="number" min={min} max={CR_OC_SLOTS_MAX} className="cr-input" value={opt.slots}
                                    onChange={e => set('slots', e.target.value)} data-cr-oc-field="slots" />
                            </CrNcField>
                        )}
                    </div>
                    {cost && (
                        <p className={small ? 'cr-nc-hint cr-nc-hint-warning' : 'cr-muted'} data-cr-oc-journal={small ? 'small' : 'fits'}>
                            {crFill(t(small ? 'ocfs2JournalTooSmall' : 'ocfs2JournalCost'),
                                    { slots, journal: crBytes(cost.journal), min: crBytes(cost.min), size: small ? crBytes(lunSize) : '' })}
                        </p>
                    )}
                    <div className="cr-oc-stack" role="radiogroup" aria-label={t('ocfs2Snapshots')} data-cr-oc-field="snapshot_mode">
                        <h4 className="cr-nn-sub">{t('ocfs2Snapshots')}</h4>
                        {mode('internal', 'ocfs2SnapInternal', 'ocfs2SnapInternalHint')}
                        {mode('volume-chain', 'ocfs2SnapChain', 'ocfs2SnapChainHint')}
                        <p className="cr-muted">{t('ocfs2SnapBoth')}</p>
                        <CrOcMeans rows={[['ocfs2SnapInternal', 'ocfs2SnapInternalHint'], ['ocfs2SnapChain', 'ocfs2SnapChainHint']]} />
                    </div>
                    <div className="cr-oc-stack" role="radiogroup" aria-label={t('ocfs2Prealloc')} data-cr-oc-field="preallocation">
                        <h4 className="cr-nn-sub">{t('ocfs2Prealloc')}</h4>
                        {(keep ? ['', ...CR_OC_PREALLOC] : CR_OC_PREALLOC).map(alloc)}
                        {opt.preallocation === 'off' && <CrOcThinAck on={opt.thin_ack === true} onChange={v => set('thin_ack', v)} />}
                        <CrOcMeans rows={(keep ? ['', ...CR_OC_PREALLOC] : CR_OC_PREALLOC).map(m => CR_OC_PREALLOC_WORD[m])} />
                    </div>
                    {/* what limits the stall after a node crash, said where the datastore is laid out */}
                    {!keep && (
                        <CrNcState id="oc-stall" kind="info" data-cr-oc-stall="">
                            <p>{t('ocfs2StallSmaller')}</p>
                            <p>{t('ocfs2StallThick')}</p>
                        </CrNcState>
                    )}
                    <div className="cr-oc-stack">
                        <h4 className="cr-nn-sub">{t('ocfs2SpaceBack')}</h4>
                        <label className="cr-nn-ack" data-cr-oc-field="guest_trim">
                            <input type="checkbox" checked={opt.guest_trim === true} onChange={e => set('guest_trim', e.target.checked)} />
                            <span><span className="cr-strong">{t('ocfs2GuestTrim')}</span>
                                <span className="cr-oc-explain">{t(opt.preallocation === 'full' ? 'ocfs2GuestTrimFull' : 'ocfs2GuestTrimHint')}</span></span>
                        </label>
                        <label className="cr-nn-ack" data-cr-oc-field="space_reclaim">
                            <input type="checkbox" checked={opt.space_reclaim !== 'off'} onChange={e => set('space_reclaim', e.target.checked ? 'daily' : 'off')} />
                            <span><span className="cr-strong">{t('ocfs2Reclaim')}</span><span className="cr-oc-explain">{t('ocfs2ReclaimHint')}</span></span>
                        </label>
                    </div>
                </div>
            );
        }

        const crOcStoreOk = (opt, nodes, withSlots, keep) => {
            const slots = parseInt(opt.slots, 10);
            const pre = opt.preallocation;
            // falloc and full reserve the whole size, which a volume chain would do again per snapshot;
            // thin goes only with the box ticked that says what it risks
            const preOk = (keep && pre === '') || (CR_OC_PREALLOC.includes(pre) && !(opt.snapshot_mode === 'volume-chain'
                && (pre === 'falloc' || pre === 'full')) && (pre !== 'off' || opt.thin_ack === true));
            // fewer slots than the planned nodes need would only be raised by the server again
            const plan = crOcPlanOf(opt.plan_nodes, nodes);
            return CR_OC_STOREID_RE.test(opt.storeid) && (opt.snapshot_mode === 'internal' || opt.snapshot_mode === 'volume-chain')
                && preOk && typeof opt.guest_trim === 'boolean' && (opt.space_reclaim === 'daily' || opt.space_reclaim === 'off') && plan !== null
                && (!withSlots || (String(slots) === String(opt.slots).trim() && slots >= crOcSlotsFor(nodes, plan) && slots <= CR_OC_SLOTS_MAX));
        };

        // the admin's word for thin disks: on the current kernels a growing image can lose writes
        // LW Dec 2026 - the word for a datastore without write barriers, beside the choice: what it risks
        function CrOcBarrierAck({ on, busy, onChange }) {
            const { t } = useTranslation();
            return (
                <label className="cr-nn-ack cr-oc-ack" data-cr-oc-barrier-ack="">
                    <input type="checkbox" checked={!!on} disabled={busy} onChange={e => onChange(e.target.checked)} />
                    <span>{t('ocfs2BarrierAck')}</span>
                </label>
            );
        }

        function CrOcThinAck({ on, busy, onChange }) {
            const { t } = useTranslation();
            return (
                <label className="cr-nn-ack cr-oc-ack" data-cr-oc-thin-ack="">
                    <input type="checkbox" checked={!!on} disabled={busy} onChange={e => onChange(e.target.checked)} />
                    <span>{t('ocfs2ThinAck')}</span>
                </label>
            );
        }

        // said before the first datastore exists, and wherever a disk still runs io_uring
        function CrOcIoUring() {
            const { t } = useTranslation();
            return <CrNcState id="oc-io-uring" kind="warning" data-cr-oc-io-uring="">{t('ocfs2IoUringNote')}</CrNcState>;
        }

        // --- the kernels of the nodes ---------------------------------------------------------------

        // each node with the kernel it runs and the one it boots next, their state (where that comes
        // from in its title), and a pin that holds it. extra(row, kernel) goes beside a kernel
        function CrOcKernelTable({ id, rows, extra }) {
            const { t } = useTranslation();
            const one = (r, release, state, source, note) => {
                if (!release) return <CrNcMissing />;
                const from = crOcKernelSource(source) ? t(crOcKernelSource(source)) : '';
                return (
                    <span className="cr-oc-row cr-oc-line">
                        <span className="cr-mono" title={release}>{release}</span>
                        <CrBadge tone={CR_OC_KERNEL_TONE[state] || 'neutral'} title={[from, note].filter(Boolean).join(': ') || undefined}>
                            {t(CR_OC_KERNEL_WORD[state])}
                        </CrBadge>
                        {extra ? <span className="cr-oc-row" {...crOcCellStop}>{extra(r, release)}</span> : null}
                    </span>
                );
            };
            const columns = [
                { key: 'node', label: t('ocfs2Node'), width: 90, mono: true, sortValue: r => r.node, render: r => r.node },
                { key: 'running', label: t('ocfs2KqRunning'), flex: true, min: 240, sortValue: r => r.running,
                  render: r => one(r, r.running, r.state, r.source, r.note) },
                // the same kernel again still says where the boot tools take it from
                { key: 'next', label: t('ocfs2KqNextBoot'), flex: true, min: 160, sortValue: r => r.next,
                  render: r => (
                      <span data-cr-oc-kernel-next={r.next}>
                          {r.next && r.next === r.running ? (
                              <span className="cr-muted" title={crOcKernelSource(r.nextSource) ? t(crOcKernelSource(r.nextSource)) : undefined}>
                                  {t('ocfs2KqSameKernel')}
                              </span>
                          ) : one(r, r.next, r.nextState, r.nextSource, '')}
                      </span>
                  ) },
                // the pinned kernel in full; who pinned it and why is the title
                { key: 'pin', label: t('ocfs2KqPin'), width: 150, sortValue: r => (r.pin ? crOcPinLine(t, r.pin) : ''),
                  render: r => {
                      const k = r.pin ? r.pin.kernel || r.pin.once || '' : '';
                      return (
                          <span data-cr-oc-kernel-pin={r.pin ? r.pin.by || 'set' : ''} title={r.pin ? crOcPinLine(t, r.pin) : undefined}
                              className={r.pin && r.pin.by !== 'admin' ? '' : 'cr-muted'}>
                              {k ? <span className="cr-mono">{k}</span> : r.pin ? crOcPinLine(t, r.pin) : t('none')}
                          </span>
                      );
                  } },
            ];
            return (
                <div data-cr-oc-kernel-table={id}>
                    <CrTable id={`oc-kernels-${id}`} columns={columns} rows={rows} rowKey={r => r.node} rowHeight={30} ariaLabel={t('ocfs2Kernel')}
                        showCount={false} columnMenu={false} rowAttrs={r => ({ 'data-cr-oc-kernel-node': r.node, 'data-cr-oc-kernel-state': r.state })} />
                </div>
            );
        }

        // what a kernel check does to the node, and the way out of a kernel that does not start
        function CrOcKqHow() {
            const { t } = useTranslation();
            return (
                <>
                    <ol className="cr-oc-plan-steps" data-cr-oc-kq-how="">
                        <li>{t('ocfs2KqHowMaint')}</li>
                        <li>{t('ocfs2KqHowReboot')}</li>
                        <li>{t('ocfs2KqHowSoak')}</li>
                    </ol>
                    <p data-cr-oc-kq-way-out="">{t('ocfs2KqWayOut')}</p>
                </>
            );
        }

        // --- the wizard -----------------------------------------------------------------------------

        const CR_OC_WIZARD = ['pre', 'lun', 'options', 'domain', 'kernel', 'plan', 'job'];

        // a new domain on nodes of this cluster with its first datastore: one plan and one job
        // format the datastore LUN and the extra heartbeat LUNs and bring o2cb up on every node.
        // The domain step asks for the full plan, so the regions it would pick show before Next.
        // The kernel step shows the kernels that plan read on the nodes: one nobody checked OCFS2
        // with here gets checked right after setup, or later with the admin's word that it waits
        function CrOcWizard({ clusterId, defaults, onClose, onChanged }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const base = crOcBase(clusterId);
            const dflt = useMemo(() => crOcDefaults(defaults), []);
            const [step, setStep] = useState('pre');
            const [cnodes, setCnodes] = useState({ state: 'loading', rows: [], why: '' });
            const [pick, setPick] = useState([]);
            const [pre, setPre] = useState({ state: 'idle', body: null, why: '', key: '' });
            const [packages, setPackages] = useState(false);
            const [lun, setLun] = useState('');
            const [lunArray, setLunArray] = useState('');
            const [opt, setOpt] = useState({ storeid: '', slots: '', plan_nodes: '', snapshot_mode: dflt.snapshot_mode,
                                             preallocation: dflt.preallocation, guest_trim: dflt.guest_trim, space_reclaim: dflt.space_reclaim,
                                             aio_autofix: dflt.aio_autofix, ha_maintenance: dflt.ha_maintenance, thin_ack: false });
            const [name, setName] = useState('');
            const [hb, setHb] = useState([]);
            // the heartbeat LUNs the wizard ticked by itself, until the admin changes them
            const [hbOwn, setHbOwn] = useState(false);
            const [target, setTarget] = useState(dflt.region_target);
            const [primary, setPrimary] = useState('');
            const [ack, setAck] = useState(false);
            const [single, setSingle] = useState(false);
            const [dead, setDead] = useState(dflt.dead_time);
            const [kcheck, setKcheck] = useState('after');
            const [kAck, setKAck] = useState(false);
            const [guard, setGuard] = useState(true);
            const [check, setCheck] = useState({ state: 'idle', body: null, why: '', key: '' });
            const [busy, setBusy] = useState(false);
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const nodes = pick.slice().sort(crCompare);
            const nodeKey = nodes.join(',');
            const { luns, read: readLuns, fresh } = useCrOcLuns(clusterId, nodes);
            const set = (k, v) => setOpt(o => crOcStoreSet(o, k, v));

            // the node list once, for the picks; nothing on the nodes is asked before a click
            useEffect(() => {
                crOcCall(getAuthHeaders, 'GET', `/clusters/${encodeURIComponent(clusterId)}/nodes`, undefined, 30000).then(r => {
                    if (!alive.current) return;
                    const list = r.ok && Array.isArray(r.data) ? r.data : [];
                    const rows = list.filter(n => n && CR_OC_NODE_RE.test(String(n.node || '')))
                        .map(n => ({ node: String(n.node), online: n.status === 'online' })).sort((a, b) => crCompare(a.node, b.node));
                    if (rows.length) setCnodes({ state: 'ok', rows, why: '' });
                    else setCnodes({ state: 'error', rows: [], why: r.ok ? t('ocfs2NoNodes') : crOcWhy(t, r) });
                });
            }, []);

            const runPre = async () => {
                const key = nodeKey;
                setPre({ state: 'loading', body: null, why: '', key });
                const r = await crOcCall(getAuthHeaders, 'GET', `${base}/preflight?nodes=${nodes.map(encodeURIComponent).join(',')}`, undefined, CR_OC_LIVE_MS);
                if (!alive.current) return;
                if (r.ok && Array.isArray(r.data.items) && typeof r.data.ok === 'boolean') setPre({ state: 'ok', body: r.data, why: '', key });
                else setPre({ state: 'error', body: null, why: r.ok ? t('ocfs2AnswerIncomplete') : crOcWhy(t, r), key });
            };
            const preNow = pre.state === 'ok' && pre.key === nodeKey ? pre.body : null;
            const needPackages = !!preNow && crOcList(preNow.items).some(i => i.code === 'package_install_needed');
            const preOk = !!preNow && preNow.ok === true && nodes.length >= CR_OC_NODES[0] && nodes.length <= CR_OC_NODES[1]
                && (!needPackages || packages);

            // a LUN counts while the last read offers it: a read again can take it away
            const usable = luns.rows.filter(l => l.eligible === true);
            const offered = (w) => usable.some(l => l.wwid === w);
            const lunOk = lun !== '' && offered(lun) && crOcLabel(lunArray);
            const optOk = lunOk && crOcStoreOk(opt, nodes.length, true);
            const hbOk = hb.length <= CR_OC_HB[1] && hb.every(h => h.wwid !== lun && offered(h.wwid) && crOcLabel(h.array));
            // fewer region LUNs than three make one region: the domain fences on any stall of it
            const few = 1 + hb.length < CR_OC_REGIONS_MIN;

            const domainForm = { nodes, name, packages: needPackages && packages, aio_autofix: opt.aio_autofix, ha_maintenance: opt.ha_maintenance,
                                 wwid: lun, array: lunArray, storeid: opt.storeid, slots: parseInt(opt.slots, 10), snapshot_mode: opt.snapshot_mode,
                                 preallocation: opt.preallocation, thin_ack: opt.thin_ack, guest_trim: opt.guest_trim, space_reclaim: opt.space_reclaim,
                                 plan_nodes: crOcPlanOf(opt.plan_nodes, nodes.length), dead_time: dead, kernel_check: kcheck, kernel_pin_guard: guard,
                                 hb, region_target: target, primary_array: primary, placement_ack: ack, single_region_ack: few && single };
            // a check counts for exactly the params it was asked with
            const checkKey = JSON.stringify(crOcPlanParams('domain-create', domainForm));
            const runCheck = async () => {
                const key = checkKey;
                setCheck({ state: 'loading', body: null, why: '', key });
                const r = await crOcCall(getAuthHeaders, 'GET', `${base}/plan${crOcPlanQuery('domain-create', crOcPlanParams('domain-create', domainForm))}`,
                                         undefined, CR_OC_LIVE_MS);
                if (!alive.current) return;
                if (r.ok && r.data.op === 'domain-create' && CR_OC_DIGEST_RE.test(String(r.data.digest || ''))) setCheck({ state: 'ok', body: r.data, why: '', key });
                else setCheck({ state: 'error', body: null, why: r.ok ? t('ocfs2PlanIncomplete') : crOcWhy(t, r), key });
            };
            const checkNow = check.state === 'ok' && check.key === checkKey ? check.body : null;
            // the last answer, also after something changed: whether the placement wants a primary
            // array or an acknowledgement, which then goes into the next check
            const seen = check.state === 'ok' && check.body && check.body.facts && typeof check.body.facts === 'object' ? check.body.facts : null;
            const regions = seen && seen.regions && typeof seen.regions === 'object' ? seen.regions : null;
            const arrays = regions && regions.arrays && typeof regions.arrays === 'object' ? regions.arrays : {};
            const arrayKeys = Object.keys(arrays).sort(crCompare);
            const arrayName = (k) => (arrays[k] && typeof arrays[k].label === 'string' && arrays[k].label) || k;
            const askPrimary = primary !== '' || (!!regions && (String(regions.verdict_after || '').startsWith('half_on') || arrayKeys.length === 2));
            const askAck = ack || (!!regions && regions.ack_needed === true);
            // the arrays the acknowledgement names: both where the check left an even split over two
            const halves = crOcHalves(regions);
            const ackNames = (halves.length ? halves : primary ? [primary] : []).map(arrayName);
            const even = halves.length === 2;
            // suggested_hb is how many more heartbeat LUNs the plan wants: the smallest free ones
            // join those ticked already
            const more = seen && Number.isInteger(seen.suggested_hb) && seen.suggested_hb > 0 ? seen.suggested_hb : 0;
            const kept = hb.map(h => h.wwid).filter(w => w !== lun && offered(w));
            const suggested = more ? [...kept, ...crOcHbPick(luns.rows.filter(l => !kept.includes(l.wwid)), lun, more).map(h => h.wwid)]
                .slice(0, CR_OC_HB[1]) : [];
            const suggestNew = suggested.length > 0 && (suggested.length !== hb.length || suggested.some(w => !hb.some(h => h.wwid === w)));
            const domainOk = hbOk && (!few || single) && crOcText(name) && !!checkNow && checkNow.ok === true;
            // the kernels as the last plan read them on the nodes. A kernel nobody checked here goes
            // on only with a check right after setup on the node the plan named, or with the word
            // that it waits: without such a node the domain is set up without a check
            const kRows = crOcKernelRows(seen && seen.kernels);
            const kNode = crOcCheckNode(seen);
            const unchecked = crOcUnchecked(kRows);
            const kAfter = kcheck === 'after' && !!kNode.node;
            const kernelOk = !!seen && (!unchecked || kAfter || kAck);
            const kWhy = kNode.why ? crOcCheckWhy(t, kNode.why) : '';

            const labelOf = (w) => { const l = luns.rows.find(x => x.wwid === w); return l ? crOcArrayOf(l).label : ''; };
            const toggleHb = (wwid, on) => {
                setHbOwn(true);
                setHb(list => (on ? (list.length < CR_OC_HB[1] && !list.some(h => h.wwid === wwid) ? [...list, { wwid, array: labelOf(wwid) }] : list)
                    : list.filter(h => h.wwid !== wwid)));
            };
            const labelHb = (wwid, array) => setHb(list => list.map(h => (h.wwid === wwid ? { ...h, array } : h)));
            const hbGone = hb.filter(h => !offered(h.wwid)).map(h => h.wwid);
            const dropGone = () => {
                setHbOwn(true);
                setHb(list => list.filter(h => offered(h.wwid)));
            };
            const takeSuggested = () => {
                setHbOwn(true);
                setHb(list => suggested.map(w => { const had = list.find(h => h.wwid === w); return { wwid: w, array: had ? had.array : labelOf(w) }; }));
            };
            // the datastore LUN is no heartbeat LUN of its own: it carries a region anyway
            const pickLun = (wwid) => {
                setLun(wwid);
                setLunArray(labelOf(wwid));
                setHb(list => list.filter(h => h.wwid !== wwid));
            };

            const go = (to) => {
                if (to === 'lun' && !(fresh && luns.state === 'ok')) {
                    // a LUN picked on other nodes is no pick here
                    setLun('');
                    setLunArray('');
                    setHb([]);
                    setHbOwn(false);
                    readLuns();
                }
                // the planned nodes start at the nodes picked, and never stay below them after Back
                if (to === 'options' && crOcPlanOf(opt.plan_nodes, nodes.length) === null) {
                    set('plan_nodes', String(nodes.length));
                    set('slots', String(crOcSlotsFor(nodes.length, nodes.length)));
                } else if (to === 'options' && opt.slots === '') set('slots', String(crOcSlotsFor(nodes.length, crOcPlanOf(opt.plan_nodes, nodes.length))));
                if (to === 'domain' && !hbOwn) setHb(crOcHbPick(luns.rows, lun, CR_OC_HB_PICK));
                setStep(to);
            };
            const back = { lun: 'pre', options: 'lun', domain: 'options', kernel: 'domain', plan: 'kernel' }[step];
            const next = { pre: preOk && 'lun', lun: lunOk && 'options', options: optOk && 'domain', domain: domainOk && 'kernel',
                           kernel: kernelOk && 'plan' }[step];
            const started = step === 'job';

            return (
                <CrUpdDialog id="oc-wizard" title={t('ocfs2WizardTitle')} wide sticky busy={busy} onCancel={onClose}
                    footer={(
                        <>
                            <CrButton onClick={onClose} disabled={busy} data-cr-oc-wizard-close="">{t(started ? 'close' : 'cancel')}</CrButton>
                            {back && !started && !busy && <CrButton icon={<Icons.ArrowLeft />} onClick={() => setStep(back)} data-cr-oc-back="">{t('back')}</CrButton>}
                            {['pre', 'lun', 'options', 'domain', 'kernel'].includes(step) && (
                                <CrButton variant="primary" onClick={() => next && go(next)} disabled={!next} data-cr-oc-next={step}>{t('next')}</CrButton>
                            )}
                        </>
                    )}>
                    <div className="cr-oc-stack" data-cr-oc-wizard={step}>
                        <CrOcSteps steps={CR_OC_WIZARD} at={step} />

                        {step === 'pre' && (
                            <div className="cr-oc-stack" data-cr-oc-pre="">
                                <p className="cr-muted">{crFill(t('ocfs2PreIntro'), { min: CR_OC_NODES[0], max: CR_OC_NODES[1] })}</p>
                                <CrNcState id="oc-support" kind="info" data-cr-oc-support="">{t('ocfs2SupportNote')}</CrNcState>
                                {cnodes.state === 'loading' && <CrNcState id="oc-nodes" kind="loading" />}
                                {cnodes.state === 'error' && <CrNcState id="oc-nodes" kind="error">{cnodes.why}</CrNcState>}
                                <div className="cr-oc-picks" role="group" aria-label={t('nodes')}>
                                    {cnodes.rows.map(n => (
                                        <label key={n.node} className="cr-nn-ack" data-cr-oc-node={n.node}>
                                            <input type="checkbox" checked={pick.includes(n.node)} disabled={!n.online && !pick.includes(n.node)}
                                                onChange={e => setPick(list => (e.target.checked ? [...list, n.node] : list.filter(x => x !== n.node)))} />
                                            <span className="cr-mono">{n.node}</span>
                                            {!n.online && <CrBadge tone="neutral">{t('ocfs2Offline')}</CrBadge>}
                                        </label>
                                    ))}
                                </div>
                                <div className="cr-oc-row">
                                    <CrButton icon={<Icons.Search />} onClick={runPre} disabled={pre.state === 'loading' || nodes.length < CR_OC_NODES[0] || nodes.length > CR_OC_NODES[1]}
                                        data-cr-oc-preflight="">{t('ocfs2CheckNodes')}</CrButton>
                                    <span className="cr-muted">{crFill(t(nodes.length === 1 ? 'ocfs2NodesPickedOne' : 'ocfs2NodesPickedN'), { n: nodes.length })}</span>
                                </div>
                                {pre.state === 'loading' && <CrNcState id="oc-pre" kind="loading">{t('ocfs2PreReading')}</CrNcState>}
                                {pre.state === 'error' && <CrNcState id="oc-pre" kind="error">{pre.why}</CrNcState>}
                                {pre.state === 'ok' && !preNow && <CrNcState id="oc-pre" kind="warning">{t('ocfs2PreOld')}</CrNcState>}
                                {preNow && (
                                    <>
                                        {preNow.ok !== true && <CrNcState id="oc-pre-refused" kind="error">{t('ocfs2PreRefused')}</CrNcState>}
                                        <CrOcItems id="preflight" items={preNow.items} />
                                        {needPackages && (
                                            <label className="cr-nn-ack" data-cr-oc-packages="">
                                                <input type="checkbox" checked={packages} onChange={e => setPackages(e.target.checked)} />
                                                <span>{t('ocfs2PackagesConsent')}</span>
                                            </label>
                                        )}
                                    </>
                                )}
                            </div>
                        )}

                        {step === 'lun' && (
                            <div className="cr-oc-stack" data-cr-oc-lun-step="">
                                <p className="cr-muted">{t('ocfs2LunIntro')}</p>
                                <CrOcLunState luns={luns} onRead={readLuns} />
                                {/* nothing to pick: said above the list, which keeps every refused LUN on one line */}
                                {luns.state === 'ok' && luns.rows.length > 0 && !usable.length && (
                                    <CrNcState id="oc-luns-none" kind="warning">
                                        <div className="cr-oc-row">
                                            <span>{t('ocfs2LunNoneLeft')}</span>
                                            <CrButton className="cr-btn-xs" icon={<Icons.RefreshCw />} onClick={readLuns} data-cr-oc-luns-again="">{t('ocfs2LunsAgain')}</CrButton>
                                        </div>
                                    </CrNcState>
                                )}
                                {luns.state === 'ok' && luns.rows.length > 0 && (
                                    <CrOcLunTable id="data" luns={luns.rows} nodes={nodes}
                                        render={l => (
                                            <input type="radio" name="cr-oc-lun" aria-label={l.wwid} data-cr-oc-pick={l.wwid} checked={lun === l.wwid}
                                                disabled={l.eligible !== true} onChange={() => pickLun(l.wwid)} />
                                        )} />
                                )}
                                {luns.state === 'ok' && usable.some(l => l.wwid === lun) && (
                                    <CrOcArrayField lun={usable.find(l => l.wwid === lun)} label={t('ocfs2LunArray')} value={lunArray} required onChange={setLunArray} />
                                )}
                                {luns.state === 'ok' && (usable.length > 0 || !luns.rows.length) && (
                                    <div className="cr-oc-row">
                                        <CrButton icon={<Icons.RefreshCw />} onClick={readLuns} data-cr-oc-luns-again="">{t('ocfs2LunsAgain')}</CrButton>
                                    </div>
                                )}
                            </div>
                        )}

                        {step === 'options' && (
                            <div className="cr-oc-stack" data-cr-oc-options="">
                                <CrNcKv id="oc-first-lun" rows={[{ k: 'wwid', label: t('ocfs2FirstLun'), value: lun, mono: true }]} />
                                <CrOcStoreOptions opt={opt} set={set} nodes={nodes.length} withSlots
                                    lunSize={(luns.rows.find(l => l.wwid === lun) || {}).size_bytes} />
                                <h4 className="cr-nn-sub">{t('ocfs2DomainOptions')}</h4>
                                <label className="cr-nn-ack" data-cr-oc-opt="aio_autofix">
                                    <input type="checkbox" checked={opt.aio_autofix} onChange={e => set('aio_autofix', e.target.checked)} />
                                    <span><span className="cr-strong">{t('ocfs2AioAuto')}</span><span className="cr-oc-explain">{t('ocfs2AioAutoHint')}</span></span>
                                </label>
                                <label className="cr-nn-ack" data-cr-oc-opt="ha_maintenance">
                                    <input type="checkbox" checked={opt.ha_maintenance} onChange={e => set('ha_maintenance', e.target.checked)} />
                                    <span><span className="cr-strong">{t('ocfs2HaMaint')}</span><span className="cr-oc-explain">{t('ocfs2HaMaintHint')}</span></span>
                                </label>
                                <CrOcIoUring />
                            </div>
                        )}

                        {step === 'domain' && (
                            <div className="cr-oc-stack" data-cr-oc-domain-step="">
                                <div className="cr-nc-form">
                                    <CrNcField id="oc-name" label={t('ocfs2DisplayName')} hint={crOcText(name) ? t('ocfs2DisplayNameHint') : t('ocfs2TextBad')}
                                        hintTone={crOcText(name) ? undefined : 'error'}>
                                        <input id="cr-nc-oc-name" type="text" className="cr-input" value={name} maxLength={CR_OC_TEXT_MAX}
                                            onChange={e => setName(e.target.value)} data-cr-oc-field="name" />
                                    </CrNcField>
                                    <CrNcKv id="oc-domain-nodes" rows={[{ k: 'nodes', label: t('nodes'), value: nodes.join(', '), mono: true },
                                                                       { k: 'lun', label: t('ocfs2FirstLun'), value: lun, mono: true }]} />
                                </div>
                                <h4 className="cr-nn-sub">{crFill(t('ocfs2HbTitle'), { max: CR_OC_HB[1] })}</h4>
                                <p className="cr-muted">{t('ocfs2HbIntro')}</p>
                                <CrOcLunState luns={luns} onRead={readLuns} />
                                {luns.state === 'ok' && luns.rows.length > 0 && (
                                    <CrOcLunTable id="hb" luns={luns.rows} nodes={nodes}
                                        render={l => (
                                            <input type="checkbox" aria-label={l.wwid} data-cr-oc-hb={l.wwid} checked={hb.some(h => h.wwid === l.wwid)}
                                                disabled={!hb.some(h => h.wwid === l.wwid) && (l.eligible !== true || l.wwid === lun || hb.length >= CR_OC_HB[1])}
                                                onChange={e => toggleHb(l.wwid, e.target.checked)} />
                                        )}
                                        extra={l => (l.wwid === lun ? <span data-cr-oc-hb-data=""> <CrBadge tone="info" dot={false}>{t('ocfs2HbIsData')}</CrBadge></span> : null)} />
                                )}
                                {/* the array of each heartbeat LUN picked, in the order they were picked */}
                                {luns.state === 'ok' && hb.map((h, i) => {
                                    const l = luns.rows.find(x => x.wwid === h.wwid);
                                    return l ? <CrOcArrayField key={h.wwid} lun={l} label={crFill(t('ocfs2ArrayLabel'), { n: i + 1 })} value={h.array} required
                                        onChange={v => labelHb(h.wwid, v)} /> : null;
                                })}
                                {luns.state === 'ok' && (
                                    <div className="cr-oc-row">
                                        <CrButton icon={<Icons.RefreshCw />} onClick={readLuns} data-cr-oc-luns-again="">{t('ocfs2LunsAgain')}</CrButton>
                                        {suggestNew && <CrButton onClick={takeSuggested} data-cr-oc-hb-suggested="">{t('ocfs2HbSuggested')}</CrButton>}
                                    </div>
                                )}
                                {few && (
                                    <div className="cr-oc-stack" data-cr-oc-single="">
                                        <CrNcState id="oc-single" kind="warning">{t('ocfs2RegionsSingle')}</CrNcState>
                                        <label className="cr-nn-ack cr-oc-ack" data-cr-oc-single-ack="">
                                            <input type="checkbox" checked={single} onChange={e => setSingle(e.target.checked)} />
                                            <span>{t('ocfs2SingleRegionAck')}</span>
                                        </label>
                                    </div>
                                )}
                                <div className="cr-nc-form">
                                    <CrNcField id="oc-target" label={t('ocfs2RegionTarget')}
                                        hint={t(arrayKeys.length === 2 ? 'ocfs2RegionTargetHintTwo' : 'ocfs2RegionTargetHint')}>
                                        <select id="cr-nc-oc-target" className="cr-select" value={target} onChange={e => setTarget(parseInt(e.target.value, 10))}
                                            data-cr-oc-field="region_target">
                                            {dflt.region_targets.map(n => <option key={n} value={n}>{crFill(t('ocfs2RegionTargetN'), { n, k: crOcTolerance(n) })}</option>)}
                                        </select>
                                    </CrNcField>
                                    {askPrimary && (
                                        <CrNcField id="oc-primary" label={t(even ? 'ocfs2PrimaryArrayLarger' : 'ocfs2PrimaryArray')}
                                            hint={t(even ? 'ocfs2PrimaryArrayEvenHint' : 'ocfs2PlacementTieBreaker')}>
                                            <select id="cr-nc-oc-primary" className="cr-select" value={primary} onChange={e => setPrimary(e.target.value)}
                                                data-cr-oc-field="primary_array">
                                                <option value="">{t('ocfs2PrimaryArrayAuto')}</option>
                                                {arrayKeys.map(k => <option key={k} value={k}>{arrayName(k)}</option>)}
                                                {primary !== '' && !arrayKeys.includes(primary) && <option value={primary}>{primary}</option>}
                                            </select>
                                        </CrNcField>
                                    )}
                                </div>
                                {askAck && (
                                    <label className="cr-nn-ack cr-oc-ack" data-cr-oc-ack="">
                                        <input type="checkbox" checked={ack} onChange={e => setAck(e.target.checked)} />
                                        <span>{crOcAckWord(t, ackNames)}</span>
                                    </label>
                                )}
                                {/* the dead time is part of the o2net handshake: fixed while any node runs the domain */}
                                <div className="cr-oc-stack" role="radiogroup" aria-label={t('ocfs2DeadTimeMode')} data-cr-oc-field="dead_time">
                                    <h4 className="cr-nn-sub">{t('ocfs2DeadTimeMode')}</h4>
                                    {CR_OC_DEAD_TIMES.map(m => (
                                        <label key={m} className="cr-nn-ack" data-cr-oc-dead={m} title={t(CR_OC_DEAD_WORD[m][1])}>
                                            <input type="radio" name="cr-oc-dead" checked={dead === m} onChange={() => setDead(m)} />
                                            <span><span className="cr-strong">{t(CR_OC_DEAD_WORD[m][0])}</span>
                                                <span className="cr-oc-explain">{t(crOcLine(CR_OC_DEAD_WORD[m][1]))}</span></span>
                                        </label>
                                    ))}
                                    <CrOcMeans rows={CR_OC_DEAD_TIMES.map(m => CR_OC_DEAD_WORD[m])} />
                                </div>
                                {/* LW Dec 2026 - a pick the last read no longer offers (gone, or not eligible now) blocks
                                    the check: it is named here and goes with one click, it is never picked again */}
                                {luns.state === 'ok' && hbGone.length > 0 && (
                                    <CrNcState id="oc-hb-gone" kind="warning" data-cr-oc-hb-gone={hbGone.join(' ')}>
                                        <span>{crFill(t('ocfs2HbGone'), { list: hbGone.join(', ') })}</span>{' '}
                                        <CrButton className="cr-btn-xs" onClick={dropGone} data-cr-oc-hb-drop="">{t('ocfs2HbDropGone')}</CrButton>
                                    </CrNcState>
                                )}
                                {hb.length > 0 && !hbOk && <p className="cr-nc-hint cr-nc-hint-warning">{t('ocfs2HbNeed')}</p>}
                                <div className="cr-oc-row">
                                    <CrButton icon={<Icons.Activity />} onClick={runCheck} disabled={!hbOk || (few && !single) || !crOcText(name) || check.state === 'loading'}
                                        data-cr-oc-check="">{t('ocfs2CheckDomain')}</CrButton>
                                    {check.state === 'ok' && !checkNow && <span className="cr-muted">{t('ocfs2CheckOld')}</span>}
                                </div>
                                {check.state === 'loading' && <CrNcState id="oc-check" kind="loading">{t('ocfs2PlanReading')}</CrNcState>}
                                {check.state === 'error' && check.key === checkKey && <CrNcState id="oc-check" kind="error">{check.why}</CrNcState>}
                                {checkNow && <CrOcPlanView op="domain-create" plan={checkNow} compact />}
                            </div>
                        )}

                        {step === 'kernel' && (
                            <div className="cr-oc-stack" data-cr-oc-kernel-step="">
                                <CrNcState id="oc-kq-notice" kind="warning" data-cr-oc-kq-notice="">{t('ocfs2KqNotice')}</CrNcState>
                                {kRows.length > 0 ? <CrOcKernelTable id="wizard" rows={kRows} />
                                    : <p className="cr-muted" data-cr-oc-kq-unread="">{t('ocfs2KqNotRead')}</p>}
                                {unchecked ? (
                                    <div className="cr-oc-stack" data-cr-oc-kq-unchecked="">
                                        <CrNcState id="oc-kq-unchecked" kind="warning">
                                            <p>{t('ocfs2KqUnchecked')}</p>
                                            <CrOcKqHow />
                                        </CrNcState>
                                        <div className="cr-oc-stack" role="radiogroup" aria-label={t('ocfs2KqWhen')} data-cr-oc-field="kernel_check">
                                            <label className="cr-nn-ack" data-cr-oc-kq-when="after">
                                                <input type="radio" name="cr-oc-kq-when" checked={kcheck === 'after'} onChange={() => setKcheck('after')} />
                                                <span><span className="cr-strong">{t('ocfs2KqAfter')}</span>
                                                    <span className="cr-oc-explain">{kNode.node ? crFill(t('ocfs2KqAfterOn'), { node: kNode.node })
                                                        : kWhy ? crFill(t('ocfs2KqAfterNone'), { why: kWhy }) : t('ocfs2KqAfterHint')}</span></span>
                                            </label>
                                            <label className="cr-nn-ack" data-cr-oc-kq-when="later">
                                                <input type="radio" name="cr-oc-kq-when" checked={kcheck === 'later'} onChange={() => setKcheck('later')} />
                                                <span><span className="cr-strong">{t('ocfs2KqLater')}</span>
                                                    <span className="cr-oc-explain">{t('ocfs2KqLaterHint')}</span></span>
                                            </label>
                                        </div>
                                        {!kAfter && (
                                            <label className="cr-nn-ack cr-oc-ack" data-cr-oc-kq-ack="">
                                                <input type="checkbox" checked={kAck} onChange={e => setKAck(e.target.checked)} />
                                                <span>{t('ocfs2KqLaterAck')}</span>
                                            </label>
                                        )}
                                    </div>
                                ) : <p className="cr-muted" data-cr-oc-kq-checked="">{t('ocfs2KqAllChecked')}</p>}
                                <label className="cr-nn-ack" data-cr-oc-field="kernel_pin_guard">
                                    <input type="checkbox" checked={guard} onChange={e => setGuard(e.target.checked)} />
                                    <span><span className="cr-strong">{t('ocfs2KqGuard')}</span><span className="cr-oc-explain">{t('ocfs2KqGuardHint')}</span></span>
                                </label>
                            </div>
                        )}

                        {(step === 'plan' || step === 'job') && (
                            <CrOcFlow key="domain" clusterId={clusterId} op="domain-create" form={domainForm}
                                intro={(
                                    <>
                                        <p className="cr-muted">{t('ocfs2DomainPlanIntro')}</p>
                                        {unchecked && kAfter && (
                                            <p className="cr-muted" data-cr-oc-kq-after="">{crFill(t('ocfs2KqAfterStarts'), { node: kNode.node })}</p>
                                        )}
                                    </>
                                )}
                                onBusy={setBusy} onJob={() => setStep('job')} onEnd={(j) => { if (onChanged) onChanged(j); }} />
                        )}
                    </div>
                </CrUpdDialog>
            );
        }

        // --- the dialogs of an existing domain ------------------------------------------------------

        // a new datastore from a free LUN, or one already formatted for this domain taken over
        function CrOcStoreDialog({ clusterId, d, mode, defaults, onClose, onChanged }) {
            const { t } = useTranslation();
            const nodes = Object.keys(d.nodes || {}).sort(crCompare);
            const op = mode === 'import' ? 'datastore-import' : 'datastore-create';
            const withSlots = op === 'datastore-create';
            const keep = op === 'datastore-import';
            const dflt = useMemo(() => crOcDefaults(defaults), []);
            const [step, setStep] = useState('lun');
            const [lun, setLun] = useState('');
            // the nodes the domain was planned for, and the slots they need, as a start
            const [opt, setOpt] = useState(() => {
                const plan = crOcPlanStored(d, nodes.length);
                return { storeid: '', plan_nodes: String(plan), slots: String(crOcSlotsFor(nodes.length, plan)), snapshot_mode: dflt.snapshot_mode,
                         preallocation: keep ? '' : dflt.preallocation, guest_trim: dflt.guest_trim,
                         space_reclaim: dflt.space_reclaim, array: '', region_pref: 'auto', placement_ack: false, thin_ack: false };
            });
            const [busy, setBusy] = useState(false);
            const { luns, read } = useCrOcLuns(clusterId, nodes);
            const set = (k, v) => setOpt(o => crOcStoreSet(o, k, v));
            // opened on a click: its one read of the LUNs. A status that could not read the
            // domain lists no nodes, and a LUN read over no nodes is no answer
            useEffect(() => { if (nodes.length) read(); }, []);
            // an import takes a LUN that carries an OCFS2: the plan says whether it is this domain's
            const shown = mode === 'import' ? luns.rows.filter(l => crOcList(l.refusals).some(i => i.code === 'lun_has_ocfs2')) : luns.rows;
            const pickable = (l) => (mode === 'import' ? true : l.eligible === true);
            const pickLun = (l) => { setLun(l.wwid); set('array', crOcArrayOf(l).label); };
            const form = { wwid: lun, storeid: opt.storeid, snapshot_mode: opt.snapshot_mode, preallocation: opt.preallocation,
                           guest_trim: opt.guest_trim, space_reclaim: opt.space_reclaim, array: opt.array, region_pref: opt.region_pref,
                           plan_nodes: crOcPlanOf(opt.plan_nodes, nodes.length), placement_ack: opt.placement_ack, thin_ack: opt.thin_ack,
                           ...(withSlots ? { slots: parseInt(opt.slots, 10) } : {}) };
            // a pick counts while the last read offers it: a read again can take it away
            const lunOk = !!lun && luns.state === 'ok' && shown.some(l => l.wwid === lun && pickable(l));
            const picked = shown.find(l => l.wwid === lun) || { wwid: lun };
            // the array may stay empty: the plan then goes by what PegaProx detected
            const arrayOk = opt.array.trim() === '' || crOcLabel(opt.array);
            const next = { lun: lunOk && 'options', options: lunOk && arrayOk && crOcStoreOk(opt, nodes.length, withSlots, keep) && 'plan' }[step];
            const title = crFill(t(mode === 'import' ? 'ocfs2ImportTitle' : 'ocfs2AddTitle'), { domain: d.display_name || d.domain });
            return (
                <CrUpdDialog id={`oc-${op}`} title={title} wide sticky busy={busy} onCancel={onClose}
                    footer={(
                        <>
                            <CrButton onClick={onClose} disabled={busy} data-cr-oc-dialog-close={op}>{t(step === 'job' ? 'close' : 'cancel')}</CrButton>
                            {step === 'options' && <CrButton icon={<Icons.ArrowLeft />} onClick={() => setStep('lun')}>{t('back')}</CrButton>}
                            {step === 'plan' && !busy && <CrButton icon={<Icons.ArrowLeft />} onClick={() => setStep('options')} data-cr-oc-back="">{t('back')}</CrButton>}
                            {(step === 'lun' || step === 'options') && (
                                <CrButton variant="primary" onClick={() => next && setStep(next)} disabled={!next} data-cr-oc-next={step}>{t('next')}</CrButton>
                            )}
                        </>
                    )}>
                    <div className="cr-oc-stack" data-cr-oc-store-dialog={mode}>
                        <CrOcSteps steps={['lun', 'options', 'plan', 'job']} at={step} />
                        {step === 'lun' && (
                            <>
                                <p className="cr-muted">{t(mode === 'import' ? 'ocfs2ImportIntro' : 'ocfs2LunIntro')}</p>
                                {nodes.length ? <CrOcLunState luns={luns} onRead={read} />
                                    : <CrNcState id="oc-luns" kind="error">{t('ocfs2DomainNodesUnknown')}</CrNcState>}
                                {luns.state === 'ok' && luns.rows.length > 0 && !shown.length && <CrNcState id="oc-import-none" kind="warning">{t('ocfs2ImportNone')}</CrNcState>}
                                {/* nothing to pick: said above the list, which keeps every refused LUN on one line */}
                                {luns.state === 'ok' && shown.length > 0 && !shown.some(pickable) && (
                                    <CrNcState id="oc-luns-none" kind="warning">
                                        <div className="cr-oc-row">
                                            <span>{t('ocfs2LunNoneFree')}</span>
                                            <CrButton className="cr-btn-xs" icon={<Icons.RefreshCw />} onClick={read}>{t('ocfs2LunsAgain')}</CrButton>
                                        </div>
                                    </CrNcState>
                                )}
                                {shown.length > 0 && (
                                    <CrOcLunTable id={mode} luns={shown} nodes={nodes}
                                        render={l => (
                                            <input type="radio" name="cr-oc-store-lun" aria-label={l.wwid} data-cr-oc-pick={l.wwid} checked={lun === l.wwid}
                                                disabled={!pickable(l)} onChange={() => pickLun(l)} />
                                        )} />
                                )}
                                {luns.state === 'ok' && (!shown.length || shown.some(pickable)) && (
                                    <div className="cr-oc-row">
                                        <CrButton icon={<Icons.RefreshCw />} onClick={read}>{t('ocfs2LunsAgain')}</CrButton>
                                    </div>
                                )}
                            </>
                        )}
                        {step === 'options' && (
                            <>
                                <CrNcKv id="oc-store-lun" rows={[{ k: 'wwid', label: t('ocfs2Wwid'), value: lun, mono: true }]} />
                                <CrOcArrayField lun={picked} label={t('ocfs2LunArray')} value={opt.array} onChange={v => set('array', v)} />
                                <CrOcStoreOptions opt={opt} set={set} nodes={nodes.length} withSlots={withSlots} keep={keep}
                                    lunSize={Number.isFinite(picked.size_bytes) ? picked.size_bytes : undefined} />
                                <div className="cr-nc-form">
                                    <CrNcField id="oc-region-pref" label={t('ocfs2RegionPref')} hint={t('ocfs2RegionPrefHint')}>
                                        <select id="cr-nc-oc-region-pref" className="cr-select" value={opt.region_pref} onChange={e => set('region_pref', e.target.value)}
                                            data-cr-oc-field="region_pref">
                                            {CR_OC_PREFS.map(p => <option key={p} value={p}>{t(CR_OC_PREF_WORD[p])}</option>)}
                                        </select>
                                    </CrNcField>
                                </div>
                                <CrOcIoUring />
                            </>
                        )}
                        {(step === 'plan' || step === 'job') && (
                            <CrOcFlow key={JSON.stringify(form)} clusterId={clusterId} op={op} form={form} onBusy={setBusy} onJob={() => setStep('job')}
                                extra={(plan, sending) => <CrOcAck plan={plan} on={opt.placement_ack} busy={sending} onChange={v => set('placement_ack', v)} />}
                                onEnd={(j) => { if (onChanged) onChanged(j); }} />
                        )}
                    </div>
                </CrUpdDialog>
            );
        }

        // remove a datastore. Its LUN may carry a heartbeat region: the plan says whether the region
        // moves to another LUN or goes; where o2cb holds it (3 regions or fewer with anything
        // mounted) the LUN can stay as a heartbeat LUN of the domain, or a heartbeat LUN is added first
        function CrOcRemoveStoreDialog({ clusterId, d, ds, onOpen, onClose, onChanged }) {
            const { t } = useTranslation();
            const [keep, setKeep] = useState(false);
            const [ack, setAck] = useState(false);
            const [busy, setBusy] = useState(false);
            const [started, setStarted] = useState(false);
            const form = { storeid: ds.storeid, keep_as_heartbeat: keep, placement_ack: ack };
            const hbAdd = !!crOcPart('CrOcHbAddDialog') && !!onOpen;
            const extra = (plan, sending) => {
                const f = plan.facts && typeof plan.facts === 'object' ? plan.facts : {};
                const r = f.regions && typeof f.regions === 'object' ? f.regions : {};
                const codes = crOcList(plan.refusals).map(i => i.code);
                const pinned = codes.includes('region_pinned');
                const outcome = String(f.region_outcome || r.outcome || '');
                const spares = Number.isInteger(r.spares_needed) && r.spares_needed > 0 ? r.spares_needed : 0;
                return (
                    <div className="cr-oc-stack" data-cr-oc-remove-region={outcome}>
                        {outcome === 'moved' && <CrNcState id="oc-region-moved" kind="info">{crFill(t('ocfs2RemoveStoreRegionMoved'), { lun: crOcWwids(r.add)[0] || '?' })}</CrNcState>}
                        {outcome === 'removed' && <CrNcState id="oc-region-removed" kind="info">{t('ocfs2RemoveStoreRegionRemoved')}</CrNcState>}
                        {pinned && <p className="cr-nc-hint cr-nc-hint-warning" data-cr-oc-pinned="">{crFill(t('ocfs2RemoveStorePinned'), { n: spares || 1 })}</p>}
                        {(pinned || codes.includes('last_region') || keep) && (
                            <label className="cr-nn-ack cr-oc-ack" data-cr-oc-keep="">
                                <input type="checkbox" checked={keep} disabled={sending} onChange={e => setKeep(e.target.checked)} />
                                <span><span className="cr-strong">{t('ocfs2RemoveStoreKeep')}</span><span className="cr-oc-explain">{t('ocfs2RemoveStoreKeepHint')}</span></span>
                            </label>
                        )}
                        {pinned && hbAdd && (
                            <div className="cr-oc-row">
                                <CrButton icon={<Icons.Plus />} disabled={sending} onClick={() => onOpen({ kind: 'ops', part: 'CrOcHbAddDialog', d })}
                                    data-cr-oc-hb-add-first="">{t('ocfs2HbAdd')}</CrButton>
                            </div>
                        )}
                        <CrOcAck plan={plan} on={ack} busy={sending} onChange={setAck} />
                    </div>
                );
            };
            return (
                <CrUpdDialog id="oc-datastore-delete" title={crFill(t('ocfs2RemoveStoreTitle'), { name: ds.storeid })} wide busy={busy} onCancel={onClose}
                    footer={<CrButton onClick={onClose} disabled={busy} data-cr-oc-dialog-close="datastore-delete">{t(started ? 'close' : 'cancel')}</CrButton>}>
                    <CrOcFlow key={JSON.stringify(form)} clusterId={clusterId} op="datastore-delete" form={form}
                        intro={<p className="cr-muted">{t('ocfs2RemoveStoreIntro')}</p>} extra={extra}
                        onBusy={setBusy} onJob={() => setStarted(true)} onEnd={(j) => { if (onChanged) onChanged(j); }} />
                </CrUpdDialog>
            );
        }

        // the writes that need nothing but their plan: remove the domain or a node, mount a
        // datastore where it is missing or bring it back from an offline hold, bring the node
        // scripts up to date, let a node back in after a stale maintenance mark, move every disk
        // off a datastore, and finish a node or region change that stopped half way
        const CR_OC_SIMPLE = {
            'domain-delete': { title: 'ocfs2RemoveDomainTitle', intro: 'ocfs2RemoveDomainIntro' },
            'datastore-mount': { title: 'ocfs2MountTitle', intro: 'ocfs2MountIntro' },
            'scripts-update': { title: 'ocfs2ScriptsTitle', intro: 'ocfs2ScriptsIntro' },
            'node-remove': { title: 'ocfs2RemoveNodeTitle', intro: 'ocfs2RemoveNodeIntro' },
            'node-dead': { title: 'ocfs2DeadNodeTitle', intro: 'ocfs2DeadNodeIntro' },
            'maint-rejoin': { title: 'ocfs2RejoinTitle', intro: 'ocfs2RejoinIntro' },
            'datastore-evacuate': { title: 'ocfs2EvacuateTitle', intro: 'ocfs2EvacuateIntro' },
            'node-add': { title: 'ocfs2AddNodeFinishTitle', intro: 'ocfs2ChangeFinishIntro' },
            'regions-apply': { title: 'ocfs2RegionsFinishTitle', intro: 'ocfs2ChangeFinishIntro' },
            'vm-guard': { title: 'ocfs2VmGuardTitle', intro: 'ocfs2VmGuardIntro' },
        };

        // texts: { title, intro, warn } in place of CR_OC_SIMPLE's, for the same op in another case
        function CrOcSimpleDialog({ clusterId, op, form, label, texts, onClose, onChanged }) {
            const { t } = useTranslation();
            const [busy, setBusy] = useState(false);
            const [started, setStarted] = useState(false);
            const k = texts || CR_OC_SIMPLE[op];
            return (
                <CrUpdDialog id={`oc-${op}`} title={crFill(t(k.title), { name: label || '' })} wide={CR_OC_WIDE.includes(op)} busy={busy} onCancel={onClose}
                    footer={<CrButton onClick={onClose} disabled={busy} data-cr-oc-dialog-close={op}>{t(started ? 'close' : 'cancel')}</CrButton>}>
                    <CrOcFlow clusterId={clusterId} op={op} form={form}
                        intro={(
                            <>
                                <p className="cr-muted">{t(k.intro)}</p>
                                {k.warn && <CrNcState id={`oc-warn-${op}`} kind="warning">{t(k.warn)}</CrNcState>}
                            </>
                        )}
                        onBusy={setBusy} onJob={() => setStarted(true)} onEnd={(j) => { if (onChanged) onChanged(j); }} />
                </CrUpdDialog>
            );
        }

        // another dead time for a domain. It is part of the handshake of the nodes, so the job takes
        // the domain down on every node and back up; the plan refuses while a guest runs on it, and
        // the fast one may want its word typed. A change of the pick plans again
        function CrOcDeadTimeDialog({ clusterId, d, onClose, onChanged }) {
            const { t } = useTranslation();
            const now = crOcDeadTimeOf(d);
            const [mode, setMode] = useState(now && now.mode === 'fast' ? 'standard' : 'fast');
            const [busy, setBusy] = useState(false);
            const [started, setStarted] = useState(false);
            return (
                <CrUpdDialog id="oc-dead-time" title={crFill(t('ocfs2DeadTimeChangeTitle'), { name: d.display_name || d.domain })}
                    busy={busy} onCancel={onClose}
                    footer={<CrButton onClick={onClose} disabled={busy} data-cr-oc-dialog-close="dead-time">{t(started ? 'close' : 'cancel')}</CrButton>}>
                    <div className="cr-oc-stack">
                        <div className="cr-oc-stack" role="radiogroup" aria-label={t('ocfs2DeadTimeMode')} data-cr-oc-field="dead_time">
                            {CR_OC_DEAD_TIMES.map(m => (
                                <label key={m} className="cr-nn-ack" data-cr-oc-dead={m} title={t(CR_OC_DEAD_WORD[m][1])}>
                                    <input type="radio" name="cr-oc-dead-change" checked={mode === m} disabled={busy || started}
                                        onChange={() => setMode(m)} />
                                    <span><span className="cr-strong">{t(CR_OC_DEAD_WORD[m][0])}</span>
                                        <span className="cr-oc-explain">{t(crOcLine(CR_OC_DEAD_WORD[m][1]))}</span></span>
                                </label>
                            ))}
                            <CrOcMeans rows={CR_OC_DEAD_TIMES.map(m => CR_OC_DEAD_WORD[m])} />
                        </div>
                        <CrOcFlow key={mode} clusterId={clusterId} op="dead-time" form={{ dead_time: mode }}
                            intro={<p className="cr-muted">{t('ocfs2DeadTimeChangeIntro')}</p>}
                            onBusy={setBusy} onJob={() => setStarted(true)} onEnd={(j) => { if (onChanged) onChanged(j); }} />
                    </div>
                </CrUpdDialog>
            );
        }

        // one guest of aio.pending: its drives on io_uring, the ones that wait for a stop and start,
        // and why the auto-fix left a drive alone
        function CrOcAioGuest({ g }) {
            const { t } = useTranslation();
            const on = crOcDrives(g);
            const wait = crOcWaiting(g);
            const blocked = crOcList(g.blocked).filter(b => typeof b.drive === 'string' && b.drive);
            return (
                <span className="cr-oc-row">
                    <span className="cr-strong">{`${g.vmid}${g.name ? ` ${g.name}` : ''}`}</span>
                    {g.node && <span className="cr-muted">{`@ ${g.node}`}</span>}
                    {on.length > 0 && <span className="cr-mono" data-cr-oc-aio-drives="">{on.join(', ')}</span>}
                    {on.length > 0 && g.running === true && <CrBadge tone="warning">{t('ocfs2NeedsStopStart')}</CrBadge>}
                    {wait.length > 0 && (
                        <span className="cr-mono" data-cr-oc-aio-waiting="">{wait.map(x => `${x} (${t('ocfs2NeedsStopStart')})`).join(', ')}</span>
                    )}
                    {blocked.map(b => <span key={b.drive} className="cr-muted" data-cr-oc-aio-blocked={b.drive}>{`${b.drive}: ${String(b.why || '')}`}</span>)}
                </span>
            );
        }

        // aio=native for the disks the status lists: the guests picked, each with its drives still
        // on io_uring. A guest whose drives all wait for a stop and start has nothing left to send
        function CrOcAioDialog({ clusterId, pending, onClose, onChanged }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [sel, setSel] = useState(() => pending.filter(g => crOcDrives(g).length > 0).map(g => Number(g.vmid)));
            const [busy, setBusy] = useState(false);
            const [why, setWhy] = useState('');
            const [jobId, setJobId] = useState('');
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const guests = crOcFixBody(pending, sel);
            const go = async () => {
                if (busy || jobId || !guests.length) return;
                setBusy(true);
                setWhy('');
                const r = await crOcCall(getAuthHeaders, 'POST', `${crOcBase(clusterId)}/aio-fix`, { guests });
                if (!alive.current) return;
                setBusy(false);
                const id = r.ok ? String(r.data.job_id || '') : '';
                if (CR_OC_JOB_RE.test(id)) setJobId(id);
                else setWhy(r.ok ? t('ocfs2NoJob') : crOcWhy(t, r));
            };
            return (
                <CrUpdDialog id="oc-aio" title={t('ocfs2AioTitle')} busy={busy} onCancel={onClose}
                    footer={(
                        <>
                            <CrButton onClick={onClose} disabled={busy} data-cr-oc-dialog-close="aio">{t(jobId ? 'close' : 'cancel')}</CrButton>
                            {!jobId && <CrButton variant="primary" onClick={go} disabled={busy || !guests.length} data-cr-oc-aio-go="">{t('ocfs2AioGo')}</CrButton>}
                        </>
                    )}>
                    {jobId ? <CrOcJob clusterId={clusterId} jobId={jobId} onEnd={() => { if (onChanged) onChanged(); }} /> : (
                        <div className="cr-oc-stack" data-cr-oc-aio-dialog="">
                            <p className="cr-muted">{t('ocfs2AioIntro')}</p>
                            {pending.map(g => {
                                const can = crOcDrives(g).length > 0;
                                return (
                                    <label key={g.vmid} className="cr-nn-ack" data-cr-oc-aio-guest={g.vmid}>
                                        <input type="checkbox" checked={can && sel.includes(Number(g.vmid))} disabled={busy || !can}
                                            onChange={e => setSel(list => (e.target.checked ? [...list, Number(g.vmid)] : list.filter(v => v !== Number(g.vmid))))} />
                                        <CrOcAioGuest g={g} />
                                    </label>
                                );
                            })}
                            {pending.some(g => g.running === true) && <p className="cr-nc-hint cr-nc-hint-warning">{t('ocfs2AioRunning')}</p>}
                            {why && <CrNcState id="oc-aio-send" kind="error">{why}</CrNcState>}
                        </div>
                    )}
                </CrUpdDialog>
            );
        }

        function CrOcJobDialog({ clusterId, jobId, onClose, onChanged }) {
            const { t } = useTranslation();
            return (
                <CrUpdDialog id="oc-job" title={t('ocfs2JobTitle')} wide onCancel={onClose} footer={<CrButton onClick={onClose} data-cr-oc-dialog-close="job">{t('close')}</CrButton>}>
                    <CrOcJob clusterId={clusterId} jobId={jobId} onEnd={(j) => { if (onChanged) onChanged(j); }} />
                </CrUpdDialog>
            );
        }

        // the options of one datastore: its fill limit and overcommit warning (database values,
        // taken with the switch off as well), the space allocation of its new disks, guest TRIM and
        // the daily reclamation (PUT .../options; the reclamation file lives on the nodes, so a
        // change of it comes back as a job), the write barriers (a job too: the fstab line, then a
        // remount of each node) and whether its LUN may carry a heartbeat region (PUT
        // /luns/<wwid>). Only what was changed here goes out; a save without a job closes the
        // dialog and the status shows it. preset: edits it opens with (Write barriers on)
        function CrOcStoreOptionsDialog({ clusterId, d, ds, gate, defaults, preset, onClose, onChanged }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const s = crOcStore(d, ds);
            // LW Dec 2026 - what a save took already counts as stored here: a retry of the part that failed
            // sends that part only, not the values the dialog opened on
            const [committed, setCommitted] = useState({});
            const stored = { ...crOcStoredOptions(s), ...committed };
            const storedPref = CR_OC_PREFS.includes(s.region_pref) ? s.region_pref : 'auto';
            const wwid = typeof s.wwid === 'string' && CR_OC_WWID_RE.test(s.wwid) ? s.wwid : '';
            const [edits, setEdits] = useState(() => (preset && typeof preset === 'object' && preset.write_barrier === true ? { write_barrier: true } : {}));
            const [fill, setFill] = useState(stored.fill_limit == null ? '' : String(stored.fill_limit));
            const [over, setOver] = useState(stored.overcommit_warn == null ? '' : String(stored.overcommit_warn));
            const [pref, setPref] = useState(storedPref);
            const [thinAck, setThinAck] = useState(false);
            const [barrierAck, setBarrierAck] = useState(false);
            const [busy, setBusy] = useState(false);
            const [why, setWhy] = useState('');
            const [jobId, setJobId] = useState('');
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const fillNum = /^\s*[0-9]{2}\s*$/.test(fill) ? parseInt(fill, 10) : NaN;
            const fillValid = fill.trim() === '' || (fillNum >= CR_OC_FILL[0] && fillNum <= CR_OC_FILL[1]);
            // empty takes the warning away
            const overNum = /^\s*[0-9]{1,4}\s*$/.test(over) ? parseInt(over, 10) : NaN;
            const overValid = over.trim() === '' || (overNum >= CR_OC_OVERCOMMIT[0] && overNum <= CR_OC_OVERCOMMIT[1]);
            const draft = { ...stored, ...edits };
            // an emptied fill limit goes back to the server's default: the route takes a number only
            const fillBack = defaults && Number.isInteger(defaults.fill_limit) ? defaults.fill_limit : null;
            const fillOut = fill.trim() === '' ? fillBack : fillNum;
            const body = crOcStoreOptionsBody({ ...(gate.config ? edits : {}), ...(gate.fill && fillValid && fillOut !== null ? { fill_limit: fillOut } : {}),
                                                ...(gate.fill && overValid ? { overcommit_warn: over.trim() === '' ? null : overNum } : {}) }, stored);
            // a change to thin goes out with the admin's word for it, or not at all
            const thin = body.preallocation === 'off';
            if (thin && thinAck) body.thin_ack = true;
            // write barriers on once more where the last look saw a node without them: the route
            // remounts those. Off goes out with the word; a datastore without them takes the word alone
            const lacking = crOcBarrierNodes(s, false);
            const again = gate.config && edits.write_barrier === true && stored.write_barrier === true && lacking.length > 0;
            if (again) body.write_barrier = true;
            // and off once more where it saw a node with them (a remount an earlier job did not do), with the
            // word again; before the word is kept, the word alone does that
            const holding = crOcBarrierNodes(s, true);
            const offOffered = gate.config && draft.write_barrier !== true && stored.write_barrier !== true && stored.barrier_ack === true
                && holding.length > 0;
            const offAgain = offOffered && edits.write_barrier === false;
            if (offAgain) body.write_barrier = false;
            const barrierOff = draft.write_barrier !== true;
            const barrierAsk = gate.config && barrierOff && (stored.write_barrier === true || stored.barrier_ack !== true || offAgain);
            if (barrierAsk && barrierAck) {
                body.write_barrier = false;
                body.barrier_ack = true;
            }
            const prefChanged = gate.config && wwid !== '' && pref !== storedPref;
            const changed = Object.keys(body).length > 0 || prefChanged;
            const ackOk = (!thin || thinAck) && !(body.write_barrier === false && body.barrier_ack !== true);
            const chain = s.snapshot_mode === 'volume-chain';
            const modes = CR_OC_PREALLOC.concat(stored.preallocation && !CR_OC_PREALLOC.includes(stored.preallocation) && CR_OC_PREALLOC_WORD[stored.preallocation]
                ? [stored.preallocation] : []);
            const edit = (k, v) => setEdits(x => ({ ...x, [k]: v }));
            // an empty fill limit is the server's default, an empty warning none
            const fillDefault = defaults && Number.isInteger(defaults.fill_limit) ? crFill(t('ocfs2DefaultIs'), { v: defaults.fill_limit }) : t('ocfs2DefaultWord');

            const save = async () => {
                if (!changed || busy || !fillValid || !overValid || !ackOk) return;
                setBusy(true);
                setWhy('');
                let id = '';
                const sent = Object.keys(body).length > 0;
                if (sent) {
                    const r = await crOcCall(getAuthHeaders, 'PUT', `${crOcBase(clusterId)}/datastores/${encodeURIComponent(ds.storeid)}/options`, body);
                    if (!alive.current) return;
                    // LW Dec 2026 - the reclamation job starts first: a refusal of another option (the
                    // preallocation) comes with its id, and the job runs on. Its log is followed next to the
                    // error; whether the change took is the job's to say
                    const started = r.data && typeof r.data === 'object' ? String(r.data.job_id || '') : '';
                    if (!r.ok) {
                        setBusy(false);
                        setWhy(crOcWhy(t, r));
                        if (CR_OC_JOB_RE.test(started)) {
                            setJobId(started);
                            if (onChanged) onChanged();
                        }
                        return;
                    }
                    id = String(r.data.job_id || '');
                    const took = { ...body };
                    delete took.thin_ack;
                    if (took.write_barrier === true) took.barrier_ack = false;
                    setCommitted(c => ({ ...c, ...took }));
                }
                if (prefChanged) {
                    const r = await crOcCall(getAuthHeaders, 'PUT', `${crOcBase(clusterId)}/luns/${encodeURIComponent(wwid)}`, { region_pref: pref });
                    if (!alive.current) return;
                    if (!r.ok) {
                        // what the first request saved stays saved: say so rather than offer it again
                        setBusy(false);
                        setEdits({});
                        setWhy(sent ? crFill(t('ocfs2DsOptionsHalf'), { why: crOcWhy(t, r) }) : crOcWhy(t, r));
                        // a reclamation the first request started is followed, next to the error
                        if (CR_OC_JOB_RE.test(id)) setJobId(id);
                        if (onChanged) onChanged();
                        return;
                    }
                }
                setBusy(false);
                if (CR_OC_JOB_RE.test(id)) {
                    setJobId(id);
                    if (onChanged) onChanged();
                    return;
                }
                onClose();
            };
            const alloc = (m) => {
                const w = CR_OC_PREALLOC_WORD[m];
                const no = chain && (m === 'falloc' || m === 'full');
                return (
                    <label key={m} className="cr-nn-ack" data-cr-oc-ds-prealloc={m} title={t(w[1])}>
                        <input type="radio" name="cr-oc-ds-prealloc" checked={draft.preallocation === m} disabled={!gate.config || busy || no}
                            onChange={() => edit('preallocation', m)} />
                        <span><span className="cr-strong">{t(w[0])}</span><span className="cr-oc-explain">{t(no ? 'ocfs2PreallocChainNo' : crOcLine(w[1]))}</span></span>
                    </label>
                );
            };
            return (
                <CrUpdDialog id="oc-ds-options" title={crFill(t('ocfs2DsOptionsTitle'), { storeid: ds.storeid })} busy={busy} onCancel={onClose}
                    footer={(
                        <>
                            <CrButton onClick={onClose} disabled={busy} data-cr-oc-dialog-close="ds-options">{t('cancel')}</CrButton>
                            {!jobId && (
                                <CrButton variant="primary" onClick={save} disabled={busy || !changed || !fillValid || !overValid || !ackOk}
                                    data-cr-oc-ds-options-save="">{t('save')}</CrButton>
                            )}
                        </>
                    )}>
                    {jobId ? (
                        <div className="cr-oc-stack" data-cr-oc-ds-options-job={jobId}>
                            <CrOcJob clusterId={clusterId} jobId={jobId} onEnd={() => { if (onChanged) onChanged(); }} />
                            {why && <CrNcState id="oc-ds-options" kind="error">{why}</CrNcState>}
                        </div>
                    ) : (
                        <div className="cr-oc-stack" data-cr-oc-ds-options={ds.storeid}>
                            <div className="cr-nc-form">
                                <CrNcField id="oc-fill" label={t('ocfs2FillLimit')} hintTone={fillValid ? undefined : 'error'}
                                    hint={fillValid ? t('ocfs2FillLimitLine') : crFill(t('ocfs2FillLimitBad'), { min: CR_OC_FILL[0], max: CR_OC_FILL[1] })}>
                                    <input id="cr-nc-oc-fill" type="number" min={CR_OC_FILL[0]} max={CR_OC_FILL[1]} className="cr-input" value={fill}
                                        placeholder={fillDefault} title={t('ocfs2FillLimitIntro')}
                                        disabled={!gate.fill || busy} onChange={e => setFill(e.target.value)} data-cr-oc-field="fill_limit" />
                                </CrNcField>
                                <CrNcField id="oc-overcommit" label={t('ocfs2OvercommitWarn')} hintTone={overValid ? undefined : 'error'}
                                    hint={overValid ? t('ocfs2OvercommitWarnLine')
                                        : crFill(t('ocfs2OvercommitWarnBad'), { min: CR_OC_OVERCOMMIT[0], max: CR_OC_OVERCOMMIT[1] })}>
                                    <input id="cr-nc-oc-overcommit" type="number" min={CR_OC_OVERCOMMIT[0]} max={CR_OC_OVERCOMMIT[1]} className="cr-input"
                                        placeholder={t('ocfs2OvercommitNone')} title={t('ocfs2OvercommitWarnIntro')}
                                        value={over} disabled={!gate.fill || busy} onChange={e => setOver(e.target.value)} data-cr-oc-field="overcommit_warn" />
                                </CrNcField>
                                <CrNcField id="oc-ds-region-pref" label={t('ocfs2RegionPref')} hint={wwid ? t('ocfs2RegionPrefLine') : t('ocfs2RegionPrefUnknown')}>
                                    <select id="cr-nc-oc-ds-region-pref" className="cr-select" value={pref} disabled={!gate.config || busy || !wwid}
                                        onChange={e => setPref(e.target.value)} data-cr-oc-field="region_pref">
                                        {CR_OC_PREFS.map(p => <option key={p} value={p}>{t(CR_OC_PREF_WORD[p])}</option>)}
                                    </select>
                                </CrNcField>
                            </div>
                            <CrOcMeans summary={t('ocfs2AboutTheseLimits')}
                                rows={[['ocfs2FillLimit', 'ocfs2FillLimitIntro'], ['ocfs2OvercommitWarn', 'ocfs2OvercommitWarnIntro'], ['ocfs2RegionPref', 'ocfs2RegionPrefHint']]} />
                            <div className="cr-oc-stack" role="radiogroup" aria-label={t('ocfs2Prealloc')} data-cr-oc-field="preallocation">
                                <h4 className="cr-nn-sub">{t('ocfs2Prealloc')}</h4>
                                {modes.map(alloc)}
                                {thin && <CrOcThinAck on={thinAck} busy={busy} onChange={setThinAck} />}
                                <CrOcMeans rows={modes.map(m => CR_OC_PREALLOC_WORD[m])} />
                                <p className="cr-muted">{t('ocfs2PreallocNewOnly')}</p>
                            </div>
                            <div className="cr-oc-stack" data-cr-oc-field="write_barrier">
                                <h4 className="cr-nn-sub">{t('ocfs2Barrier')}</h4>
                                <label className="cr-nn-ack" title={t('ocfs2BarrierHint')}>
                                    <input type="checkbox" checked={draft.write_barrier === true} disabled={!gate.config || busy}
                                        onChange={e => edit('write_barrier', e.target.checked)} data-cr-oc-barrier-box="" />
                                    <span><span className="cr-strong">{t('ocfs2BarrierOn')}</span><span className="cr-oc-explain">{t('ocfs2BarrierHint')}</span></span>
                                </label>
                                {gate.config && draft.write_barrier === true && stored.write_barrier === true && lacking.length > 0 && (
                                    <label className="cr-nn-ack" data-cr-oc-barrier-again={lacking.join(',')}>
                                        <input type="checkbox" checked={edits.write_barrier === true} disabled={busy}
                                            onChange={e => setEdits(x => { const o = { ...x }; if (e.target.checked) o.write_barrier = true; else delete o.write_barrier; return o; })} />
                                        <span>{crFill(t('ocfs2BarrierAgain'), { nodes: lacking.join(', ') })}</span>
                                    </label>
                                )}
                                {offOffered && (
                                    <label className="cr-nn-ack" data-cr-oc-barrier-again-off={holding.join(',')}>
                                        <input type="checkbox" checked={edits.write_barrier === false} disabled={busy}
                                            onChange={e => setEdits(x => { const o = { ...x }; if (e.target.checked) o.write_barrier = false; else delete o.write_barrier; return o; })} />
                                        <span>{crFill(t('ocfs2BarrierAgainOff'), { nodes: holding.join(', ') })}</span>
                                    </label>
                                )}
                                {barrierAsk && <CrOcBarrierAck on={barrierAck} busy={busy} onChange={setBarrierAck} />}
                            </div>
                            <div className="cr-oc-stack">
                                <label className="cr-nn-ack" data-cr-oc-field="subclusters" title={t('ocfs2SubclustersHint')}>
                                    <input type="checkbox" checked={draft.subclusters === true} disabled={!gate.config || busy}
                                        onChange={e => edit('subclusters', e.target.checked)} />
                                    <span><span className="cr-strong">{t('ocfs2Subclusters')}</span><span className="cr-oc-explain">{t('ocfs2SubclustersLine')}</span></span>
                                </label>
                            </div>
                            <div className="cr-oc-stack">
                                <h4 className="cr-nn-sub">{t('ocfs2SpaceBack')}</h4>
                                <label className="cr-nn-ack" data-cr-oc-field="guest_trim">
                                    <input type="checkbox" checked={draft.guest_trim === true} disabled={!gate.config || busy} onChange={e => edit('guest_trim', e.target.checked)} />
                                    <span><span className="cr-strong">{t('ocfs2GuestTrim')}</span>
                                        <span className="cr-oc-explain">{t(draft.preallocation === 'full' ? 'ocfs2GuestTrimFull' : 'ocfs2GuestTrimHint')}</span></span>
                                </label>
                                <label className="cr-nn-ack" data-cr-oc-field="space_reclaim">
                                    <input type="checkbox" checked={draft.space_reclaim !== 'off'} disabled={!gate.config || busy}
                                        onChange={e => edit('space_reclaim', e.target.checked ? 'daily' : 'off')} />
                                    <span><span className="cr-strong">{t('ocfs2Reclaim')}</span><span className="cr-oc-explain">{t('ocfs2ReclaimHint')}</span></span>
                                </label>
                            </div>
                            {/* the menu offers this dialog with the fill limit's gate, which is the
                                other options' gate with the switch on: off is the only way to miss them */}
                            {!gate.config && <p className="cr-muted" data-cr-oc-ds-options-fill-only="">{t('ocfs2DsOptionsSwitchOff')}</p>}
                            {why && <CrNcState id="oc-ds-options" kind="error">{why}</CrNcState>}
                        </div>
                    )}
                </CrUpdDialog>
            );
        }

        // the options of a managed domain. aio auto-fix, HA coverage and pause on error are database
        // flags (200); HA maintenance lives in domain.conf on the nodes, so a change of it comes back
        // as a job (202)
        function CrOcOptions({ clusterId, d, canWrite, onJob, onChanged }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const stored = { aio_autofix: d.options.aio_autofix === true, ha_maintenance: d.options.ha_maintenance === true,
                             ha_expected: d.options.ha_expected === true, pause_on_error: d.options.pause_on_error === true };
            // the flags changed here, each on its own; a flag nobody touched shows what the last
            // status read stored
            const [edits, setEdits] = useState({});
            const [busy, setBusy] = useState(false);
            const [why, setWhy] = useState('');
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const draft = { ...stored, ...edits };
            const changed = Object.keys(crOcOptionsBody(edits, stored)).length > 0;
            const flip = (k, v) => setEdits(x => ({ ...x, [k]: v }));
            const save = async () => {
                if (!changed || busy || !canWrite) return;
                setBusy(true);
                setWhy('');
                const r = await crOcCall(getAuthHeaders, 'PUT', `${crOcBase(clusterId)}/domain/options`, crOcOptionsBody(edits, stored));
                if (!alive.current) return;
                setBusy(false);
                const id = r.ok ? String(r.data.job_id || '') : '';
                if (r.ok && (CR_OC_JOB_RE.test(id) || r.data.success === true)) {
                    // the boxes show what the server holds again, as the latest status read has it:
                    // the read that follows brings the new value, a change that runs as a job
                    // shows once the job wrote it
                    setEdits({});
                    if (CR_OC_JOB_RE.test(id) && onJob) onJob(id);
                    if (onChanged) onChanged();
                    return;
                }
                setWhy(crOcWhy(t, r));
            };
            const box = (k, word, line, hint) => (
                <label className="cr-nn-ack" data-cr-oc-option={k} title={t(hint)}>
                    <input type="checkbox" checked={draft[k]} disabled={!canWrite || busy} onChange={e => flip(k, e.target.checked)} />
                    <span><span className="cr-strong">{t(word)}</span><span className="cr-oc-explain">{t(line)}</span></span>
                </label>
            );
            const words = { aio_autofix: 'ocfs2AioAuto', ha_maintenance: 'ocfs2HaMaint', ha_expected: 'ocfs2HaExpected', pause_on_error: 'ocfs2PauseOnError' };
            const diff = Object.keys(crOcOptionsBody(edits, stored)).filter(k => words[k]);
            return (
                <CrNcSection id={`oc-options-${d.domain}`} title={t('ocfs2DomainOptions')} desc={t('ocfs2OptionsDesc')} editing={changed}
                    data-cr-oc-options-of={d.domain}>
                    <div className="cr-oc-stack">
                        {box('aio_autofix', 'ocfs2AioAuto', 'ocfs2AioAutoLine', 'ocfs2AioAutoHint')}
                        {box('ha_maintenance', 'ocfs2HaMaint', 'ocfs2HaMaintLine', 'ocfs2HaMaintHint')}
                        {box('ha_expected', 'ocfs2HaExpected', 'ocfs2HaExpectedLine', 'ocfs2HaExpectedHint')}
                        {box('pause_on_error', 'ocfs2PauseOnError', 'ocfs2PauseOnErrorLine', 'ocfs2PauseOnErrorHint')}
                    </div>
                    {why && <CrNcState id="oc-options" kind="error">{why}</CrNcState>}
                    {canWrite && changed && (
                        <CrNcEditBar id={`oc-options-${d.domain}`} count={diff.length} saving={busy} canSave onCancel={() => setEdits({})} onSave={save}
                            saveProps={{ 'data-cr-oc-options-save': '' }}>
                            <CrNcChanges id={`oc-options-${d.domain}`} rows={diff.map(k => ({ k, label: t(words[k]), from: t(stored[k] ? 'ocfs2On' : 'ocfs2Off'),
                                                                                             to: t(draft[k] ? 'ocfs2On' : 'ocfs2Off') }))} />
                        </CrNcEditBar>
                    )}
                </CrNcSection>
            );
        }

        // --- one domain -------------------------------------------------------------------------------

        // controls inside a row that opens on a click keep their clicks and keys. React carries the
        // events of a portal (a menu, a dialog) up its own tree, so this covers those as well
        const crOcCellStop = { onClick: e => e.stopPropagation(), onKeyDown: e => e.stopPropagation() };

        // the actions of a datastore behind one button: a kebab in its row, "Actions" in its panel
        // (label, small) or in a section header (menu, the size of the buttons beside it).
        // The list goes on the page body: the scrolling table would cut it off. A scroll or a resize
        // closes it, as a click beside it does. Where it would run past the bottom of the window it
        // opens above the button, before it shows. An item may be disabled, with a title, and carry
        // data-* attributes (hook) for its button
        function CrOcMenu({ id, items, button = 'kebab' }) {
            const { t } = useTranslation();
            const [at, setAt] = useState(null);
            const btn = useRef(null);
            const box = useRef(null);
            const list = items.filter(Boolean);
            useEffect(() => {
                if (!at) return undefined;
                const shut = () => setAt(null);
                window.addEventListener('scroll', shut, true);
                window.addEventListener('resize', shut);
                return () => { window.removeEventListener('scroll', shut, true); window.removeEventListener('resize', shut); };
            }, [at]);
            React.useLayoutEffect(() => {
                if (!at || at.up || !box.current || !btn.current) return;
                const m = box.current.getBoundingClientRect();
                const r = btn.current.getBoundingClientRect();
                if (m.bottom > window.innerHeight - 8 && r.top - m.height - 4 >= 8) {
                    setAt({ ...at, top: Math.round(r.top - m.height - 4), up: true });
                }
            }, [at]);
            if (!list.length) return null;
            const open = () => {
                const r = btn.current ? btn.current.getBoundingClientRect() : null;
                setAt(r ? { top: Math.round(r.bottom + 4), right: Math.max(8, Math.round(window.innerWidth - r.right)) } : { top: 8, right: 8 });
            };
            const toggle = () => (at ? setAt(null) : open());
            return (
                <span className="cr-menu-anchor" data-cr-oc-menu={id} {...crOcCellStop}>
                    {button === 'label' || button === 'menu' ? (
                        <button type="button" ref={btn} className={`cr-btn cr-btn-default${button === 'label' ? ' cr-btn-xs' : ''}`} aria-haspopup="true"
                            aria-expanded={!!at} onClick={toggle} data-cr-oc-menu-open={id}>
                            {t('actions')}<span className="cr-ico" aria-hidden="true"><Icons.ChevronDown /></span>
                        </button>
                    ) : (
                        <button type="button" ref={btn} className="cr-icon-btn" aria-haspopup="true" aria-expanded={!!at} title={t('moreActions')}
                            aria-label={t('moreActions')} onClick={toggle} data-cr-oc-menu-open={id}>
                            <span className="cr-ico" aria-hidden="true"><Icons.MoreVertical /></span>
                        </button>
                    )}
                    {at && ReactDOM.createPortal(
                        <>
                            <div className="cr-click-away" onClick={() => setAt(null)} />
                            <div ref={box} className="cr-menu cr-oc-menu" role="menu" style={{ top: at.top, right: at.right }} data-cr-oc-menu-of={id}
                                data-cr-oc-menu-up={at.up ? '1' : '0'}
                                onKeyDown={e => { if (e.key === 'Escape') setAt(null); }}>
                                {list.map(it => (
                                    <button key={it.k} type="button" role="menuitem" className={`cr-menu-item${it.danger ? ' cr-oc-menu-danger' : ''}`}
                                        disabled={!!it.disabled} title={it.title} {...(it.hook || {})}
                                        data-cr-oc-action={it.k} onClick={() => { setAt(null); it.onClick(); }}>
                                        {it.icon}<span>{it.label}</span>
                                    </button>
                                ))}
                            </div>
                        </>,
                        document.body
                    )}
                </span>
            );
        }

        // what one datastore shows, in its row and in its panel: how full it is counting the local
        // alloc windows of its nodes (the lock goes by that), what its disks are promised, where it
        // is mounted, and its actions. The disks behind the promise are read from the status cache
        // when their dialog opens, for whoever sees the view
        function crOcStoreView(t, d, raw, gate, mine, onOpen) {
            const ds = crOcStore(d, raw);
            const sid = ds.storeid;
            const mounts = crOcMounts(d, ds);
            const missing = mounts.some(m => m.on === false);
            const fill = crOcFillOf(ds);
            const opts = crOcStoredOptions(ds);
            const prov = crOcProvisionedOf(ds);
            const provAt = prov.at != null ? crFmtDate(prov.at) || '?' : '?';
            const disks = crOcPart('CrOcVolumesDialog') && CR_OC_STOREID_RE.test(sid) && prov.count > 0
                ? () => onOpen({ kind: 'ops', part: 'CrOcVolumesDialog', d, ds: raw }) : null;
            const off = ds.offline && typeof ds.offline === 'object' ? ds.offline : null;
            const region = ds.region === true || Number.isInteger(ds.region);
            const others = (Array.isArray(ds.storages) ? ds.storages : []).filter(s => s !== sid);
            const grown = Number.isFinite(ds.lun_size_bytes) && Number.isFinite(ds.size_bytes) && ds.lun_size_bytes > ds.size_bytes
                ? ds.lun_size_bytes - ds.size_bytes : 0;
            const trim = ds.trim && typeof ds.trim === 'object' ? ds.trim : null;
            const title = fill.effective && Number.isFinite(ds.used_bytes)
                ? crFill(t('ocfs2FillTitle'), { used: crBytes(ds.used_bytes), reserve: fill.reserve != null ? crBytes(fill.reserve) : '?',
                                                 limit: fill.limit != null ? fill.limit : '?' })
                : Number.isFinite(ds.used_bytes) && Number.isFinite(ds.size_bytes) ? `${crBytes(ds.used_bytes)} / ${crBytes(ds.size_bytes)}` : undefined;
            // the items CrOcGrowing shows for this storage: thin disks, and images that still grow
            const risk = crOcList(d.items).filter(i => i.storage === sid && (i.code === 'preallocation_exposes_writes' || i.code === 'images_growing'));
            // a node that runs it without write barriers on an array that caches writes, or the note of
            // the admin's word for that, and a node the last look saw without the barriers its line has;
            // the action opens the options with barriers on
            const barrier = crOcList(d.items).find(i => i.storage === sid && (i.code === 'write_barrier_off' || i.code === 'write_barrier_off_acknowledged')) || null;
            const lacking = crOcBarrierNodes(ds, false);
            const barrierOn = () => onOpen({ kind: 'options', d, ds: raw, preset: { write_barrier: true } });
            const ops = (part) => (crOcPart(part) ? () => onOpen({ kind: 'ops', part, d, ds: raw }) : null);
            const act = (k, when, Icon, label, onClick, danger) => (when && onClick ? { k, icon: <Icon className="w-3.5 h-3.5" />, label, onClick, danger } : null);
            const menu = mine ? [
                act('options', gate.fill, Icons.Settings, t('ocfs2DsOptions'), () => onOpen({ kind: 'options', d, ds: raw })),
                act('barrier', gate.config && (!!barrier || (opts.write_barrier === true && lacking.length > 0)), Icons.Shield, t('ocfs2BarrierTurnOn'), barrierOn),
                act('rescan', gate.grow, Icons.RefreshCw, t('ocfs2Rescan'), ops('CrOcRescanDialog')),
                act('grow', gate.grow && ds.can_grow === true, Icons.Maximize, t('ocfs2Grow'), ops('CrOcGrowDialog')),
                act('slots', gate.config, Icons.Layers, t('ocfs2RaiseSlots'), ops('CrOcSlotsDialog')),
                act('fsck', gate.config && !(off && off.running), Icons.Wrench, t('ocfs2Fsck'), ops('CrOcFsckDialog')),
                act('evacuate', gate.config, Icons.Upload, t('ocfs2Evacuate'),
                    () => onOpen({ kind: 'simple', op: 'datastore-evacuate', form: { storeid: sid }, label: sid })),
                act('remove', gate.remove, Icons.Trash, t('ocfs2Remove'), () => onOpen({ kind: 'remove-store', d, ds: raw }), true),
            ] : [];
            // a datastore held offline comes back through the same mount; one whose last check
            // was not clean only as a release, with storage.config and the password
            const release = !!off && off.clean === false;
            const again = !!off && !off.running && gate.write && (!release || gate.config);
            return { raw, ds, sid, mounts, missing, fill, opts, prov, provAt, disks, off, region, others, grown, trim, title, risk, menu, release, again,
                     barrier, barrierOn };
        }

        // the state of a datastore as badges, the worst tone first, else in this order: locked,
        // thin disks, offline, overcommitted, heartbeat region. hooks: the row marks each one, its
        // panel shows the same without them
        const CR_OC_TONE_RANK = { error: 0, warning: 1, info: 2, neutral: 3 };
        function crOcStateBadges(t, v, hooks) {
            const { fill, prov, off, region, risk, title, barrier } = v;
            const growing = risk.find(i => i.code === 'images_growing');
            // the word sits in a span of its own: a narrow cell cuts it with an ellipsis
            const one = (k, word, tone, el) => ({ k, word, tone,
                                                  el: hooks ? <span key={k} data-cr-oc-badge={k}>{el}</span> : <React.Fragment key={k}>{el}</React.Fragment> });
            const w = (word) => <span className="cr-oc-ell">{word}</span>;
            const offWord = off ? t(off.running ? 'ocfs2FsckRunsShort' : off.reason === 'slots' ? 'ocfs2DatastoreOfflineSlots' : 'ocfs2DatastoreOffline') : '';
            const thinTone = growing && growing.severity === 'critical' ? 'error' : 'warning';
            const overTone = prov.high ? 'warning' : 'info';
            const list = [
                fill.locked && one('locked', t('ocfs2Locked'), 'error', <CrBadge tone="error" title={title}><Icons.Lock className="w-3 h-3" />{w(t('ocfs2Locked'))}</CrBadge>),
                risk.length > 0 && one('thin', t(growing ? 'ocfs2GrowingBadge' : 'ocfs2ThinBadge'), thinTone, (
                    <CrBadge tone={thinTone}
                        title={risk.map(i => (crOcCodeKey(i.code) ? t(crOcCodeKey(i.code)) : String(i.message || i.code))).join('; ')}>
                        {w(t(growing ? 'ocfs2GrowingBadge' : 'ocfs2ThinBadge'))}
                    </CrBadge>
                )),
                off && one('offline', offWord, off.running ? 'info' : 'warning', <CrBadge tone={off.running ? 'info' : 'warning'} title={offWord}>{w(offWord)}</CrBadge>),
                barrier && barrier.code === 'write_barrier_off' && one('barrier', t('ocfs2BarrierBadge'), 'warning', (
                    <CrBadge tone="warning" title={t('ocfs2CodeBarrierOff')}>{w(t('ocfs2BarrierBadge'))}</CrBadge>
                )),
                prov.over && one('overcommit', t('ocfs2Overcommitted'), overTone, (
                    <CrBadge tone={overTone}
                        title={prov.high ? crFill(t('ocfs2OvercommitHigh'), { warn: prov.warn }) : crFill(t('ocfs2OvercommitTitle'), { pct: prov.pct })}>
                        {w(t('ocfs2Overcommitted'))}
                    </CrBadge>
                )),
                region && one('region', t('ocfs2RegionBadge'), 'info', <CrBadge tone="info" dot={false} title={t('ocfs2RegionBadgeTitle')}>{w(t('ocfs2RegionBadge'))}</CrBadge>),
            ].filter(Boolean);
            return list.map((b, i) => [b, i]).sort((a, b) => CR_OC_TONE_RANK[a[0].tone] - CR_OC_TONE_RANK[b[0].tone] || a[1] - b[1]).map(x => x[0]);
        }

        // the State cell of a datastore row: its worst badge and how many more, every word in the
        // title, so the row stays one line at any width
        function CrOcStateCell({ v }) {
            const { t } = useTranslation();
            const badges = crOcStateBadges(t, v, true);
            if (!badges.length) return <span className="cr-muted" data-cr-oc-badges={v.sid}>-</span>;
            const rest = badges.slice(1);
            return (
                <span className="cr-oc-state" data-cr-oc-badges={v.sid} title={badges.map(b => b.word).join('\n')}>
                    {badges[0].el}
                    {rest.length > 0 && (
                        <span data-cr-oc-badge-more={rest.map(b => b.k).join(' ')}>
                            <CrBadge tone="neutral" dot={false} title={rest.map(b => b.word).join('\n')}>{`+${rest.length}`}</CrBadge>
                        </span>
                    )}
                </span>
            );
        }

        // per-node values in one cell: how many of the nodes, the exceptions by name (two at most),
        // every node with its word in the title. rows: [{ node, on: true | false | null, word }];
        // sum(on, n) words the count where it is not a mount
        function CrOcNodeSum({ rows, sum }) {
            const { t } = useTranslation();
            const all = rows.length;
            if (!all || rows.every(r => r.on !== true && r.on !== false)) return <CrNcMissing />;
            const on = rows.filter(r => r.on === true).length;
            const off = rows.filter(r => r.on === false);
            const odd = off.length ? off : rows.filter(r => r.on !== true);
            const tone = off.length ? 'warning' : on === all ? 'success' : 'neutral';
            return (
                <span className="cr-oc-sum" title={rows.map(r => `${r.node}: ${r.word}`).join('\n')}>
                    <CrBadge tone={tone}>{sum ? sum(on, all) : crFill(t('ocfs2MountedSum'), { on, n: all })}</CrBadge>
                    {odd.slice(0, 2).map(r => <span key={r.node} className="cr-mono cr-muted">{r.node}</span>)}
                    {odd.length > 2 && <span className="cr-muted">{`+${odd.length - 2}`}</span>}
                </span>
            );
        }

        // the promise of the disks in one line; the read time or why it is not known in the title
        function CrOcProvCell({ v }) {
            const { t } = useTranslation();
            const { sid, prov, provAt, disks } = v;
            const unknown = prov.prov == null && prov.count == null;
            return (
                <span className="cr-oc-prov" data-cr-oc-provisioned={sid} data-cr-oc-prov-state={unknown ? 'unknown' : prov.stale ? 'stale' : 'ok'}
                    data-cr-oc-prov-high={prov.high ? '1' : '0'}>
                    <span className={prov.high ? 'cr-nc-hint cr-nc-hint-warning' : 'cr-muted'}
                        title={prov.at == null ? prov.why || undefined : crFill(t(prov.stale ? 'ocfs2ProvisionedOld' : 'ocfs2ProvisionedRead'), { at: provAt })}>
                        {unknown ? t('ocfs2ProvUnknownShort')
                            : crFill(t('ocfs2ProvShort'), { prov: prov.prov != null ? crBytes(prov.prov) : '?', pct: prov.pct != null ? prov.pct : '?' })}
                        {prov.stale && <span className="cr-oc-stale" aria-label={crFill(t('ocfs2ProvisionedOld'), { at: provAt })}><Icons.Clock /></span>}
                    </span>
                    {disks && (
                        <span {...crOcCellStop}>
                            <CrButton variant="ghost" className="cr-btn-xs" icon={<Icons.HardDrive />} onClick={disks} data-cr-oc-disks={sid}
                                title={`${t('ocfs2Disks')}: ${crFill(t(prov.count === 1 ? 'ocfs2DisksOne' : 'ocfs2DisksN'), { n: prov.count })}`}
                                aria-label={crFill(t(prov.count === 1 ? 'ocfs2DisksOne' : 'ocfs2DisksN'), { n: prov.count })}>
                                {prov.count}
                            </CrButton>
                        </span>
                    )}
                </span>
            );
        }

        // the actions in the row: a missing mount or a mount again stays one click away, the rest
        // is in the menu. Their clicks stay in the cell, a click on the row opens its panel
        function CrOcStoreActs({ v, gate, mine, onOpen }) {
            const { t } = useTranslation();
            const { sid, missing, off, again, release, menu } = v;
            if (!mine) return null;
            return (
                <span className="cr-oc-acts" {...crOcCellStop}>
                    {/* one icon slot before the menu, as the gear and the bin of the Storage table */}
                    {gate.write && missing && !off && (
                        <button type="button" className="cr-icon-btn" data-cr-oc-mount-missing={sid} title={t('ocfs2MountMissing')}
                            aria-label={`${t('ocfs2MountShort')} ${sid}`}
                            onClick={() => onOpen({ kind: 'simple', op: 'datastore-mount', form: { storeid: sid }, label: sid })}>
                            <span className="cr-ico" aria-hidden="true"><Icons.Play /></span>
                        </button>
                    )}
                    {again && (
                        <button type="button" className="cr-icon-btn" data-cr-oc-mount-again={sid} data-cr-oc-release={release ? '1' : '0'}
                            title={t('ocfs2MountAgain')} aria-label={`${t('ocfs2MountAgain')} ${sid}`}
                            onClick={() => onOpen({ kind: 'simple', op: 'datastore-mount', label: sid,
                                                    form: release ? { storeid: sid, release: true } : { storeid: sid },
                                                    texts: { title: 'ocfs2MountAgainTitle', intro: 'ocfs2MountAgainIntro',
                                                             warn: release ? 'ocfs2MountReleaseWarn' : '' } })}>
                            <span className="cr-ico" aria-hidden="true"><Icons.Play /></span>
                        </button>
                    )}
                    <CrOcMenu id={sid} items={menu} />
                </span>
            );
        }

        // the panel of one datastore, beside the list: its state and actions, space, mounts, upkeep,
        // the options its new disks get, and its LUN
        function CrOcDsPanel({ clusterId, d, v, gate, mine, hints, thin, onOpen, onChanged, onHints }) {
            const { t } = useTranslation();
            const { ds, sid, mounts, missing, fill, opts, prov, provAt, off, region, others, grown, trim, title, menu, risk, barrier, barrierOn } = v;
            const bytes = (x) => (Number.isFinite(x) ? crBytes(x) : null);
            const unknown = prov.prov == null && prov.count == null;
            const provFull = unknown ? t('ocfs2ProvisionedUnknown')
                : crFill(t('ocfs2Provisioned'), { prov: prov.prov != null ? crBytes(prov.prov) : '?', size: bytes(ds.size_bytes) || '?',
                                                  pct: prov.pct != null ? prov.pct : '?', alloc: prov.alloc != null ? crBytes(prov.alloc) : '?',
                                                  n: prov.count != null ? prov.count : '?' });
            const provNote = [unknown ? prov.why : crFill(t('ocfs2DsAllocatedNote'), { alloc: prov.alloc != null ? crBytes(prov.alloc) : '?',
                                                                                        n: prov.count != null ? prov.count : '?' }),
                              prov.at != null ? crFill(t(prov.stale ? 'ocfs2ProvisionedOld' : 'ocfs2ProvisionedRead'), { at: provAt }) : '']
                .filter(Boolean).join(' · ');
            const badges = crOcStateBadges(t, v, false);
            // what needs doing as callouts; the LUN's growth and the space returned are rows
            const upkeep = risk.length > 0 || !!barrier || (!!off && !!off.node && (off.running || off.rc != null));
            const reclaim = !trim ? null : trim.result === 'unsupported' ? t('ocfs2ReclaimUnsupported') : opts.space_reclaim === 'off' ? t('ocfs2ReclaimOff')
                : trim.last_at ? crFill(t('ocfs2ReclaimLastRow'), { at: crFmtDate(trim.last_at) || '?', node: trim.last_by || '?',
                                                                   bytes: Number.isFinite(trim.last_bytes) ? crBytes(trim.last_bytes) : '?' })
                    : t('ocfs2ReclaimNever');
            const pref = typeof ds.region_pref === 'string' && CR_OC_PREF_WORD[ds.region_pref] ? t(CR_OC_PREF_WORD[ds.region_pref]) : null;
            const word = (m) => t(m.on === true ? 'ocfs2Mounted' : m.on === false ? 'ocfs2NotMounted' : 'ocfs2MountUnknown');
            return (
                <div className="cr-oc-ds-panel" data-cr-oc-ds-panel={sid}>
                    <div className="cr-oc-ds-top">
                        <span className="cr-oc-badges">{badges.map(b => b.el)}</span>
                        <CrOcMenu id={`${sid}:panel`} items={menu} button="label" />
                    </div>
                    <CrNcGroup id="oc-ds-space" title={t('ocfs2DsSpace')}>
                        <CrNcKv id={`oc-ds-space-${sid}`} rows={[
                            { k: 'size', label: t('size'), value: bytes(ds.size_bytes) },
                            { k: 'used', label: t('ocfs2DsUsed'), note: fill.effective ? title : '',
                              value: fill.pct != null ? <CrMeter value={fill.pct} tone={fill.locked ? 'error' : crStoreTone(fill.pct)} title={title} /> : bytes(ds.used_bytes) },
                            { k: 'limit', label: t('ocfs2DsFillLimit'), value: fill.limit != null ? `${fill.limit}%` : null },
                            { k: 'prov', label: t('ocfs2ColProvisioned'), note: provNote,
                              value: unknown ? <span title={provFull}>{t('ocfs2ProvUnknownShort')}</span> : (
                                  <span title={provFull}>{crFill(t('ocfs2DsProvisionedOf'), { prov: prov.prov != null ? crBytes(prov.prov) : '?',
                                                                                             size: bytes(ds.size_bytes) || '?', pct: prov.pct != null ? prov.pct : '?' })}</span>
                              ) },
                            { k: 'warn', label: t('ocfs2DsWarnAbove'), value: prov.warn != null ? `${prov.warn}%` : null },
                            reclaim && { k: 'reclaim', label: t('ocfs2DsReclaimRow'), value: <span data-cr-oc-reclaim={sid}>{reclaim}</span> },
                        ]} />
                    </CrNcGroup>
                    <CrNcGroup id="oc-ds-mounts" title={t('ocfs2MountedOn')}>
                        <table className="corp-datagrid cr-table cr-nn-table" aria-label={t('ocfs2MountedOn')}>
                            <thead><tr><th>{t('node')}</th><th>{t('status')}</th></tr></thead>
                            <tbody>
                                {mounts.map(m => (
                                    <tr key={m.node} data-cr-oc-mount={m.node} data-on={m.on === true ? '1' : m.on === false ? '0' : ''}>
                                        <td className="cr-mono">{m.node}</td>
                                        <td><CrBadge tone={m.on === true ? 'success' : m.on === false ? 'error' : 'neutral'}>{word(m)}</CrBadge></td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                        {missing && mine && gate.write && !off && (
                            <div className="cr-oc-row">
                                <CrButton icon={<Icons.Play />} data-cr-oc-ds-mount={sid}
                                    onClick={() => onOpen({ kind: 'simple', op: 'datastore-mount', form: { storeid: sid }, label: sid })}>
                                    {t('ocfs2DsMountMissing')}
                                </CrButton>
                            </div>
                        )}
                    </CrNcGroup>
                    {upkeep && (
                        <CrNcGroup id="oc-ds-upkeep" title={t('ocfs2DsUpkeep')}>
                            <div className="cr-oc-stack">
                                <CrOcGrowing d={d} sid={sid} may={mine && gate.config} fixing={thin.of(sid)} onFix={() => thin.fix(sid)} />
                                {barrier && (
                                    <CrNcState id={`oc-barrier-${sid}`} kind={barrier.code === 'write_barrier_off' ? 'warning' : 'info'} data-cr-oc-barrier={sid}
                                        data-cr-oc-sev={barrier.severity || ''}>
                                        <div className="cr-oc-row">
                                            <span>{crFill(t(barrier.code === 'write_barrier_off' ? 'ocfs2BarrierOffNote' : 'ocfs2BarrierAckNote'), { storeid: sid })}</span>
                                            {mine && gate.config && (
                                                <CrButton className="cr-btn-xs" icon={<Icons.Shield />} onClick={barrierOn} data-cr-oc-barrier-on={sid}>
                                                    {t('ocfs2BarrierTurnOn')}
                                                </CrButton>
                                            )}
                                        </div>
                                    </CrNcState>
                                )}
                                {off && off.running && off.node && (
                                    <CrNcState id={`oc-fsck-${sid}`} kind="info" data-cr-oc-fsck-runs="">
                                        {crFill(t('ocfs2FsckRunning'), { node: off.node, at: crFmtDate(off.since) || '?' })}
                                    </CrNcState>
                                )}
                                {off && !off.running && off.rc != null && off.node && (
                                    <CrNcState id={`oc-fsck-${sid}`} kind="warning" data-cr-oc-fsck-ended="">
                                        {crFill(t('ocfs2FsckEnded'), { node: off.node, rc: off.rc })}
                                    </CrNcState>
                                )}
                            </div>
                        </CrNcGroup>
                    )}
                    <CrNcGroup id="oc-ds-options" title={t('ocfs2DsOptionsGroup')}>
                        <CrNcKv id={`oc-ds-opts-${sid}`} rows={[
                            { k: 'snap', label: t('ocfs2Snapshots'),
                              value: ds.snapshot_mode === 'volume-chain' ? t('ocfs2SnapChainShort') : ds.snapshot_mode === 'internal' ? t('ocfs2SnapInternalShort') : null },
                            { k: 'prealloc', label: t('ocfs2Prealloc'),
                              value: opts.preallocation && CR_OC_PREALLOC_WORD[opts.preallocation] ? t(CR_OC_PREALLOC_WORD[opts.preallocation][0]) : null },
                            { k: 'trim', label: t('ocfs2DsTrim'), value: t(opts.guest_trim ? 'yes' : 'no') },
                            { k: 'reclaim', label: t('ocfs2ReclaimShort'), value: t(opts.space_reclaim === 'off' ? 'no' : 'yes') },
                            { k: 'sub', label: t('ocfs2SubclustersShort'), value: t(opts.subclusters ? 'yes' : 'no') },
                            { k: 'pref', label: t('ocfs2RegionPref'), value: pref },
                        ]} />
                        {mine && gate.fill && (
                            <div className="cr-oc-row">
                                <CrButton icon={<Icons.Settings />} data-cr-oc-ds-edit={sid} onClick={() => onOpen({ kind: 'options', d, ds: v.raw })}>{t('ocfs2DsEdit')}</CrButton>
                            </div>
                        )}
                    </CrNcGroup>
                    <CrNcGroup id="oc-ds-lun" title={t('ocfs2DsLun')}>
                        <CrNcKv id={`oc-ds-lun-${sid}`} rows={[
                            { k: 'wwid', label: t('ocfs2Wwid'), mono: true, value: typeof ds.wwid === 'string' && ds.wwid ? ds.wwid : null },
                            { k: 'region', label: t('ocfs2Heartbeat'), value: t(region ? 'ocfs2DsRegionYes' : 'ocfs2DsRegionNo') },
                            // LW Dec 2026 - barriers act on the mounts and what reaches the LUN, not on new disks
                            { k: 'barrier', label: t('ocfs2Barrier'),
                              value: <span data-cr-oc-barrier-row={opts.write_barrier ? 'on' : opts.barrier_ack ? 'ack' : 'off'}>
                                  {opts.write_barrier ? t('yes') : opts.barrier_ack ? t('ocfs2BarrierOffAcked') : t('no')}</span> },
                            others.length > 0 && { k: 'also', label: t('ocfs2DsAlso'), mono: true, value: others.join(', ') },
                            grown > 0 && { k: 'grown', label: t('ocfs2DsGrownRow'), value: <span data-cr-oc-grown={sid}>{crFill(t('ocfs2LunGrown'), { size: crBytes(grown) })}</span>,
                                           note: mine && gate.write && !gate.grow ? (
                                               <span data-cr-oc-grow-off="" title={crFill(t('ocfs2GrowOff'), { size: crBytes(grown) })}>{t('ocfs2GrowOffShort')}</span>
                                           ) : null },
                        ]} />
                    </CrNcGroup>
                    {hints > 0 && onHints && (
                        <div className="cr-oc-row">
                            <CrButton variant="ghost" className="cr-btn-xs" icon={<Icons.Monitor />} onClick={onHints}>{crFill(t('ocfs2DsHintsLink'), { n: hints })}</CrButton>
                        </div>
                    )}
                </div>
            );
        }

        // the thin fix of the datastores of a domain: their storage set to metadata through the options
        // route in one click. It lives with the domain, which stays mounted while the panel of a
        // datastore closes and opens: a fix that went through reads the status again, and a refusal
        // waits for the panel to open again, whether the panel was open at the answer or not
        function useCrOcThinFix(clusterId, onChanged) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            // storeid -> { busy, why }
            const [fixes, setFixes] = useState({});
            const running = useRef(new Set());
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const put = (sid, v) => setFixes(x => ({ ...x, [sid]: v }));
            const fix = async (sid) => {
                if (running.current.has(sid)) return;
                running.current.add(sid);
                put(sid, { busy: true, why: '' });
                const r = await crOcCall(getAuthHeaders, 'PUT', `${crOcBase(clusterId)}/datastores/${encodeURIComponent(sid)}/options`,
                                         { preallocation: 'metadata' });
                running.current.delete(sid);
                if (!alive.current) return;
                put(sid, { busy: false, why: r.ok ? '' : crOcWhy(t, r) });
                if (r.ok && onChanged) onChanged();
            };
            return { of: (sid) => fixes[sid] || { busy: false, why: '' }, fix };
        }

        // a datastore whose storage makes thin disks, and the images on it that still grow at their
        // end, as the look names them. The fix (useCrOcThinFix of the domain) sets the storage to
        // metadata; images made before stay as they are, the guide says how to change them
        function CrOcGrowing({ d, sid, may, fixing, onFix }) {
            const { t } = useTranslation();
            const { busy, why } = fixing || { busy: false, why: '' };
            const mine = crOcList(d.items).filter(i => i && i.storage === sid);
            const thin = mine.find(i => i.code === 'preallocation_exposes_writes');
            const grow = mine.find(i => i.code === 'images_growing');
            if (!thin && !grow) return null;
            // guests and volumes come with the item for cluster.admin only; the others see the count
            const guests = grow ? crOcList(grow.guests).filter(g => g && Number.isInteger(Number(g.vmid))) : [];
            const vols = grow && Array.isArray(grow.volumes) ? grow.volumes.filter(v => typeof v === 'string') : [];
            const list = guests.length ? guests.map(g => (typeof g.name === 'string' && g.name ? `${g.vmid} ${g.name}` : String(g.vmid)))
                : vols.map(v => v.split('/').pop());
            const shown = list.slice(0, 8).concat(list.length > 8 ? ['...'] : []);
            const kind = (i) => (i.severity === 'critical' || i.severity === 'refusal' ? 'error' : 'warning');
            const n = grow && Number.isInteger(grow.count) ? grow.count : '?';
            return (
                <div className="cr-oc-stack" data-cr-oc-growing={sid}>
                    {thin && (
                        <CrNcState id={`oc-thin-note-${sid}`} kind={kind(thin)} data-cr-oc-thin={sid}>
                            <div className="cr-oc-row">
                                <span>{crFill(t('ocfs2PreallocFixNote'), { storeid: sid })}</span>
                                {may && (
                                    <CrButton className="cr-btn-xs" icon={<Icons.Wrench />} onClick={onFix} disabled={busy} data-cr-oc-thin-fix={sid}>
                                        {t('ocfs2PreallocFix')}
                                    </CrButton>
                                )}
                            </div>
                        </CrNcState>
                    )}
                    {/* a look that names no guest or volume says the count alone */}
                    {grow && (
                        <CrNcState id={`oc-growing-${sid}`} kind={kind(grow)} data-cr-oc-images-growing={sid} data-cr-oc-sev={grow.severity || ''}>
                            {shown.length ? crFill(t('ocfs2ImagesGrowingNote'), { n, list: shown.join(', ') }) : crFill(t('ocfs2ImagesGrowingNoteN'), { n })}
                        </CrNcState>
                    )}
                    {why && <CrNcState id={`oc-thin-${sid}`} kind="error">{why}</CrNcState>}
                </div>
            );
        }

        // an unfinished node or region change: what it is, Finish (the same op again, which goes
        // on from where it stopped) and, for a node being added, Take back
        function CrOcPendingNote({ d, gate, onOpen }) {
            const { t } = useTranslation();
            const p = crOcPending(d);
            if (!p) return null;
            const what = p.kind === 'regions' ? t('ocfs2ChangeRegions')
                : p.kind === 'add' ? crFill(t('ocfs2ChangeAdd'), { node: p.node })
                    : p.kind === 'remove' ? crFill(t('ocfs2ChangeRemove'), { node: p.node })
                        : p.kind === 'dead' ? crFill(t('ocfs2ChangeDead'), { node: p.node }) : p.kind;
            const may = p.kind === 'regions' ? gate.regions : gate.domain;
            const label = p.node || d.display_name || d.domain;
            return (
                <CrNcState id={`oc-pending-${d.domain}`} kind="error" data-cr-oc-pending={p.kind}>
                    <p>{crFill(t('ocfs2ChangePending'), { what })}</p>
                    {may && (p.finish || p.back) && (
                        <div className="cr-oc-row">
                            {p.finish && (
                                <CrButton variant="primary" onClick={() => onOpen({ kind: 'simple', op: p.finish.op, form: p.finish.form, label })}
                                    data-cr-oc-pending-finish={p.finish.op}>{t('ocfs2ChangeFinish')}</CrButton>
                            )}
                            {p.back && (
                                <CrButton onClick={() => onOpen({ kind: 'simple', op: p.back.op, form: p.back.form, label: p.node })}
                                    data-cr-oc-pending-back={p.back.op}>{t('ocfs2ChangeTakeBack')}</CrButton>
                            )}
                        </div>
                    )}
                </CrNcState>
            );
        }

        // what the last look found, one line per finding and the nodes that reported it, the worst
        // first. A filter by severity; a click on a line shows the message of each node
        const CR_OC_HEALTH_FILTERS = ['attention', 'notes', 'unread', 'all'];
        function CrOcHealth({ d, rows, filter, onFilter, empty }) {
            const { t } = useTranslation();
            const [open, setOpen] = useState({});
            const keep = {
                attention: r => CR_OC_ATTENTION.includes(r.sev), notes: r => r.sev === 'info', unread: r => r.sev === 'unread', all: () => true,
            };
            const count = (k) => rows.filter(keep[k]).length;
            const pick = CR_OC_HEALTH_FILTERS.includes(filter) ? filter : count('attention') ? 'attention' : 'all';
            const word = { attention: 'ocfs2FilterAttention', notes: 'ocfs2FilterNotes', unread: 'ocfs2FilterUnread', all: 'ocfs2FilterAll' };
            const nodes = Object.keys(d.nodes || {});
            const where = (r) => (r.storage ? r.storage
                : r.nodes.length > 1 && nodes.length > 1 && nodes.every(n => r.nodes.includes(n)) ? t('ocfs2HealthAllNodes')
                    : r.nodes.length ? r.nodes.join(', ') : t('ocfs2HealthDomain'));
            const head = (r) => (r.head ? t(r.head) : '');
            const all = (r) => r.msgs.map(m => (m.node ? `${m.node}: ${m.text}` : m.text)).join('\n');
            const columns = [
                { key: 'sev', label: t('ocfs2HealthSev'), width: 92, sortable: false,
                  render: r => (r.sev === 'unread' ? <CrBadge tone="neutral">{t('ocfs2NotRead')}</CrBadge>
                      : <CrBadge tone={CR_OC_SEV[r.sev][0]}>{t(CR_OC_SEV[r.sev][1])}</CrBadge>) },
                { key: 'topic', label: t('ocfs2HealthTopic'), width: 110, sortable: false, text: r => t(r.topic), render: r => t(r.topic) },
                { key: 'what', label: t('ocfs2HealthWhat'), flex: true, min: 240, sortable: false, text: r => `${head(r)} ${r.msgs.map(m => m.text).join(' ')}`,
                  render: r => {
                      const first = r.msgs[0] ? r.msgs[0].text : r.code;
                      return (
                          <span title={[head(r), all(r)].filter(Boolean).join('\n')}>
                              {r.head ? <><span className="cr-strong" data-cr-oc-item-head="">{head(r)}</span> <span className="cr-muted">{first}</span></> : first}
                          </span>
                      );
                  } },
                { key: 'where', label: t('ocfs2HealthWhere'), width: 170, sortable: false, text: where,
                  render: r => <span className={r.storage ? 'cr-mono' : undefined} title={where(r)}>{where(r)}</span> },
                { key: 'chev', label: '', menuLabel: t('ocfs2HealthWhat'), width: 36, sortable: false, resizable: false,
                  render: r => <span className="cr-oc-chev" aria-hidden="true">{open[r.key] ? <Icons.ChevronUp /> : <Icons.ChevronDown />}</span> },
            ];
            if (!rows.length && empty) {
                return (
                    <div data-cr-oc-items={`domain-${d.domain}`}>
                        <div className="cr-empty" data-cr-oc-items-empty={`domain-${d.domain}`}>
                            <Icons.CheckCircle className="w-6 h-6" />
                            <span>{empty}</span>
                        </div>
                    </div>
                );
            }
            return (
                <div data-cr-oc-items={`domain-${d.domain}`}>
                    <CrTable id="oc-health" columns={columns} rows={rows} rowKey={r => r.key} rowHeight={30} maxHeight={560} searchable
                        columnMenu={false} filter={keep[pick]} ariaLabel={t('ocfs2Health')} emptyText={t('ocfs2HealthNone')}
                        expanded={open} onRowClick={r => setOpen(o => ({ ...o, [r.key]: !o[r.key] }))}
                        rowAttrs={r => ({ 'data-cr-oc-item': r.code, 'data-cr-oc-sev': r.sev, 'aria-expanded': !!open[r.key] })}
                        toolbar={(
                            <div className="cr-seg" role="group" aria-label={t('filter')} data-cr-oc-health-filter="">
                                {CR_OC_HEALTH_FILTERS.filter(k => k !== 'unread' || count('unread') > 0).map(k => (
                                    <button key={k} type="button" className={pick === k ? 'active' : ''} aria-pressed={pick === k}
                                        onClick={() => onFilter(k)} data-cr-oc-health-chip={k}>
                                        {t(word[k])}<span className="cr-seg-n">{count(k)}</span>
                                    </button>
                                ))}
                            </div>
                        )}
                        renderExpanded={r => (
                            <ul className="cr-oc-detail">
                                {r.msgs.map((m, i) => (
                                    <li key={i}>{m.node && <span className="cr-mono">{m.node}</span>} {m.text}</li>
                                ))}
                            </ul>
                        )} />
                </div>
            );
        }

        // one domain: its notes, six tiles, what needs attention and its tabs. Every tab stays
        // mounted while the domain is, a switch only hides the others, so what a section read or
        // was given stays. The domain's width decides which columns a list starts with
        function CrOcDomain({ clusterId, d, gate, full, hidden, onOpen, onJob, onChanged }) {
            const { t } = useTranslation();
            const { user } = useAuth();
            const nodes = Object.keys(d.nodes || {}).sort(crCompare);
            const managed = d.managed === true;
            const mine = managed && full;
            const stores = crOcList(d.datastores).filter(s => s.storeid);
            const aio = d.aio && typeof d.aio === 'object' ? d.aio : null;
            const pending = aio ? crOcList(aio.pending).filter(g => Number.isInteger(Number(g.vmid))) : [];
            const fixable = pending.filter(g => crOcDrives(g).length > 0);
            const fixed = aio ? crOcFixedByGuest(aio.fixed_recently) : [];
            const scripts = d.scripts && typeof d.scripts === 'object' ? d.scripts : null;
            const versions = scripts && scripts.nodes && typeof scripts.nodes === 'object' ? scripts.nodes : {};
            const drift = crOcDrift(d);
            // nodes that left the domain for their maintenance, and those whose mark outlived it
            const out = crOcNamed(d, 'maint_node_out');
            const stale = crOcNamed(d, 'maint_marker_stale');
            const name = d.display_name || d.domain;
            const part = { clusterId, d, gate, full, onChanged };
            const Regions = crOcPart('CrOcRegions');
            const Nodes = mine ? crOcPart('CrOcNodes') : null;
            const Heartbeat = crOcPart('CrOcHeartbeat');
            const Kernels = crOcPart('CrOcKernels');
            const Hints = crOcPart('CrOcHints');
            const Network = full ? crOcPart('CrOcNetwork') : null;
            const LockCell = full ? crOcPart('CrOcLockCell') : null;
            const Timeouts = mine ? crOcPart('CrOcGuestTimeouts') : null;
            const vmGuard = mine ? crOcVmGuardOf(d) : null;
            const dead = crOcDeadTimeOf(d);
            const hb = crOcHeartbeat(d);

            const [tab, setTab] = useState('oc-datastores');
            const [dsOpen, setDsOpen] = useState(null);
            // the severity the Health list shows; null: what needs attention, else all
            const [filter, setFilter] = useState(null);
            const [width, setWidth] = useState(0);
            // the thin fix outlives the panel of the datastore it was clicked in
            const thinFix = useCrOcThinFix(clusterId, onChanged);
            const box = useRef(null);
            const lastDs = useRef(null);
            if (dsOpen) lastDs.current = dsOpen;
            useEffect(() => {
                const el = box.current;
                if (!el || typeof ResizeObserver === 'undefined') return undefined;
                // a hidden domain measures 0: it keeps the width it had
                const fit = () => { if (el.clientWidth) setWidth(el.clientWidth); };
                const ro = new ResizeObserver(fit);
                ro.observe(el);
                fit();
                return () => ro.disconnect();
            }, []);
            useEffect(() => { if (hidden) setDsOpen(null); }, [hidden]);
            const narrow = !width || width < 980;
            const wide = width >= 1600;

            const can = typeof crOcsCan === 'function' ? crOcsCan(gate, user) : {};
            const tabs = crOcTabList(d, { full, mine, gate, can });
            const current = tabs.includes(tab) ? tab : 'oc-datastores';
            const go = (id) => { setTab(id); if (id !== 'oc-datastores') setDsOpen(null); };
            const health = () => { setFilter(attention.length ? 'attention' : null); go('oc-health'); };
            const rows = useMemo(() => crOcHealthRows(d), [d]);
            const sum = crOcSummary(d, rows);
            const attention = rows.filter(r => CR_OC_ATTENTION.includes(r.sev));
            const headOf = (r) => (r.head ? t(r.head) : (r.msgs[0] && r.msgs[0].text) || r.code);
            const views = stores.map(raw => crOcStoreView(t, d, raw, gate, mine, onOpen));
            const shown = !hidden && current === 'oc-datastores' && dsOpen ? views.find(v => v.sid === dsOpen) || null : null;
            const hintsOf = (sid) => (typeof crOcsHints === 'function' ? crOcsHints(d).filter(g => g.storage === sid).reduce((n, g) => n + g.rows.length, 0) : 0);

            // --- tiles: each opens the tab that has the detail
            const missingText = t('crNsNotReported');
            const ss = sum.stores;
            const sn = sum.nodes;
            const sh = sum.heartbeat;
            const sr = sum.regions;
            const sk = sum.kernels;
            const sa = sum.health;
            const hbTone = typeof crOcsHbTone === 'function' && sh.worst !== null ? crOcsHbTone(sh.worst) : undefined;
            const tiles = (
                <section className="cr-stat-row cr-oc-tiles" data-cr-oc-tiles={d.domain} aria-label={t('crSummary')}>
                    {/* the count itself is no alarm, and which datastores need a look is the Status
                        column of the table under the tabs; the title still names them */}
                    <CrStat id="oc-stores" label={t('ocfs2Datastores')} value={ss.n}
                        sub={ss.size !== null ? crFill(t('ocfs2TileStoresSub'), { size: crBytes(ss.size), pct: Math.round(ss.pct) }) : ss.n ? missingText : null}
                        title={ss.look.length ? crFill(t('ocfs2TileStoresNote'), { list: ss.look.join(', ') }) : undefined}
                        meter={ss.pct} meterTone={ss.pct !== null ? crStoreTone(ss.pct) : undefined}
                        onClick={() => go('oc-datastores')} />
                    <CrStat id="oc-nodes" label={t('ocfs2TileNodes')} value={sn.all ? `${sn.read} / ${sn.all}` : '-'}
                        sub={!sn.all ? missingText : sn.unread.length ? crFill(t('ocfs2TileNodesUnread'), { nodes: sn.unread.join(', ') }) : t('ocfs2TileNodesAll')}
                        title={sn.unread.length ? crFill(t('ocfs2TileNodesUnread'), { nodes: sn.unread.join(', ') }) : undefined}
                        note={sn.out.length ? crFill(t('ocfs2TileNodesOut'), { nodes: sn.out.join(', ') }) : null}
                        tone={sn.read < sn.all ? 'warning' : undefined} onClick={() => go('oc-nodes')} />
                    <CrStat id="oc-heartbeat" label={t('ocfs2Heartbeat')} title={t(CR_OC_STATE[hb][1])}
                        value={<span data-cr-oc-heartbeat={hb}>{t(CR_OC_STATE[hb][1])}</span>}
                        sub={sh.worst !== null ? crFill(t('ocfs2TileHbWorst'), { pct: sh.worst, s: sh.seconds !== null ? sh.seconds : '?' }) : t('ocfs2TileHbNone')}
                        tone={hb === 'critical' ? 'error' : hb === 'warning' ? 'warning' : undefined}
                        meter={sh.worst} meterTone={hbTone} onClick={() => go('oc-heartbeat')} />
                    <CrStat id="oc-regions" label={t('ocfs2TileRegions')} value={sr ? sr.count : '-'}
                        unit={sr ? crFill(t('ocfs2TileRegionsOf'), { max: sr.max }) : null}
                        sub={sr ? crFill(t('ocfs2TileRegionsSub'), { arrays: sr.arrays, n: sr.tolerance !== null ? sr.tolerance : '?' }) : missingText}
                        tone={sr && (sr.count === 1 || (!!sr.verdict && sr.verdict !== 'spread')) ? 'warning' : undefined} onClick={() => go('oc-heartbeat')} />
                    <CrStat id="oc-kernels" label={t('ocfs2Kernels')} value={sk ? `${sk.tested} / ${sk.all}` : '-'}
                        sub={sk ? t('ocfs2TileKernelsSub') : missingText} tone={sk && sk.unchecked ? 'warning' : undefined}
                        onClick={() => go(tabs.includes('oc-kernels') ? 'oc-kernels' : 'oc-nodes')} />
                    <CrStat id="oc-health" label={t('ocfs2TileHealth')} value={sa.attention} title={t('ocfs2Health')}
                        sub={sa.notes ? crFill(t('ocfs2TileHealthSub'), { n: sa.notes }) : sa.attention ? null
                            : sa.unread ? crFill(t('ocfs2TileHealthUnread'), { n: sa.unread }) : t('ocfs2NothingToReport')}
                        tone={sa.worst || undefined} onClick={health} />
                </section>
            );

            const icon = { 'oc-datastores': Icons.HardDrive, 'oc-nodes': Icons.Server, 'oc-heartbeat': Icons.Heart, 'oc-kernels': Icons.Cpu,
                           'oc-guests': Icons.Monitor, 'oc-health': Icons.AlertTriangle, 'oc-settings': Icons.Settings };
            const label = {
                'oc-datastores': crFill(t('ocfs2TabStores'), { n: stores.length }), 'oc-nodes': crFill(t('ocfs2TabNodes'), { n: sn.all || nodes.length }),
                'oc-heartbeat': t('ocfs2Heartbeat'), 'oc-kernels': t('ocfs2TabKernels'), 'oc-guests': t('ocfs2TabGuests'),
                'oc-health': attention.length ? crFill(t('ocfs2TabHealthN'), { n: attention.length }) : t('health'), 'oc-settings': t('settings'),
            };
            const panel = (id, children) => tabs.includes(id) && (
                <div key={id} role="tabpanel" className="cr-oc-tabpanel" data-cr-oc-tab={id} aria-label={label[id]} hidden={id !== current}>{children}</div>
            );

            // --- the datastores: one line each, a click opens its panel
            const columns = [
                { key: 'name', label: t('ocfs2Datastore'), flex: true, min: 100, sortValue: v => v.sid, text: v => v.sid,
                  render: v => {
                      const also = v.others.length ? crFill(t('ocfs2AlsoStorages'), { list: v.others.join(', ') }) : '';
                      return <span className="cr-mono cr-strong" title={[v.sid, also].filter(Boolean).join(' · ')}>{v.sid}</span>;
                  } },
                { key: 'state', label: t('status'), width: wide ? 220 : 125,
                  sortValue: v => { const b = crOcStateBadges(t, v, false); return b.length ? CR_OC_TONE_RANK[b[0].tone] : 9; },
                  text: v => crOcStateBadges(t, v, false).map(b => b.word).join(' '), render: v => <CrOcStateCell v={v} /> },
                { key: 'fill', label: t('ocfs2FillCol'), width: 100, sortValue: v => v.fill.pct,
                  render: v => (v.fill.pct != null ? <CrMeter value={v.fill.pct} tone={v.fill.locked ? 'error' : crStoreTone(v.fill.pct)} title={v.title} />
                      : Number.isFinite(v.ds.size_bytes) ? crBytes(v.ds.size_bytes) : <CrNcMissing />) },
                { key: 'prov', label: t('ocfs2ColProvisioned'), width: 170, sortValue: v => v.prov.pct, render: v => <CrOcProvCell v={v} /> },
                { key: 'mounts', label: t('ocfs2MountedOn'), width: 110, sortValue: v => v.mounts.filter(m => m.on === true).length,
                  render: v => (
                      <span data-cr-oc-mounts={v.sid}>
                          <CrOcNodeSum rows={v.mounts.map(m => ({ node: m.node, on: m.on,
                                                                  word: t(m.on === true ? 'ocfs2Mounted' : m.on === false ? 'ocfs2NotMounted' : 'ocfs2MountUnknown') }))} />
                      </span>
                  ) },
                LockCell && { key: 'locks', label: t('ocfs2Locks'), width: 95, sortable: false,
                  render: v => (
                      <span className="cr-oc-cell" {...crOcCellStop}>
                          <LockCell clusterId={clusterId} d={d} ds={v.raw} gate={gate} full={full} onChanged={onChanged}
                              onExplain={(node) => onOpen({ kind: 'ops', part: 'CrOcLocksDialog', d, ds: v.raw, node })} />
                      </span>
                  ) },
                { key: 'snap', label: t('ocfs2Snapshots'), width: 120, hidden: narrow,
                  sortValue: v => v.ds.snapshot_mode || '',
                  render: v => {
                      const w = v.ds.snapshot_mode === 'volume-chain' ? t('ocfs2SnapChainShort') : v.ds.snapshot_mode === 'internal' ? t('ocfs2SnapInternalShort') : '';
                      return w ? <span title={w}>{w}</span> : <CrNcMissing />;
                  } },
                { key: 'alloc', label: t('ocfs2ColAllocation'), width: 160, hidden: narrow, sortable: false,
                  render: v => (
                      <span className="cr-oc-badges">
                          {v.opts.preallocation && CR_OC_PREALLOC_WORD[v.opts.preallocation] && (
                              <span data-cr-oc-badge="prealloc"><CrBadge tone="neutral" dot={false}>{t(CR_OC_PREALLOC_WORD[v.opts.preallocation][0])}</CrBadge></span>
                          )}
                          {v.opts.guest_trim && <span data-cr-oc-badge="trim"><CrBadge tone="neutral" dot={false}>{t('ocfs2GuestTrimShort')}</CrBadge></span>}
                          {v.opts.subclusters && (
                              <span data-cr-oc-badge="subclusters"><CrBadge tone="neutral" dot={false} title={t('ocfs2SubclustersHint')}>{t('ocfs2SubclustersShort')}</CrBadge></span>
                          )}
                      </span>
                  ) },
                mine && { key: 'act', label: '', menuLabel: t('actions'), width: 64, sortable: false, resizable: false,
                  render: v => <CrOcStoreActs v={v} gate={gate} mine={mine} onOpen={onOpen} /> },
            ].filter(Boolean);
            const storeActs = mine && gate.create ? (
                <>
                    <CrButton icon={<Icons.Download />} onClick={() => onOpen({ kind: 'store', mode: 'import', d })} data-cr-oc-import={d.domain}>{t('ocfs2ImportDatastore')}</CrButton>
                    <CrButton variant="primary" icon={<Icons.Plus />} onClick={() => onOpen({ kind: 'store', mode: 'create', d })} data-cr-oc-add={d.domain}>{t('ocfs2AddDatastore')}</CrButton>
                </>
            ) : null;
            // the nodes of a domain without the members table: read by the last look or not
            const readCols = [
                { key: 'node', label: t('ocfs2Node'), width: 120, mono: true, sortValue: n => n, render: n => n },
                { key: 'state', label: t('ocfs2NodeState'), flex: true, min: 160, sortValue: n => (out.includes(n) ? 2 : d.nodes[n] && d.nodes[n].readable ? 1 : 0),
                  render: n => {
                      const read = !!d.nodes[n] && !!d.nodes[n].readable;
                      const left = out.includes(n);
                      const why = left ? t('ocfs2NodeLeft') : read ? t('ocfs2NodeRead') : (d.nodes[n] && d.nodes[n].error) || t('ocfs2NodeNotRead');
                      return (
                          <span data-cr-oc-node-read={n} data-on={left ? 'left' : read ? '1' : '0'} title={why}>
                              <CrBadge tone={left ? 'info' : read ? 'success' : 'error'}>{t(left ? 'ocfs2NodeLeft' : read ? 'ocfs2NodeRead' : 'ocfs2NodeNotRead')}</CrBadge>
                              {!read && !left && d.nodes[n] && d.nodes[n].error && <span className="cr-muted">{` ${d.nodes[n].error}`}</span>}
                          </span>
                      );
                  } },
            ];
            // the guests with disks on io_uring, one line each
            const aioCols = [
                { key: 'guest', label: t('ocfs2GuestCol'), flex: true, min: 160, sortValue: g => Number(g.vmid), text: g => `${g.vmid} ${g.name || ''}`,
                  render: g => <span className="cr-strong" title={`${g.vmid}${g.name ? ` ${g.name}` : ''}`}>{`${g.vmid}${g.name ? ` ${g.name}` : ''}`}</span> },
                { key: 'node', label: t('ocfs2Node'), width: 90, mono: true, render: g => g.node || <CrNcMissing /> },
                { key: 'on', label: t('ocfs2AioOnCol'), width: 160, sortable: false,
                  render: g => (crOcDrives(g).length > 0 ? (
                      <span className="cr-oc-row cr-oc-line">
                          <span className="cr-mono" data-cr-oc-aio-drives="">{crOcDrives(g).join(', ')}</span>
                          {g.running === true && <CrBadge tone="warning" title={t('ocfs2NeedsStopStart')}>{t('ocfs2RunningShort')}</CrBadge>}
                      </span>
                  ) : <span className="cr-muted">-</span>) },
                { key: 'wait', label: t('ocfs2AioWaitsCol'), width: 180, sortable: false,
                  render: g => (crOcWaiting(g).length > 0
                      ? <span className="cr-mono" data-cr-oc-aio-waiting="" title={t('ocfs2NeedsStopStart')}>{crOcWaiting(g).join(', ')}</span>
                      : <span className="cr-muted">-</span>) },
                { key: 'left', label: t('ocfs2AioLeftCol'), flex: true, min: 120, sortable: false,
                  render: g => {
                      const blocked = crOcList(g.blocked).filter(b => typeof b.drive === 'string' && b.drive);
                      return blocked.length ? (
                          <span className="cr-muted" title={blocked.map(b => `${b.drive}: ${String(b.why || '')}`).join('\n')}>
                              {blocked.map(b => <span key={b.drive} data-cr-oc-aio-blocked={b.drive}>{`${b.drive}: ${String(b.why || '')} `}</span>)}
                          </span>
                      ) : <span className="cr-muted">-</span>;
                  } },
            ];
            // the guests switched away lately: a caption of the io_uring list, alone without one
            const aioFixed = fixed.length > 0 ? (
                <p className="cr-sb-fine" data-cr-oc-aio-fixed="">
                    {crFill(t('ocfs2AioFixed'), { list: fixed.slice(0, 8).map(g => `${g.vmid}${g.drives.length
                        ? ` (${g.drives.map(x => (x.mode ? `${x.drive} aio=${x.mode}` : x.drive)).join(', ')})` : ''}`).join(', ') })}
                </p>
            ) : null;
            const addNode = mine && gate.domain && !d.pending && nodes.length < CR_OC_NODES[1] && crOcPart('CrOcNodeAddDialog') ? (
                <CrButton icon={<Icons.Server />} onClick={() => onOpen({ kind: 'ops', part: 'CrOcNodeAddDialog', d })} data-cr-oc-add-node={d.domain}>
                    {t('ocfs2AddNode')}
                </CrButton>
            ) : null;

            return (
                <section className="cr-oc-domain" data-cr-oc-domain={d.domain} data-cr-oc-managed={managed ? '1' : '0'} data-cr-oc-state={d.state || ''}
                    hidden={hidden} ref={box} aria-label={name}>
                    {!managed && <CrNcState id={`oc-unmanaged-${d.domain}`} kind="info" data-cr-oc-unmanaged="">{t('ocfs2NotManagedNote')}</CrNcState>}
                    {mine && <CrOcPendingNote d={d} gate={gate} onOpen={onOpen} />}
                    {/* the nodes table of the other file has its own Rejoin per node */}
                    {mine && !Nodes && stale.map(n => (
                        <CrNcState key={n} id={`oc-rejoin-${n}`} kind="warning" data-cr-oc-rejoin={n}>
                            <span>{crFill(t('ocfs2NodeLeftStale'), { node: n })}</span>
                            {gate.write && (
                                <CrButton className="cr-btn-xs" icon={<Icons.Play />} data-cr-oc-rejoin-open={n}
                                    onClick={() => onOpen({ kind: 'simple', op: 'maint-rejoin', form: { node: n }, label: n })}>{t('ocfs2Rejoin')}</CrButton>
                            )}
                        </CrNcState>
                    ))}
                    {tiles}
                    {attention.length > 0 && current !== 'oc-health' && (
                        <div className="cr-oc-attn">
                            <CrNcState id={`oc-attn-${d.domain}`} kind={sa.worst === 'warning' ? 'warning' : 'error'} data-cr-oc-attention={d.domain}>
                                <span title={attention.map(headOf).join('\n')}>
                                    {crFill(t('ocfs2Attention'), { n: attention.length, list: attention.slice(0, 2).map(headOf).join('; ') })}
                                </span>
                                <CrButton className="cr-btn-xs" onClick={health} data-cr-oc-attention-show="">{t('ocfs2AttentionShow')}</CrButton>
                            </CrNcState>
                        </div>
                    )}
                    <CrTabs id={`oc-${d.domain}`} label={t('ocfs2Title')} active={current} onChange={go}
                        tabs={tabs.map(id => { const I = icon[id]; return { id, icon: <I />, label: label[id] }; })} />

                    {panel('oc-datastores', (
                        <div className="cr-oc-stack" data-cr-oc-stores={d.domain}>
                            {!stores.length ? (
                                <div className="cr-sb-empty" data-cr-oc-no-stores="">
                                    <span className="cr-sb-empty-ico" aria-hidden="true"><Icons.HardDrive /></span>
                                    <div className="cr-sb-empty-body">
                                        <h3 className="cr-sb-empty-title">{t('ocfs2NoDatastores')}</h3>
                                        <p className="cr-sb-empty-text">{t('ocfs2NoStoresText')}</p>
                                        {storeActs && <div className="cr-sb-empty-act">{storeActs}</div>}
                                    </div>
                                </div>
                            ) : (
                                <>
                                    <CrTable id="oc-stores" columns={columns} rows={views} rowKey={v => v.sid} rowHeight={32}
                                        initialSort={{ key: 'name', dir: 'asc' }} searchable={stores.length > 12} ariaLabel={t('ocfs2Datastores')}
                                        onRowClick={v => setDsOpen(o => (o === v.sid ? null : v.sid))} selectedKey={shown ? shown.sid : null}
                                        rowAttrs={v => ({ 'data-cr-oc-ds': v.sid, 'data-cr-oc-locked': v.fill.locked ? '1' : '0' })}
                                        toolbar={<span className="cr-table-sub cr-oc-ell" title={t('ocfs2StoresFoot')} data-cr-oc-stores-hint="">{t('ocfs2StoresFoot')}</span>}
                                        actions={storeActs} />
                                </>
                            )}
                        </div>
                    ))}
                    {panel('oc-nodes', (
                        <div className="cr-oc-stack">
                            {Nodes && <Nodes {...part} actions={addNode} />}
                            {/* a domain without the members table: the nodes the look names, read or not */}
                            {!Nodes && (
                                <CrNcSection id={`oc-nodes-read-${d.domain}`} title={t('ocfs2Members')}
                                    badge={nodes.length ? <span className="cr-muted cr-nn-count">{nodes.length}</span> : null}>
                                    <CrTable id="oc-nodes-read" columns={readCols} rows={nodes} rowKey={n => n} rowHeight={30} ariaLabel={t('ocfs2Members')}
                                        searchable={nodes.length > 12} showCount={false} columnMenu={false} emptyText={t('crNsNotReported')} />
                                </CrNcSection>
                            )}
                            {mine && scripts && (
                                <CrNcSection id={`oc-scripts-${d.domain}`} title={t('ocfs2Scripts')} data-cr-oc-scripts={drift.length ? 'drift' : 'same'}
                                    desc={crFill(t('ocfs2ScriptsShipped'), { v: String(scripts.shipped || '?') })}
                                    actions={drift.length > 0 && gate.scripts ? (
                                        <CrButton icon={<Icons.Upload />} data-cr-oc-scripts-update={d.domain}
                                            onClick={() => onOpen({ kind: 'simple', op: 'scripts-update', form: {}, label: name })}>{t('ocfs2ScriptsUpdate')}</CrButton>
                                    ) : null}>
                                    {drift.length > 0 ? (
                                        <span className="cr-oc-badges cr-oc-wrap">
                                            {Object.keys(versions).sort(crCompare).map(n => {
                                                const on = crOcScriptState(d, n, drift);
                                                return (
                                                    <span key={n} data-on={on} data-cr-oc-script={n}>
                                                        <CrBadge tone={on === '1' ? 'success' : on === '0' ? 'warning' : 'neutral'}>{crOcScriptLabel(t, d, n, drift)}</CrBadge>
                                                    </span>
                                                );
                                            })}
                                        </span>
                                    ) : (
                                        <CrBadge tone="success">{crFill(t('ocfs2ScriptsAll'), { v: String(scripts.shipped || '?'), n: Object.keys(versions).length })}</CrBadge>
                                    )}
                                </CrNcSection>
                            )}
                            {Network && <Network {...part} />}
                        </div>
                    ))}
                    {panel('oc-heartbeat', (
                        <div className="cr-oc-stack">
                            <div className={wide ? 'cr-oc-two' : 'cr-oc-stack'}>
                                {dead && (
                                    <CrNcSection id={`oc-dead-${d.domain}`} title={t('ocfs2DeadTimeTitle')} desc={t('ocfs2DeadTimeDesc')}
                                        actions={mine && gate.domain && (
                                            <CrButton icon={<Icons.Clock />} onClick={() => onOpen({ kind: 'dead-time', d })}
                                                data-cr-oc-dead-change={d.domain}>{t('ocfs2ChangeDots')}</CrButton>
                                        )}>
                                        <CrNcKv id={`oc-dead-${d.domain}`} rows={[
                                            dead && { k: 'deadtime', label: t('ocfs2DeadTimeMode'), wide: true, value: (
                                                <span className="cr-oc-row" data-cr-oc-dead-time={dead.mode}>
                                                    <CrBadge tone="neutral" dot={false}>{t(CR_OC_DEAD_WORD[dead.mode][0])}</CrBadge>
                                                    <span>{crFill(t('ocfs2DeadTimeValue'), { seconds: dead.seconds != null ? dead.seconds : '?',
                                                                                           threshold: dead.threshold != null ? dead.threshold : '?' })}</span>
                                                    {dead.budget != null && <span className="cr-muted">{crFill(t('ocfs2DeadTimeBudget'), { seconds: dead.budget })}</span>}
                                                </span>
                                            ) },
                                            dead && dead.fast !== null && { k: 'fast', label: t('ocfs2DeadFastShort'), wide: true, value: (
                                                <span className="cr-oc-clamp" title={crOcFastLine(t, dead)}>
                                                    <span data-cr-oc-dead-fast={dead.fast ? '1' : '0'}>{crOcFastLine(t, dead)}</span>
                                                </span>
                                            ) },
                                        ]} />
                                    </CrNcSection>
                                )}
                                {Heartbeat && <Heartbeat {...part} />}
                            </div>
                            {Regions && <Regions {...part} />}
                        </div>
                    ))}
                    {panel('oc-kernels', (
                        <div className="cr-oc-stack">
                            {Kernels && <Kernels {...part} />}
                        </div>
                    ))}
                    {panel('oc-guests', (
                        <div className="cr-oc-stack">
                            {pending.length > 0 && (
                                <CrNcSection id={`oc-aio-${d.domain}`} title={t('ocfs2AioSection')} desc={t('ocfs2AioDesc')} data-cr-oc-aio={d.domain}
                                    badge={<CrBadge tone="error" title={crFill(t('ocfs2AioPending'), { n: pending.length })}>{pending.length}</CrBadge>}
                                    actions={mine && gate.write && fixable.length > 0 ? (
                                        <CrButton variant="primary" icon={<Icons.Wrench />} onClick={() => onOpen({ kind: 'aio', pending })} data-cr-oc-aio-fix={d.domain}>
                                            {t('ocfs2AioFix')}
                                        </CrButton>
                                    ) : null}>
                                    <CrTable id="oc-aio" columns={aioCols} rows={pending} rowKey={g => g.vmid} rowHeight={30} ariaLabel={t('ocfs2AioSection')}
                                        searchable={pending.length > 12} showCount={false} columnMenu={false} rowAttrs={g => ({ 'data-cr-oc-aio-pending': g.vmid })} />
                                    {aioFixed}
                                </CrNcSection>
                            )}
                            {!pending.length && aioFixed}
                            {Hints && <Hints {...part} />}
                            {Timeouts && <Timeouts {...part} />}
                            {vmGuard && (
                                <CrNcSection id={`oc-vmguard-${d.domain}`} title={t('ocfs2VmGuard')} desc={t('ocfs2VmGuardDesc')} data-cr-oc-vmguard={d.domain}
                                    badge={vmGuard.running > 0 ? <CrBadge tone="warning">{vmGuard.running}</CrBadge> : null}
                                    actions={gate.write && vmGuard.on === true && (vmGuard.unguarded > 0 || vmGuard.moved > 0) ? (
                                        <CrButton icon={<Icons.Shield />} data-cr-oc-vmguard-go={d.domain}
                                            onClick={() => onOpen({ kind: 'simple', op: 'vm-guard', form: {}, label: name })}>{t('ocfs2VmGuardButton')}</CrButton>
                                    ) : null}>
                                    <span className="cr-muted" data-cr-oc-vmguard-counts="">
                                        {crFill(t('ocfs2VmGuardCounts'), { guarded: vmGuard.guarded, unguarded: vmGuard.unguarded,
                                                                          running: vmGuard.running, own: vmGuard.own })}
                                    </span>
                                    {vmGuard.on === false && (
                                        <CrNcState id={`oc-vmguard-off-${d.domain}`} kind="warning">{t('ocfs2VmGuardSwitchedOff')}</CrNcState>
                                    )}
                                </CrNcSection>
                            )}
                        </div>
                    ))}
                    {panel('oc-health', (
                        <CrOcHealth d={d} rows={rows} filter={filter} onFilter={setFilter}
                            empty={d.state === 'ok' && !d.stale ? t('ocfs2NothingToReport') : ''} />
                    ))}
                    {panel('oc-settings', (
                        <div className="cr-oc-stack">
                            {mine && d.options && typeof d.options === 'object' && (
                                <CrOcOptions clusterId={clusterId} d={d} canWrite={gate.write} onJob={onJob} onChanged={onChanged} />
                            )}
                            {/* a section like the options above it; the danger is its button, which a
                                domain with datastores does not get: the description says why */}
                            {gate.domain && (
                                <CrNcSection id={`oc-remove-domain-${d.domain}`} title={t('ocfs2RemoveDomain')}
                                    desc={t(stores.length ? 'ocfs2RemoveDomainNeedsEmpty' : 'ocfs2RemoveDomainDesc')}
                                    actions={!stores.length ? (
                                        <CrButton variant="danger" icon={<Icons.Trash />} onClick={() => onOpen({ kind: 'simple', op: 'domain-delete', form: {}, label: name })}
                                            data-cr-oc-remove-domain={d.domain}>{t('ocfs2RemoveDomain')}</CrButton>
                                    ) : null} />
                            )}
                        </div>
                    ))}

                    <CrSidePanel open={!!shown} id="oc-ds" title={shown ? shown.sid : ''} sub={crFill(t('ocfs2DsPanelSub'), { domain: name })}
                        focusKey={dsOpen} onClose={() => setDsOpen(null)}
                        returnFocus={() => (box.current && lastDs.current
                            ? box.current.querySelector(`[data-cr-oc-ds="${CSS.escape(lastDs.current)}"]`) : null)}>
                        {shown && (
                            <CrOcDsPanel clusterId={clusterId} d={d} v={shown} gate={gate} mine={mine} hints={tabs.includes('oc-guests') ? hintsOf(shown.sid) : 0}
                                thin={thinFix} onOpen={onOpen} onChanged={onChanged} onHints={() => go('oc-guests')} />
                        )}
                    </CrSidePanel>
                </section>
            );
        }

        // --- the view -------------------------------------------------------------------------------

        function CrOcfs2({ clusterId, onJobEnd }) {
            const { t } = useTranslation();
            const { user, haReadOnly, getAuthHeaders } = useAuth();
            const base = crOcBase(clusterId);
            const [st, setSt] = useState({ state: 'loading', body: null, why: '' });
            const [disc, setDisc] = useState({ state: 'idle', body: null, why: '' });
            const [running, setRunning] = useState(null);
            const [dlg, setDlg] = useState(null);
            // the domain picked in the switch; '' is the first PegaProx manages
            const [pick, setPick] = useState('');
            const alive = useRef(true);
            const statusSeq = useRef(0);
            const jobsSeq = useRef(0);
            // the jobs of the last job list read, id -> { kind, running }; null until a list was read
            const seenJobs = useRef(null);
            // the jobs whose end went to onJobEnd already, from the job list or from a dialog
            const toldEnd = useRef(new Set());
            const searching = useRef(false);
            const sw = !!st.body && !!st.body.switches && st.body.switches.enabled === true;
            const switches = st.body && st.body.switches && typeof st.body.switches === 'object' ? st.body.switches : null;
            const swKey = switches ? JSON.stringify(switches) : '';
            const gate = useMemo(() => crOcGate(user, haReadOnly, switches), [user, haReadOnly, sw, swKey]);
            const full = !!st.body && st.body.full === true;
            const defaults = st.body && st.body.defaults && typeof st.body.defaults === 'object' ? st.body.defaults : null;
            // the timer below is set up once and reads this, not the gate of its first render
            const adminNow = useRef(false);
            adminNow.current = gate.admin;

            const readStatus = async () => {
                const my = ++statusSeq.current;
                const r = await crOcCall(getAuthHeaders, 'GET', `${base}/status`, undefined, 30000);
                if (!alive.current || my !== statusSeq.current) return;
                if (r.ok && Array.isArray(r.data.domains)) setSt({ state: 'ok', body: r.data, why: '' });
                else setSt(s => ({ state: s.body ? 'stale' : 'error', body: s.body, why: crOcWhy(t, r) }));
            };
            const readJobs = async () => {
                const my = ++jobsSeq.current;
                const r = await crOcCall(getAuthHeaders, 'GET', `${base}/jobs`, undefined, 30000);
                if (!alive.current || my !== jobsSeq.current || !r.ok) return;
                const list = Array.isArray(r.data) ? r.data : Array.isArray(r.data.jobs) ? r.data.jobs : null;
                if (!list) return;
                const runs = list.filter(j => j && j.state === 'running' && CR_OC_JOB_RE.test(String(j.id || '')));
                const live = runs[0];
                setRunning(live ? { id: live.id, kind: String(live.kind || '') } : null);
                // a job has ended when the last list named it running and this one does not, or when
                // this list is the first to name it and it is over already: another session started
                // it between two reads. The status is read again, and the storage list around the
                // panel once per job. The first list read ends nothing. An aio fix adds and removes
                // no Proxmox VE storage
                const was = seenJobs.current;
                const now = new Map(list.filter(j => j && CR_OC_JOB_RE.test(String(j.id || '')))
                    .map(j => [String(j.id), { kind: String(j.kind || ''), running: j.state === 'running' }]));
                seenJobs.current = now;
                if (!was) return;
                const gone = [];
                const end = (id, kind) => { if (!toldEnd.current.has(id)) gone.push({ id, kind }); };
                was.forEach((w, id) => { if (w.running && !(now.get(id) || {}).running) end(id, w.kind); });
                now.forEach((j, id) => { if (!j.running && !was.has(id)) end(id, j.kind); });
                if (!gone.length) return;
                gone.forEach(w => toldEnd.current.add(w.id));
                readStatus();
                if (onJobEnd && gone.some(w => w.kind !== 'aio-fix')) onJobEnd();
            };
            // logs in to every node of the cluster: once when the panel opens, again on a click
            const discover = async () => {
                if (searching.current) return;
                searching.current = true;
                setDisc({ state: 'running', body: null, why: '' });
                const r = await crOcCall(getAuthHeaders, 'GET', `${base}/discover`, undefined, CR_OC_LIVE_MS);
                searching.current = false;
                if (!alive.current) return;
                if (r.ok && Array.isArray(r.data.domains)) setDisc({ state: 'done', body: r.data, why: '' });
                else setDisc({ state: 'error', body: null, why: crOcWhy(t, r) });
                readStatus();
            };
            const changed = () => { readStatus(); if (gate.admin) readJobs(); };
            // a job that ended in a dialog may have added or removed a Proxmox VE storage: the storage
            // list around the panel reads its list again, once for that job, whether the dialog or the
            // job list saw the end first. The other jobs the list saw running stay watched
            const ended = (job) => {
                const id = job && typeof job === 'object' && job.id ? String(job.id) : '';
                if (!id) seenJobs.current = null;
                changed();
                if (id && toldEnd.current.has(id)) return;
                if (id) toldEnd.current.add(id);
                if (onJobEnd) onJobEnd();
            };

            useEffect(() => {
                alive.current = true;
                readStatus();
                if (gate.admin) {
                    discover();
                    readJobs();
                }
                return () => { alive.current = false; };
            }, []);
            // the cache again now and then: a dictionary read on the server, no login anywhere.
            // The job list as well, a read of the database: an aio fix runs on a claim the status
            // does not name, so only /jobs shows one that another admin started, and only /jobs
            // drops a job seen running once it ended
            useEffect(() => {
                let timer = null;
                const tick = () => {
                    readStatus();
                    if (adminNow.current) readJobs();
                    timer = setTimeout(tick, CR_OC_STATUS_EVERY);
                };
                timer = setTimeout(tick, CR_OC_STATUS_EVERY);
                return () => clearTimeout(timer);
            }, []);
            // a job ended and the server looks at its domain again: the status is read once that
            // look is there, not a minute later. Each answer that still says so sets the next read
            const refreshing = !!st.body && crOcList(st.body.domains).some(x => x.refreshing === true);
            useEffect(() => {
                if (!refreshing) return undefined;
                const timer = setTimeout(readStatus, CR_OC_REFRESH_MS);
                return () => clearTimeout(timer);
            }, [st.body]);

            if (!gate.view) return null;
            const body = st.body;
            const domains = body ? crOcList(body.domains) : [];
            const managed = domains.filter(d => d.managed === true);
            const fromStatus = crOcRunningId(body);
            const job = running || (fromStatus ? { id: fromStatus, kind: '' } : null);
            const unread = disc.body && disc.body.nodes && typeof disc.body.nodes === 'object'
                ? Object.keys(disc.body.nodes).filter(n => !(disc.body.nodes[n] && disc.body.nodes[n].readable)).sort(crCompare) : [];
            const close = () => { setDlg(null); changed(); };
            // a dialog of cr_ocfs2_ops.js, by the name it was opened with
            const Ops = dlg && dlg.kind === 'ops' ? crOcPart(dlg.part) : null;

            // the domain shown: the one picked, else the first PegaProx manages, else the first found
            const picked = domains.find(x => x.domain === pick) || domains.find(x => x.managed === true) || domains[0] || null;
            const pst = picked ? CR_OC_STATE[crOcWorstState(picked)] : null;
            const pdead = picked ? crOcDeadTimeOf(picked) : null;
            const pheads = picked ? crOcHealthRows(picked).filter(r => CR_OC_ATTENTION.includes(r.sev))
                .map(r => (r.head ? t(r.head) : (r.msgs[0] && r.msgs[0].text) || r.code)).join('\n') : '';
            const searchBtn = gate.admin && full ? (
                <CrButton icon={<Icons.Search />} onClick={discover} disabled={disc.state === 'running'} data-cr-oc-discover="">
                    {t('ocfs2SearchAgain')}
                </CrButton>
            ) : null;
            const refreshBtn = <CrButton icon={<Icons.RefreshCw />} onClick={changed} data-cr-oc-refresh="" aria-label={t('refresh')} title={t('refresh')} />;
            // the wizard opens from the empty view, or from the line over the domains PegaProx only found
            const setUp = body && full && !managed.length && gate.domain && !job ? (
                <CrButton variant="primary" icon={<Icons.Plus />} onClick={() => setDlg({ kind: 'wizard' })} data-cr-oc-wizard-open="">
                    {t('ocfs2SetUp')}
                </CrButton>
            ) : null;

            return (
                <div className="cr-oc" data-cr-oc="" data-cr-oc-switch={body ? (sw ? 'on' : 'off') : ''}>
                    {st.state === 'loading' && <CrNcState id="oc-status" kind="loading" />}
                    {st.state === 'error' && <CrNcState id="oc-status" kind="error" onRetry={readStatus}>{st.why}</CrNcState>}
                    {st.state === 'stale' && <CrNcState id="oc-status" kind="warning" onRetry={readStatus}>{crFill(t('ocfs2StatusOld'), { why: st.why })}</CrNcState>}
                    {body && !sw && (
                        <CrNcState id="oc-switch" kind="info" data-cr-oc-switch-note="">
                            <p>{t('ocfs2SwitchOff')}</p>
                            <p className="cr-muted">{t('ocfs2SwitchWhere')}</p>
                        </CrNcState>
                    )}
                    {body && sw && gate.admin && !gate.live && <CrNcState id="oc-standby" kind="info">{t('ocfs2Standby')}</CrNcState>}
                    {disc.state === 'running' && <CrNcState id="oc-discover" kind="loading">{t('ocfs2Searching')}</CrNcState>}
                    {disc.state === 'error' && <CrNcState id="oc-discover" kind="warning">{crFill(t('ocfs2SearchFailed'), { why: disc.why })}</CrNcState>}
                    {unread.length > 0 && <CrNcState id="oc-discover-unread" kind="warning">{crFill(t('ocfs2SearchUnread'), { nodes: unread.join(', ') })}</CrNcState>}
                    {job && full && (
                        <CrNcState id="oc-job" kind="loading" data-cr-oc-running={job.id}>
                            <span>{job.kind ? crFill(t('ocfs2JobRunsKind'), { kind: crOcKindWord(t, job.kind) }) : t('ocfs2JobRuns')}</span>
                            <CrButton className="cr-btn-xs" onClick={() => setDlg({ kind: 'job', id: job.id })} data-cr-oc-show-job={job.id}>{t('ocfs2ShowLog')}</CrButton>
                        </CrNcState>
                    )}
                    {setUp && domains.length > 0 && (
                        <CrNcState id="oc-setup" kind="info" data-cr-oc-setup="">
                            <span>{t('ocfs2NoneManaged')}</span>
                            {setUp}
                        </CrNcState>
                    )}
                    {body && full && !managed.length && domains.length > 0 && gate.write && !gate.domain && (
                        <p className="cr-sb-fine" data-cr-oc-setup-admin="">{t('ocfs2SetUpAdminOnly')}</p>
                    )}

                    {domains.length > 1 && (
                        <div className="cr-oc-domains">
                            <span className="cr-oc-domains-label">{t('ocfs2DomainPick')}</span>
                            <div className="cr-seg" role="group" aria-label={t('ocfs2DomainPick')}>
                                {managed.concat(domains.filter(x => x.managed !== true)).map(x => {
                                    const on = !!picked && x.domain === picked.domain;
                                    const xs = CR_OC_STATE[crOcWorstState(x)];
                                    return (
                                        <button key={`${x.managed ? 'm' : 'f'}-${x.domain}`} type="button" className={on ? 'active' : ''} aria-pressed={on}
                                            title={Number.isFinite(x.age_s) ? crFill(t('ocfs2CheckedAgo'), { n: Math.max(0, Math.floor(x.age_s / 60)) }) : t('ocfs2NotCheckedYet')}
                                            onClick={() => setPick(x.domain)} data-cr-oc-domain-pick={x.domain}>
                                            <span>{x.display_name || x.domain}</span>
                                            <span className="cr-oc-dot" title={t(xs[1])}><CrBadge tone={xs[0]} /></span>
                                            {x.managed !== true && <span className="cr-muted">{t('ocfs2NotManaged')}</span>}
                                        </button>
                                    );
                                })}
                            </div>
                        </div>
                    )}
                    {picked && (
                        <CrObjectHeader kind="ocfs2" icon={<Icons.Layers />} name={picked.display_name || picked.domain}
                            id={picked.display_name && picked.display_name !== picked.domain ? picked.domain : null}
                            status={<CrBadge tone={pst[0]} title={pheads || undefined}>{t(pst[1])}</CrBadge>}
                            badges={<CrBadge tone={picked.managed === true ? 'info' : 'neutral'}>{t(picked.managed === true ? 'ocfs2Managed' : 'ocfs2NotManaged')}</CrBadge>}
                            meta={[
                                pdead && { key: 'deadtime', label: t('ocfs2MetaDeadTime'),
                                           value: crFill(t('ocfs2MetaDeadValue'), { seconds: pdead.seconds != null ? pdead.seconds : '?', mode: t(CR_OC_DEAD_WORD[pdead.mode][0]) }) },
                                { key: 'checked', label: t('ocfs2MetaChecked'),
                                  value: Number.isFinite(picked.age_s) ? crFill(t('ocfs2MetaAgo'), { n: Math.max(0, Math.floor(picked.age_s / 60)) }) : t('ocfs2MetaNever') },
                            ]}
                            actions={(
                                <>
                                    {searchBtn}
                                    {picked.managed === true && full && gate.bundle && crOcPart('CrOcBundleDialog') && (
                                        <CrButton icon={<Icons.LifeBuoy />} onClick={() => setDlg({ kind: 'ops', part: 'CrOcBundleDialog', d: picked })} data-cr-oc-bundle={picked.domain}>
                                            {t('ocfs2Bundle')}
                                        </CrButton>
                                    )}
                                    {refreshBtn}
                                </>
                            )} />
                    )}

                    {domains.map(d => (
                        <CrOcDomain key={`${d.managed ? 'm' : 'f'}-${d.domain}`} clusterId={clusterId} d={d} gate={gate} full={full}
                            hidden={!picked || d !== picked} onOpen={setDlg} onJob={id => setDlg({ kind: 'job', id })} onChanged={changed} />
                    ))}
                    {body && !domains.length && (
                        <section className="cr-sb-empty" aria-labelledby="cr-oc-empty-title">
                            <span className="cr-sb-empty-ico" aria-hidden="true"><Icons.Layers /></span>
                            <div className="cr-sb-empty-body">
                                <h3 className="cr-sb-empty-title" id="cr-oc-empty-title" data-cr-oc-empty={disc.state}>
                                    {!full ? t('ocfs2NoneManaged') : disc.state === 'done' ? t('ocfs2NoneFound')
                                        : disc.state === 'error' ? t('ocfs2NoneManagedUnknown') : t('ocfs2NoneManaged')}
                                </h3>
                                <p className="cr-sb-empty-text">{t('ocfs2SetUpHint')}</p>
                                <div className="cr-sb-empty-act" data-cr-oc-setup="">
                                    {setUp}
                                    {searchBtn}
                                    {refreshBtn}
                                </div>
                                {full && gate.write && !gate.domain && <p className="cr-sb-fine" data-cr-oc-setup-admin="">{t('ocfs2SetUpAdminOnly')}</p>}
                            </div>
                        </section>
                    )}
                    {body && full && (
                        <p className="cr-muted cr-oc-guide" data-cr-oc-guide="">{t('ocfs2GuideHint')} <a href={CR_OC_GUIDE} target="_blank" rel="noopener noreferrer">{t('ocfs2GuideLink')}</a></p>
                    )}

                    {dlg && dlg.kind === 'wizard' && <CrOcWizard clusterId={clusterId} defaults={defaults} onClose={close} onChanged={ended} />}
                    {dlg && dlg.kind === 'store' && <CrOcStoreDialog clusterId={clusterId} d={dlg.d} mode={dlg.mode} defaults={defaults} onClose={close} onChanged={ended} />}
                    {dlg && dlg.kind === 'remove-store' && (
                        <CrOcRemoveStoreDialog clusterId={clusterId} d={dlg.d} ds={dlg.ds} onOpen={setDlg} onClose={close} onChanged={ended} />
                    )}
                    {dlg && dlg.kind === 'options' && (
                        <CrOcStoreOptionsDialog clusterId={clusterId} d={dlg.d} ds={dlg.ds} gate={gate} defaults={defaults} preset={dlg.preset}
                            onClose={close} onChanged={changed} />
                    )}
                    {dlg && dlg.kind === 'simple' && (
                        <CrOcSimpleDialog clusterId={clusterId} op={dlg.op} form={dlg.form} label={dlg.label} texts={dlg.texts} onClose={close} onChanged={ended} />
                    )}
                    {Ops && (
                        <Ops clusterId={clusterId} d={dlg.d} ds={dlg.ds} storeid={dlg.ds ? dlg.ds.storeid : undefined} node={dlg.node}
                            gate={gate} full={full} onClose={close} onChanged={ended} />
                    )}
                    {dlg && dlg.kind === 'aio' && <CrOcAioDialog clusterId={clusterId} pending={dlg.pending} onClose={close} onChanged={changed} />}
                    {dlg && dlg.kind === 'dead-time' && <CrOcDeadTimeDialog clusterId={clusterId} d={dlg.d} onClose={close} onChanged={ended} />}
                    {dlg && dlg.kind === 'job' && <CrOcJobDialog clusterId={clusterId} jobId={dlg.id} onClose={close} onChanged={ended} />}
                </div>
            );
        }
