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
        // Every write is planned first and sends the digest of the plan on screen. A plan that
        // formats LUNs wants the last 8 characters of each WWID typed, and the routes that ask
        // for it get the password again. A job is read every CR_OC_POLL until it ends. Without
        // cluster.admin the panel is the read-only status; with the server switch off nothing
        // on it writes.
        // ═══════════════════════════════════════════════════════════

        const CR_OC_POLL = 2000;
        const CR_OC_STATUS_EVERY = 60000;
        // /discover, /luns, /preflight and /plan log in to every node they name
        const CR_OC_LIVE_MS = 240000;
        const CR_OC_SEND_MS = 60000;
        const CR_OC_NODES = [3, 8];
        const CR_OC_HB = [3, 5];
        const CR_OC_SLOTS_MAX = 255;
        const CR_OC_TEXT_MAX = 64;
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
                                  plan: 'ocfs2StepPlan', job: 'ocfs2StepJob' };

        const crOcBase = (cid) => `/clusters/${encodeURIComponent(cid)}/ocfs2`;
        const crOcLast8 = (wwid) => String(wwid || '').slice(-8);
        const crOcText = (v) => typeof v === 'string' && v.trim().length <= CR_OC_TEXT_MAX && !CR_OC_CONTROL.test(v);
        // an array label goes into a comma list of the plan's query
        const crOcLabel = (v) => crOcText(v) && v.trim() !== '' && !v.includes(',');
        // a guest of aio.pending: drives still on io_uring, and drives set already that wait for a stop and start
        const crOcDrives = (g) => (Array.isArray(g && g.drives) ? g.drives.map(String) : []);
        const crOcWaiting = (g) => (Array.isArray(g && g.waiting) ? g.waiting.map(String) : []);
        const crOcList = (v) => (Array.isArray(v) ? v.filter(x => x && typeof x === 'object') : []);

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
            return r.error || (r.status ? `HTTP ${r.status}` : t('ocfs2NoAnswer'));
        }

        // what the routes let this account do. The panel stands on the status, which is
        // storage.view: without it the panel shows nothing and asks no node, cluster.admin or not.
        // Every other read and write is cluster.admin; a domain and the node scripts take the
        // Admin role, a datastore storage.create or storage.delete on top. A standby writes
        // nothing, and nothing writes while the server switch is off
        function crOcGate(user, haReadOnly, switchOn) {
            const perms = Array.isArray(user && user.permissions) ? user.permissions : [];
            const role = !!user && user.role === 'admin';
            const has = (p) => role || perms.includes(p);
            const view = has('storage.view');
            const admin = view && has('cluster.admin');
            const write = admin && !haReadOnly && switchOn === true;
            return {
                view, admin, on: switchOn === true, live: !haReadOnly, write,
                domain: write && role, scripts: write && role,
                create: write && has('storage.create'), remove: write && has('storage.delete'),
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

        // what a plan is asked for, from the values on screen
        function crOcPlanParams(op, f) {
            const flag = (v) => (v ? 1 : 0);
            if (op === 'domain-create') {
                return { nodes: f.nodes, hb: f.hb.map(h => h.wwid), arrays: f.hb.map(h => h.array.trim()), name: f.name.trim(),
                         packages: flag(f.packages), aio_autofix: flag(f.aio_autofix), ha_maintenance: flag(f.ha_maintenance) };
            }
            if (op === 'datastore-create') return { wwid: f.wwid, storeid: f.storeid, slots: f.slots, snapshot_mode: f.snapshot_mode };
            if (op === 'datastore-import') return { wwid: f.wwid, storeid: f.storeid, snapshot_mode: f.snapshot_mode };
            if (op === 'datastore-delete' || op === 'datastore-mount') return { storeid: f.storeid };
            return {};
        }

        // the write a plan is agreed to with, field for field as its route takes it; agreed holds
        // the digest of the plan on screen, the password and what was typed
        const CR_OC_WRITES = {
            'domain-create': (f, a) => ({ method: 'POST', path: '/domain', body: {
                nodes: f.nodes, hb: f.hb.map(h => ({ wwid: h.wwid, array: h.array.trim() })), name: f.name.trim(),
                packages: !!f.packages, aio_autofix: !!f.aio_autofix, ha_maintenance: !!f.ha_maintenance,
                digest: a.digest, password: a.password, typed: a.typed } }),
            'domain-delete': (f, a) => ({ method: 'DELETE', path: '/domain', body: { digest: a.digest, password: a.password } }),
            'datastore-create': (f, a) => ({ method: 'POST', path: '/datastores', body: {
                wwid: f.wwid, storeid: f.storeid, slots: f.slots, snapshot_mode: f.snapshot_mode,
                digest: a.digest, password: a.password, typed: a.typed } }),
            'datastore-import': (f, a) => ({ method: 'POST', path: '/datastores/import', body: {
                wwid: f.wwid, storeid: f.storeid, snapshot_mode: f.snapshot_mode, digest: a.digest, password: a.password } }),
            'datastore-delete': (f, a) => ({ method: 'DELETE', path: `/datastores/${encodeURIComponent(f.storeid)}`,
                                             body: { digest: a.digest, password: a.password } }),
            'datastore-mount': (f, a) => ({ method: 'POST', path: `/datastores/${encodeURIComponent(f.storeid)}/mount`,
                                            body: { digest: a.digest } }),
            'scripts-update': (f, a) => ({ method: 'POST', path: '/scripts', body: { digest: a.digest } }),
        };
        // the routes that want the password again
        const CR_OC_PASSWORD = ['domain-create', 'domain-delete', 'datastore-create', 'datastore-import', 'datastore-delete'];

        // the LUNs a write formats, in the order their WWIDs are typed: the heartbeat LUNs of a
        // new domain, the LUN of a new datastore, nothing for anything else
        function crOcFormats(op, f) {
            if (op === 'domain-create') return f.hb.map(h => h.wwid);
            if (op === 'datastore-create') return [f.wwid];
            return [];
        }

        // what the plan asks to be typed, whether that is exactly the LUNs on screen, and whether
        // the password goes along. A plan that would format other LUNs than the ones picked here,
        // or none while one is formatted, is not the write this dialog shows
        function crOcConfirm(op, f, plan) {
            const c = plan && plan.confirm && typeof plan.confirm === 'object' ? plan.confirm : {};
            const asked = Array.isArray(c.type_text) ? c.type_text.map(String) : null;
            const want = crOcFormats(op, f).map(crOcLast8);
            return { asked: asked || [], same: !!asked && asked.length === want.length && asked.every((x, i) => x === want[i]),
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
        function crOcOptionsBody(edits, stored) {
            const out = {};
            ['aio_autofix', 'ha_maintenance'].forEach(k => { if (typeof edits[k] === 'boolean' && edits[k] !== stored[k]) out[k] = edits[k]; });
            return out;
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

        // --- the parts ----------------------------------------------------------------------------

        // items of a plan or of a look, the worst first
        function CrOcItems({ id, items, empty }) {
            const { t } = useTranslation();
            const rank = (i) => (i.severity in CR_OC_SEV_RANK ? CR_OC_SEV_RANK[i.severity] : 9);
            const list = crOcList(items).slice().sort((a, b) => rank(a) - rank(b));
            if (!list.length) return empty ? <p className="cr-muted" data-cr-oc-items-empty={id}>{empty}</p> : null;
            return (
                <ul className="cr-oc-items" data-cr-oc-items={id}>
                    {list.map((i, n) => {
                        const sev = CR_OC_SEV[i.severity] || ['neutral', 'ocfs2SevInfo'];
                        return (
                            <li key={`${i.code}-${n}`} data-cr-oc-item={i.code || ''} data-cr-oc-sev={i.severity || ''}>
                                <CrBadge tone={sev[0]}>{t(sev[1])}</CrBadge>
                                {i.node && <span className="cr-mono">{String(i.node)}</span>}
                                <span>{String(i.message || i.code || '')}</span>
                            </li>
                        );
                    })}
                </ul>
            );
        }

        // the numbers a plan worked out. The plan of a domain or of a new datastore works all of its
        // rows out, so a gap there says "not reported"; an import shows only what it could read
        function CrOcFacts({ op, facts }) {
            const { t } = useTranslation();
            const f = facts && typeof facts === 'object' ? facts : {};
            const num = (v) => (Number.isFinite(v) ? v : null);
            const bytes = (v) => (Number.isFinite(v) ? crBytes(v) : null);
            const secs = (v) => (Number.isFinite(v) ? crFill(t('ocfs2Seconds'), { n: v }) : null);
            const pairs = (o) => (o && typeof o === 'object' ? Object.keys(o).sort(crCompare).map(k => `${k} ${o[k]}`).join(', ') : null);
            let rows = [];
            if (op === 'domain-create') {
                rows = [
                    { k: 'cluster', label: t('ocfs2ClusterName'), value: f.cluster_name, mono: true },
                    { k: 'threshold', label: t('ocfs2Threshold'), value: num(f.threshold) },
                    { k: 'dead', label: t('ocfs2DeadTime'), value: secs(f.dead_time_s) },
                    { k: 'budget', label: t('ocfs2PathBudget'), value: secs(f.budget_s) },
                    { k: 'numbers', label: t('ocfs2NodeNumbers'), value: pairs(f.numbers), wide: true },
                    { k: 'placement', label: t('ocfs2Placement'), value: pairs(f.placement), wide: true },
                ];
            } else if (op === 'datastore-create' || op === 'datastore-import') {
                const la = num(f.localalloc_mb);
                rows = [
                    { k: 'size', label: t('size'), value: bytes(f.size_bytes) },
                    { k: 'min', label: t('ocfs2MinSize'), value: bytes(f.min_size_bytes) },
                    { k: 'slots', label: t('ocfs2Slots'), value: num(f.slots) },
                    { k: 'journal', label: t('ocfs2Journals'), value: bytes(f.journal_bytes) },
                    { k: 'localalloc', label: t('ocfs2LocalAlloc'), wide: true, value: la == null ? null
                        : crFill(t('ocfs2LocalAllocValue'), { mb: la, cost: bytes(f.localalloc_cost_bytes) || '?' }) },
                    { k: 'snapshots', label: t('ocfs2Snapshots'), value: f.snapshot_mode === 'volume-chain' ? t('ocfs2SnapChainShort')
                        : f.snapshot_mode === 'internal' ? t('ocfs2SnapInternalShort') : null },
                ];
                if (op === 'datastore-import') rows = rows.filter(r => r.value != null && r.value !== '');
            }
            if (!rows.length) return null;
            return <CrNcKv id={`oc-facts-${op}`} rows={rows} />;
        }

        function CrOcPlanView({ op, plan, compact }) {
            const { t } = useTranslation();
            const steps = crOcList(plan.steps);
            return (
                <div className="cr-oc-stack" data-cr-oc-plan={op} data-cr-oc-plan-ok={plan.ok === true ? '1' : '0'}>
                    {plan.ok !== true && <CrNcState id={`oc-refused-${op}`} kind="error">{t('ocfs2PlanRefused')}</CrNcState>}
                    <CrOcFacts op={op} facts={plan.facts} />
                    <CrOcItems id="refusals" items={plan.refusals} />
                    <CrOcItems id="warnings" items={plan.warnings} />
                    <CrOcItems id="infos" items={plan.infos} />
                    {!compact && steps.length > 0 && (
                        <div>
                            <h4 className="cr-nn-sub">{t('ocfs2PlanSteps')}</h4>
                            <ol className="cr-oc-plan-steps" data-cr-oc-plan-steps="">
                                {steps.map((s, i) => <li key={s.id || i} data-cr-oc-plan-step={s.id || ''}>{String(s.text || s.id || '')}</li>)}
                            </ol>
                        </div>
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
                    if (r.ok && r.data.id === jobId && typeof r.data.state === 'string') {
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
        // onBusy tells the dialog around it that a Start is on its way, which keeps it open
        function CrOcFlow({ clusterId, op, form, intro, onJob, onEnd, onBusy }) {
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
            const lose = c && (c.asked.length > 0 || /-delete$/.test(op));

            const start = async () => {
                if (sending || jobId || !armed) return;
                const req = CR_OC_WRITES[op](form, { digest: p.digest, password, typed: c.asked.map((_, i) => String(typed[i] || '').trim()) });
                setSending(true);
                setWhy('');
                if (onBusy) onBusy(true);
                // the server plans once more before it starts the job, as long as a plan read takes
                const r = await crOcCall(getAuthHeaders, req.method, `${base}${req.path}`, req.body, CR_OC_LIVE_MS);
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
            const wwids = crOcFormats(op, form);
            return (
                <div className="cr-oc-stack" data-cr-oc-flow={op}>
                    {intro}
                    {plan.state === 'loading' && <CrNcState id={`oc-plan-${op}`} kind="loading">{t('ocfs2PlanReading')}</CrNcState>}
                    {plan.state === 'error' && <CrNcState id={`oc-plan-${op}`} kind="error" onRetry={read}>{plan.why}</CrNcState>}
                    {p && <CrOcPlanView op={op} plan={p} />}
                    {p && p.ok === true && !c.same && (
                        <CrNcState id={`oc-other-luns-${op}`} kind="error" data-cr-oc-other-luns="">{t('ocfs2PlanOtherLuns')}</CrNcState>
                    )}
                    {p && p.ok === true && c.same && (c.asked.length > 0 || c.password) && (
                        <div className="cr-oc-stack" data-cr-oc-confirm={op}>
                            {c.asked.map((x, i) => {
                                const label = crFill(t('ocfs2TypeLast8'), { wwid: wwids[i] || '' });
                                return (
                                    <label key={i} className="cr-nn-typename" data-cr-oc-typed={i}>
                                        <span>{label}</span>
                                        <input type="text" className="cr-input cr-nc-mono-input" value={typed[i] || ''} disabled={sending}
                                            autoComplete="off" spellCheck={false} aria-label={label} data-cr-oc-typed-input={i}
                                            onChange={e => { const v = e.target.value; setTyped(list => { const out = list.slice(); out[i] = v; return out; }); }} />
                                    </label>
                                );
                            })}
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
                    {plan.state !== 'loading' && (
                        <div className="cr-oc-actions">
                            <CrButton icon={<Icons.RefreshCw />} onClick={read} disabled={sending} data-cr-oc-replan={op}>{t('ocfs2PlanAgain')}</CrButton>
                            {p && (
                                <CrButton variant={lose ? 'danger' : 'primary'} onClick={start} disabled={!armed || sending} data-cr-oc-start={op}>
                                    {sending ? t('ocfs2Starting') : t('ocfs2Start')}
                                </CrButton>
                            )}
                        </div>
                    )}
                </div>
            );
        }

        // --- what the wizard and the datastore dialog pick from -------------------------------------

        // a LUN of GET /luns: its size, who makes it, its paths per node and why it is refused
        function CrOcLunRow({ lun, nodes, control, extra }) {
            const { t } = useTranslation();
            const per = lun.nodes && typeof lun.nodes === 'object' ? lun.nodes : {};
            return (
                <tr data-cr-oc-lun={lun.wwid} data-cr-oc-eligible={lun.eligible === true ? '1' : '0'}>
                    <td>{control}</td>
                    <td><span className="cr-mono">{lun.wwid}</span></td>
                    <td>{Number.isFinite(lun.size_bytes) ? crBytes(lun.size_bytes) : <CrNcMissing />}</td>
                    <td>{[lun.vendor, lun.model].filter(Boolean).join(' ') || <CrNcMissing />}</td>
                    <td>
                        <span className="cr-oc-chips">
                            {nodes.map(n => {
                                const e = per[n] || {};
                                const ok = e.present === true && Number.isFinite(e.active_paths) && e.active_paths >= 2;
                                return (
                                    <span key={n} className="cr-oc-chip" data-on={e.present !== true ? '0' : ok ? '1' : '0'} data-cr-oc-paths={n}>
                                        {e.present === true && Number.isFinite(e.active_paths)
                                            ? crFill(t('ocfs2PathsOn'), { node: n, n: e.active_paths, of: Number.isFinite(e.total_paths) ? e.total_paths : '?' })
                                            : crFill(t('ocfs2LunMissingOn'), { node: n })}
                                    </span>
                                );
                            })}
                        </span>
                        {extra}
                        {lun.eligible !== true && <CrOcItems id={`lun-${lun.wwid}`} items={lun.refusals} />}
                    </td>
                </tr>
            );
        }

        function CrOcLunTable({ id, luns, nodes, render, extra }) {
            const { t } = useTranslation();
            return (
                <div className="cr-table-scroll">
                    <table className="corp-datagrid cr-table cr-nn-table" aria-label={t('ocfs2Luns')} data-cr-oc-luns={id}>
                        <thead>
                            <tr>
                                <th style={{ width: 32 }} />
                                <th>{t('ocfs2Wwid')}</th>
                                <th style={{ width: 90 }}>{t('size')}</th>
                                <th style={{ width: 140 }}>{t('ocfs2Vendor')}</th>
                                <th>{t('ocfs2PathsAndReasons')}</th>
                            </tr>
                        </thead>
                        <tbody>
                            {luns.map(l => <CrOcLunRow key={l.wwid} lun={l} nodes={nodes} control={render(l)} extra={extra ? extra(l) : null} />)}
                        </tbody>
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

        // the options of a datastore: its storage id, the slots of a new one and the snapshot mode
        function CrOcStoreOptions({ opt, set, nodes, withSlots }) {
            const { t } = useTranslation();
            const min = Math.min(CR_OC_SLOTS_MAX, 2 * nodes);
            const slots = parseInt(opt.slots, 10);
            const sidBad = opt.storeid !== '' && !CR_OC_STOREID_RE.test(opt.storeid);
            const slotsBad = withSlots && !(String(slots) === String(opt.slots).trim() && slots >= min && slots <= CR_OC_SLOTS_MAX);
            const mode = (m, word, hint) => (
                <label className="cr-nn-ack" data-cr-oc-snap={m}>
                    <input type="radio" name="cr-oc-snap" checked={opt.snapshot_mode === m} onChange={() => set('snapshot_mode', m)} />
                    <span><span className="cr-strong">{t(word)}</span><span className="cr-oc-explain">{t(hint)}</span></span>
                </label>
            );
            return (
                <div className="cr-oc-stack">
                    <div className="cr-nc-form">
                        <CrNcField id="oc-storeid" label={t('ocfs2StoreId')} hint={sidBad ? t('ocfs2StoreIdBad') : t('ocfs2StoreIdHint')}
                            hintTone={sidBad ? 'error' : undefined}>
                            <input id="cr-nc-oc-storeid" type="text" className="cr-input cr-nc-mono-input" value={opt.storeid} autoComplete="off"
                                spellCheck={false} onChange={e => set('storeid', e.target.value.trim())} data-cr-oc-field="storeid" />
                        </CrNcField>
                        {withSlots && (
                            <CrNcField id="oc-slots" label={t('ocfs2Slots')} hintTone={slotsBad ? 'error' : undefined}
                                hint={crFill(t(slotsBad ? 'ocfs2SlotsBad' : 'ocfs2SlotsHint'), { min, max: CR_OC_SLOTS_MAX })}>
                                <input id="cr-nc-oc-slots" type="number" min={min} max={CR_OC_SLOTS_MAX} className="cr-input" value={opt.slots}
                                    onChange={e => set('slots', e.target.value)} data-cr-oc-field="slots" />
                            </CrNcField>
                        )}
                    </div>
                    <div className="cr-oc-stack" role="radiogroup" aria-label={t('ocfs2Snapshots')} data-cr-oc-field="snapshot_mode">
                        <h4 className="cr-nn-sub">{t('ocfs2Snapshots')}</h4>
                        {mode('internal', 'ocfs2SnapInternal', 'ocfs2SnapInternalHint')}
                        {mode('volume-chain', 'ocfs2SnapChain', 'ocfs2SnapChainHint')}
                        <p className="cr-muted">{t('ocfs2SnapBoth')}</p>
                    </div>
                </div>
            );
        }

        const crOcStoreOk = (opt, nodes, withSlots) => {
            const slots = parseInt(opt.slots, 10);
            return CR_OC_STOREID_RE.test(opt.storeid) && (opt.snapshot_mode === 'internal' || opt.snapshot_mode === 'volume-chain')
                && (!withSlots || (String(slots) === String(opt.slots).trim() && slots >= Math.min(CR_OC_SLOTS_MAX, 2 * nodes) && slots <= CR_OC_SLOTS_MAX));
        };

        // said before the first datastore exists, and wherever a disk still runs io_uring
        function CrOcIoUring() {
            const { t } = useTranslation();
            return <CrNcState id="oc-io-uring" kind="warning" data-cr-oc-io-uring="">{t('ocfs2IoUringNote')}</CrNcState>;
        }

        // --- the wizard -----------------------------------------------------------------------------

        const CR_OC_WIZARD = ['pre', 'domain', 'lun', 'options', 'plan', 'job'];

        // a new domain on nodes of this cluster, and the first datastore on it when a LUN is picked.
        // The domain is planned and set up first; the datastore is planned only once its job is done
        // (its plan needs the domain), and starts on its own click
        function CrOcWizard({ clusterId, onClose, onChanged }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const base = crOcBase(clusterId);
            const [step, setStep] = useState('pre');
            const [cnodes, setCnodes] = useState({ state: 'loading', rows: [], why: '' });
            const [pick, setPick] = useState([]);
            const [pre, setPre] = useState({ state: 'idle', body: null, why: '', key: '' });
            const [packages, setPackages] = useState(false);
            const [name, setName] = useState('');
            const [hb, setHb] = useState([]);
            const [check, setCheck] = useState({ state: 'idle', body: null, why: '', key: '' });
            const [lun, setLun] = useState('');
            const [opt, setOpt] = useState({ storeid: '', slots: '', snapshot_mode: 'internal', aio_autofix: true, ha_maintenance: true });
            const [part, setPart] = useState('domain');
            const [ended, setEnded] = useState(null);
            const [busy, setBusy] = useState(false);
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const nodes = pick.slice().sort(crCompare);
            const nodeKey = nodes.join(',');
            const { luns, read: readLuns, fresh } = useCrOcLuns(clusterId, nodes);
            const set = (k, v) => setOpt(o => ({ ...o, [k]: v }));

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

            const domainForm = { nodes, hb, name, packages: needPackages && packages, aio_autofix: opt.aio_autofix, ha_maintenance: opt.ha_maintenance };
            const checkKey = JSON.stringify([nodeKey, hb, name.trim(), domainForm.packages]);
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
            const hbOk = hb.length >= CR_OC_HB[0] && hb.length <= CR_OC_HB[1] && hb.every(h => crOcLabel(h.array));
            const domainOk = hbOk && crOcText(name) && !!checkNow && checkNow.ok === true;

            const usable = luns.rows.filter(l => l.eligible === true);
            const dataLuns = luns.rows.filter(l => !hb.some(h => h.wwid === l.wwid));
            const dsForm = { wwid: lun, storeid: opt.storeid, slots: parseInt(opt.slots, 10), snapshot_mode: opt.snapshot_mode };
            // a LUN picked before it went into the heartbeat set, or one the last read no longer
            // offers, is no pick: Next waits for another LUN or for "no datastore"
            const lunOk = lun === '' || dataLuns.some(l => l.wwid === lun && l.eligible === true);
            const optOk = lunOk && (!lun || crOcStoreOk(opt, nodes.length, true));

            const toggleHb = (wwid, on) => setHb(list => (on ? (list.length < CR_OC_HB[1] && !list.some(h => h.wwid === wwid) ? [...list, { wwid, array: '' }] : list)
                : list.filter(h => h.wwid !== wwid)));
            const labelHb = (wwid, array) => setHb(list => list.map(h => (h.wwid === wwid ? { ...h, array } : h)));

            const go = (to) => {
                if (to === 'domain' && !(fresh && luns.state === 'ok')) {
                    // a LUN picked on other nodes is no pick here
                    setHb([]);
                    setLun('');
                    readLuns();
                }
                if (to === 'options' && opt.slots === '') set('slots', String(Math.min(CR_OC_SLOTS_MAX, 2 * nodes.length)));
                setStep(to);
            };
            const back = { domain: 'pre', lun: 'domain', options: 'lun', plan: 'options' }[step];
            const next = { pre: preOk && 'domain', domain: domainOk && 'lun', lun: lunOk && 'options', options: optOk && 'plan' }[step];
            const started = step === 'job' || part !== 'domain';

            const domainEnded = (job) => {
                setEnded(job);
                if (onChanged) onChanged(job);
            };

            return (
                <CrUpdDialog id="oc-wizard" title={t('ocfs2WizardTitle')} wide sticky busy={busy} onCancel={onClose}
                    footer={(
                        <>
                            <CrButton onClick={onClose} disabled={busy} data-cr-oc-wizard-close="">{t('close')}</CrButton>
                            {back && !started && !busy && <CrButton icon={<Icons.ArrowLeft />} onClick={() => setStep(back)} data-cr-oc-back="">{t('back')}</CrButton>}
                            {['pre', 'domain', 'lun', 'options'].includes(step) && (
                                <CrButton variant="primary" onClick={() => next && go(next)} disabled={!next} data-cr-oc-next={step}>{t('next')}</CrButton>
                            )}
                        </>
                    )}>
                    <div className="cr-oc-stack" data-cr-oc-wizard={step}>
                        <CrOcSteps steps={CR_OC_WIZARD} at={step} />

                        {step === 'pre' && (
                            <div className="cr-oc-stack" data-cr-oc-pre="">
                                <p className="cr-muted">{crFill(t('ocfs2PreIntro'), { min: CR_OC_NODES[0], max: CR_OC_NODES[1] })}</p>
                                {cnodes.state === 'loading' && <CrNcState id="oc-nodes" kind="loading" />}
                                {cnodes.state === 'error' && <CrNcState id="oc-nodes" kind="error">{cnodes.why}</CrNcState>}
                                <div className="cr-oc-chips" role="group" aria-label={t('nodes')}>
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
                                    <span className="cr-muted">{crFill(t('ocfs2NodesPicked'), { n: nodes.length })}</span>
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

                        {step === 'domain' && (
                            <div className="cr-oc-stack" data-cr-oc-domain-step="">
                                <div className="cr-nc-form">
                                    <CrNcField id="oc-name" label={t('ocfs2DisplayName')} hint={crOcText(name) ? t('ocfs2DisplayNameHint') : t('ocfs2TextBad')}
                                        hintTone={crOcText(name) ? undefined : 'error'}>
                                        <input id="cr-nc-oc-name" type="text" className="cr-input" value={name} maxLength={CR_OC_TEXT_MAX}
                                            onChange={e => setName(e.target.value)} data-cr-oc-field="name" />
                                    </CrNcField>
                                    <CrNcKv id="oc-domain-nodes" rows={[{ k: 'nodes', label: t('nodes'), value: nodes.join(', '), mono: true }]} />
                                </div>
                                <h4 className="cr-nn-sub">{crFill(t('ocfs2HbTitle'), { min: CR_OC_HB[0], max: CR_OC_HB[1] })}</h4>
                                <p className="cr-muted">{t('ocfs2HbIntro')}</p>
                                <CrOcLunState luns={luns} onRead={readLuns} />
                                {luns.state === 'ok' && luns.rows.length > 0 && (
                                    <CrOcLunTable id="hb" luns={luns.rows} nodes={nodes}
                                        render={l => (
                                            <input type="checkbox" aria-label={l.wwid} data-cr-oc-hb={l.wwid} checked={hb.some(h => h.wwid === l.wwid)}
                                                disabled={l.eligible !== true || (!hb.some(h => h.wwid === l.wwid) && hb.length >= CR_OC_HB[1])}
                                                onChange={e => toggleHb(l.wwid, e.target.checked)} />
                                        )}
                                        extra={l => {
                                            const h = hb.find(x => x.wwid === l.wwid);
                                            if (!h) return null;
                                            return (
                                                <label className="cr-nn-typename" data-cr-oc-array={l.wwid}>
                                                    <span>{crFill(t('ocfs2ArrayLabel'), { n: hb.indexOf(h) + 1 })}</span>
                                                    <input type="text" className="cr-input" value={h.array} maxLength={CR_OC_TEXT_MAX}
                                                        onChange={e => labelHb(l.wwid, e.target.value)} data-cr-oc-array-input={l.wwid} />
                                                </label>
                                            );
                                        }} />
                                )}
                                {luns.state === 'ok' && (
                                    <div className="cr-oc-row">
                                        <CrButton icon={<Icons.RefreshCw />} onClick={readLuns} data-cr-oc-luns-again="">{t('ocfs2LunsAgain')}</CrButton>
                                    </div>
                                )}
                                {hb.length > 0 && !hbOk && <p className="cr-nc-hint cr-nc-hint-warning">{crFill(t('ocfs2HbNeed'), { min: CR_OC_HB[0], max: CR_OC_HB[1] })}</p>}
                                <div className="cr-oc-row">
                                    <CrButton icon={<Icons.Activity />} onClick={runCheck} disabled={!hbOk || !crOcText(name) || check.state === 'loading'}
                                        data-cr-oc-check="">{t('ocfs2CheckDomain')}</CrButton>
                                    {check.state === 'ok' && !checkNow && <span className="cr-muted">{t('ocfs2CheckOld')}</span>}
                                </div>
                                {check.state === 'loading' && <CrNcState id="oc-check" kind="loading">{t('ocfs2PlanReading')}</CrNcState>}
                                {check.state === 'error' && check.key === checkKey && <CrNcState id="oc-check" kind="error">{check.why}</CrNcState>}
                                {checkNow && <CrOcPlanView op="domain-create" plan={checkNow} compact />}
                            </div>
                        )}

                        {step === 'lun' && (
                            <div className="cr-oc-stack" data-cr-oc-lun-step="">
                                <p className="cr-muted">{t('ocfs2LunIntro')}</p>
                                <label className="cr-nn-ack" data-cr-oc-lun-none="">
                                    <input type="radio" name="cr-oc-lun" checked={lun === ''} onChange={() => setLun('')} />
                                    <span>{t('ocfs2LunNone')}</span>
                                </label>
                                {dataLuns.length > 0 && (
                                    <CrOcLunTable id="data" luns={dataLuns} nodes={nodes}
                                        render={l => (
                                            <input type="radio" name="cr-oc-lun" aria-label={l.wwid} data-cr-oc-pick={l.wwid} checked={lun === l.wwid}
                                                disabled={l.eligible !== true} onChange={() => setLun(l.wwid)} />
                                        )} />
                                )}
                                {!usable.some(l => !hb.some(h => h.wwid === l.wwid)) && <p className="cr-muted">{t('ocfs2LunNoneLeft')}</p>}
                            </div>
                        )}

                        {step === 'options' && (
                            <div className="cr-oc-stack" data-cr-oc-options="">
                                {lun ? (
                                    <>
                                        <CrNcKv id="oc-first-lun" rows={[{ k: 'wwid', label: t('ocfs2FirstLun'), value: lun, mono: true }]} />
                                        <CrOcStoreOptions opt={opt} set={set} nodes={nodes.length} withSlots />
                                    </>
                                ) : <p className="cr-muted">{t('ocfs2DomainOnly')}</p>}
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

                        {(step === 'plan' || step === 'job') && part === 'domain' && (
                            <CrOcFlow key="domain" clusterId={clusterId} op="domain-create" form={domainForm}
                                intro={<p className="cr-muted">{t('ocfs2DomainPlanIntro')}</p>}
                                onBusy={setBusy} onJob={() => setStep('job')} onEnd={domainEnded} />
                        )}
                        {ended && part === 'domain' && ended.state === 'done' && lun && (
                            <div className="cr-oc-row" data-cr-oc-domain-done="">
                                <span>{crFill(t('ocfs2DomainReadyNext'), { storeid: opt.storeid })}</span>
                                <CrButton variant="primary" onClick={() => { setPart('datastore'); setStep('plan'); }} data-cr-oc-plan-datastore="">
                                    {t('ocfs2PlanDatastore')}
                                </CrButton>
                            </div>
                        )}
                        {ended && part === 'domain' && ended.state === 'done' && !lun && <CrNcState id="oc-domain-done" kind="info">{t('ocfs2DomainReady')}</CrNcState>}
                        {part === 'datastore' && (
                            <CrOcFlow key="datastore" clusterId={clusterId} op="datastore-create" form={dsForm}
                                intro={<p className="cr-muted">{crFill(t('ocfs2DatastorePlanIntro'), { storeid: opt.storeid })}</p>}
                                onBusy={setBusy} onJob={() => setStep('job')} onEnd={(j) => { if (onChanged) onChanged(j); }} />
                        )}
                    </div>
                </CrUpdDialog>
            );
        }

        // --- the dialogs of an existing domain ------------------------------------------------------

        // a new datastore from a free LUN, or one already formatted for this domain taken over
        function CrOcStoreDialog({ clusterId, d, mode, onClose, onChanged }) {
            const { t } = useTranslation();
            const nodes = Object.keys(d.nodes || {}).sort(crCompare);
            const op = mode === 'import' ? 'datastore-import' : 'datastore-create';
            const withSlots = op === 'datastore-create';
            const [step, setStep] = useState('lun');
            const [lun, setLun] = useState('');
            const [opt, setOpt] = useState({ storeid: '', slots: String(Math.min(CR_OC_SLOTS_MAX, 2 * nodes.length)), snapshot_mode: 'internal' });
            const [busy, setBusy] = useState(false);
            const { luns, read } = useCrOcLuns(clusterId, nodes);
            const set = (k, v) => setOpt(o => ({ ...o, [k]: v }));
            // opened on a click: its one read of the LUNs. A status that could not read the
            // domain lists no nodes, and a LUN read over no nodes is no answer
            useEffect(() => { if (nodes.length) read(); }, []);
            // an import takes a LUN that carries an OCFS2: the plan says whether it is this domain's
            const shown = mode === 'import' ? luns.rows.filter(l => crOcList(l.refusals).some(i => i.code === 'lun_has_ocfs2')) : luns.rows;
            const pickable = (l) => (mode === 'import' ? true : l.eligible === true);
            const form = withSlots ? { wwid: lun, storeid: opt.storeid, slots: parseInt(opt.slots, 10), snapshot_mode: opt.snapshot_mode }
                : { wwid: lun, storeid: opt.storeid, snapshot_mode: opt.snapshot_mode };
            // a pick counts while the last read offers it: a read again can take it away
            const lunOk = !!lun && luns.state === 'ok' && shown.some(l => l.wwid === lun && pickable(l));
            const next = { lun: lunOk && 'options', options: lunOk && crOcStoreOk(opt, nodes.length, withSlots) && 'plan' }[step];
            const title = crFill(t(mode === 'import' ? 'ocfs2ImportTitle' : 'ocfs2AddTitle'), { domain: d.display_name || d.domain });
            return (
                <CrUpdDialog id={`oc-${op}`} title={title} wide sticky busy={busy} onCancel={onClose}
                    footer={(
                        <>
                            <CrButton onClick={onClose} disabled={busy}>{t('close')}</CrButton>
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
                                {shown.length > 0 && (
                                    <CrOcLunTable id={mode} luns={shown} nodes={nodes}
                                        render={l => (
                                            <input type="radio" name="cr-oc-store-lun" aria-label={l.wwid} data-cr-oc-pick={l.wwid} checked={lun === l.wwid}
                                                disabled={!pickable(l)} onChange={() => setLun(l.wwid)} />
                                        )} />
                                )}
                                {luns.state === 'ok' && (
                                    <div className="cr-oc-row">
                                        <CrButton icon={<Icons.RefreshCw />} onClick={read}>{t('ocfs2LunsAgain')}</CrButton>
                                    </div>
                                )}
                            </>
                        )}
                        {step === 'options' && (
                            <>
                                <CrNcKv id="oc-store-lun" rows={[{ k: 'wwid', label: t('ocfs2Wwid'), value: lun, mono: true }]} />
                                <CrOcStoreOptions opt={opt} set={set} nodes={nodes.length} withSlots={withSlots} />
                                <CrOcIoUring />
                            </>
                        )}
                        {(step === 'plan' || step === 'job') && (
                            <CrOcFlow clusterId={clusterId} op={op} form={form} onBusy={setBusy} onJob={() => setStep('job')}
                                onEnd={(j) => { if (onChanged) onChanged(j); }} />
                        )}
                    </div>
                </CrUpdDialog>
            );
        }

        // the writes that need nothing but their plan: remove a datastore or the domain, mount a
        // datastore where it is missing, bring the node scripts up to date
        const CR_OC_SIMPLE = {
            'datastore-delete': { title: 'ocfs2RemoveStoreTitle', intro: 'ocfs2RemoveStoreIntro' },
            'domain-delete': { title: 'ocfs2RemoveDomainTitle', intro: 'ocfs2RemoveDomainIntro' },
            'datastore-mount': { title: 'ocfs2MountTitle', intro: 'ocfs2MountIntro' },
            'scripts-update': { title: 'ocfs2ScriptsTitle', intro: 'ocfs2ScriptsIntro' },
        };

        function CrOcSimpleDialog({ clusterId, op, form, label, onClose, onChanged }) {
            const { t } = useTranslation();
            const [busy, setBusy] = useState(false);
            const k = CR_OC_SIMPLE[op];
            return (
                <CrUpdDialog id={`oc-${op}`} title={crFill(t(k.title), { name: label || '' })} wide busy={busy} onCancel={onClose}
                    footer={<CrButton onClick={onClose} disabled={busy} data-cr-oc-dialog-close={op}>{t('close')}</CrButton>}>
                    <CrOcFlow clusterId={clusterId} op={op} form={form} intro={<p className="cr-muted">{t(k.intro)}</p>}
                        onBusy={setBusy} onEnd={(j) => { if (onChanged) onChanged(j); }} />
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
                <CrUpdDialog id="oc-aio" title={t('ocfs2AioTitle')} wide busy={busy} onCancel={onClose}
                    footer={(
                        <>
                            <CrButton onClick={onClose} disabled={busy} data-cr-oc-dialog-close="aio">{t('close')}</CrButton>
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

        // the two options of a managed domain. aio auto-fix is a database flag (200); HA maintenance
        // lives in domain.conf on the nodes, so a change of it comes back as a job (202)
        function CrOcOptions({ clusterId, d, canWrite, onJob, onChanged }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const stored = { aio_autofix: d.options.aio_autofix === true, ha_maintenance: d.options.ha_maintenance === true };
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
            const box = (k, word, hint) => (
                <label className="cr-nn-ack" data-cr-oc-option={k}>
                    <input type="checkbox" checked={draft[k]} disabled={!canWrite || busy} onChange={e => flip(k, e.target.checked)} />
                    <span><span className="cr-strong">{t(word)}</span><span className="cr-oc-explain">{t(hint)}</span></span>
                </label>
            );
            return (
                <div className="cr-oc-stack" data-cr-oc-options-of={d.domain}>
                    <h4 className="cr-nn-sub">{t('ocfs2DomainOptions')}</h4>
                    {box('aio_autofix', 'ocfs2AioAuto', 'ocfs2AioAutoHint')}
                    {box('ha_maintenance', 'ocfs2HaMaint', 'ocfs2HaMaintHint')}
                    {why && <CrNcState id="oc-options" kind="error">{why}</CrNcState>}
                    {canWrite && changed && (
                        <div className="cr-oc-actions">
                            <CrButton onClick={() => setEdits({})} disabled={busy}>{t('cancel')}</CrButton>
                            <CrButton variant="primary" onClick={save} disabled={busy} data-cr-oc-options-save="">{t('save')}</CrButton>
                        </div>
                    )}
                </div>
            );
        }

        // --- the status of one domain ---------------------------------------------------------------

        // the heartbeat from the look: the worst heartbeat item; not known while a node or the look
        // could not be read, which never reads as fine
        function crOcHeartbeat(d) {
            const hb = crOcList(d.items).filter(i => /^(heartbeat_|o2cb_not_running$)/.test(String(i.code || '')));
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

        function CrOcDomain({ clusterId, d, gate, full, onOpen, onJob, onChanged }) {
            const { t } = useTranslation();
            const nodes = Object.keys(d.nodes || {}).sort(crCompare);
            const managed = d.managed === true;
            const mine = managed && full;
            const st = CR_OC_STATE[d.state] || CR_OC_STATE.unknown;
            const hb = crOcHeartbeat(d);
            const stores = crOcList(d.datastores).filter(s => s.storeid);
            const aio = d.aio && typeof d.aio === 'object' ? d.aio : null;
            const pending = aio ? crOcList(aio.pending).filter(g => Number.isInteger(Number(g.vmid))) : [];
            const fixable = pending.filter(g => crOcDrives(g).length > 0);
            const fixed = aio ? crOcFixedByGuest(aio.fixed_recently) : [];
            const scripts = d.scripts && typeof d.scripts === 'object' ? d.scripts : null;
            const versions = scripts && scripts.nodes && typeof scripts.nodes === 'object' ? scripts.nodes : {};
            const drift = crOcDrift(d);
            const unknown = crOcList(d.unknown);
            const age = Number.isFinite(d.age_s) ? crFill(t('ocfs2CheckedAgo'), { n: Math.max(0, Math.floor(d.age_s / 60)) }) : t('ocfs2NotCheckedYet');
            const name = d.display_name || d.domain;
            const actions = mine ? (
                <>
                    {gate.create && <CrButton icon={<Icons.Plus />} onClick={() => onOpen({ kind: 'store', mode: 'create', d })} data-cr-oc-add={d.domain}>{t('ocfs2AddDatastore')}</CrButton>}
                    {gate.create && <CrButton icon={<Icons.Download />} onClick={() => onOpen({ kind: 'store', mode: 'import', d })} data-cr-oc-import={d.domain}>{t('ocfs2ImportDatastore')}</CrButton>}
                    {gate.domain && !stores.length && (
                        <CrButton variant="danger" icon={<Icons.Trash />} onClick={() => onOpen({ kind: 'simple', op: 'domain-delete', form: {}, label: name })}
                            data-cr-oc-remove-domain={d.domain}>{t('ocfs2RemoveDomain')}</CrButton>
                    )}
                </>
            ) : null;
            return (
                <CrNcSection id={`oc-${d.domain}`} title={name} desc={`${d.domain} · ${age}`} actions={actions}
                    data-cr-oc-domain={d.domain} data-cr-oc-managed={managed ? '1' : '0'} data-cr-oc-state={d.state || ''}
                    badge={(
                        <span className="cr-oc-row">
                            <CrBadge tone={managed ? 'info' : 'neutral'}>{t(managed ? 'ocfs2Managed' : 'ocfs2NotManaged')}</CrBadge>
                            <CrBadge tone={st[0]}>{t(st[1])}</CrBadge>
                        </span>
                    )}>
                    <div className="cr-oc-stack">
                        {!managed && <p className="cr-muted" data-cr-oc-unmanaged="">{t('ocfs2NotManagedNote')}</p>}
                        <CrNcKv id={`oc-${d.domain}`} rows={[
                            { k: 'nodes', label: t('nodes'), wide: true, value: nodes.length ? (
                                <span className="cr-oc-chips">
                                    {nodes.map(n => (
                                        <span key={n} className="cr-oc-chip" data-on={d.nodes[n] && d.nodes[n].readable ? '1' : '0'} data-cr-oc-node-read={n}
                                            title={d.nodes[n] && d.nodes[n].readable ? t('ocfs2NodeRead') : (d.nodes[n] && d.nodes[n].error) || t('ocfs2NodeNotRead')}>{n}</span>
                                    ))}
                                </span>
                            ) : null },
                            { k: 'heartbeat', label: t('ocfs2Heartbeat'), value: (
                                <span data-cr-oc-heartbeat={hb}><CrBadge tone={CR_OC_STATE[hb][0]}>{t(CR_OC_STATE[hb][1])}</CrBadge></span>
                            ) },
                        ]} />

                        <h4 className="cr-nn-sub">{t('ocfs2Datastores')}</h4>
                        {stores.length ? (
                            <div className="cr-table-scroll">
                                <table className="corp-datagrid cr-table cr-nn-table" aria-label={t('ocfs2Datastores')} data-cr-oc-stores={d.domain}>
                                    <thead>
                                        <tr>
                                            <th>{t('ocfs2Datastore')}</th>
                                            <th style={{ width: 130 }}>{t('ocfs2Snapshots')}</th>
                                            <th style={{ width: 170 }}>{t('size')}</th>
                                            <th>{t('ocfs2MountedOn')}</th>
                                            {mine && <th style={{ width: 230 }} />}
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {stores.map(ds => {
                                            const mounts = crOcMounts(d, ds);
                                            const missing = mounts.some(m => m.on === false);
                                            const pct = Number.isFinite(ds.size_bytes) && ds.size_bytes > 0 && Number.isFinite(ds.used_bytes) ? (ds.used_bytes * 100) / ds.size_bytes : null;
                                            const others = (Array.isArray(ds.storages) ? ds.storages : []).filter(s => s !== ds.storeid);
                                            return (
                                                <tr key={ds.storeid} data-cr-oc-ds={ds.storeid}>
                                                    <td>
                                                        <span className="cr-mono">{ds.storeid}</span>
                                                        {others.length > 0 && <span className="cr-muted">{` ${crFill(t('ocfs2AlsoStorages'), { list: others.join(', ') })}`}</span>}
                                                    </td>
                                                    <td>{ds.snapshot_mode === 'volume-chain' ? t('ocfs2SnapChainShort') : ds.snapshot_mode === 'internal' ? t('ocfs2SnapInternalShort') : <CrNcMissing />}</td>
                                                    <td>
                                                        {pct != null ? <CrMeter value={pct} tone={crStoreTone(pct)} title={`${crBytes(ds.used_bytes)} / ${crBytes(ds.size_bytes)}`} />
                                                            : Number.isFinite(ds.size_bytes) ? crBytes(ds.size_bytes) : <CrNcMissing />}
                                                    </td>
                                                    <td>
                                                        <span className="cr-oc-chips">
                                                            {mounts.map(m => (
                                                                <span key={m.node} className="cr-oc-chip" data-on={m.on === true ? '1' : m.on === false ? '0' : ''} data-cr-oc-mount={m.node}
                                                                    title={t(m.on === true ? 'ocfs2Mounted' : m.on === false ? 'ocfs2NotMounted' : 'ocfs2MountUnknown')}>{m.node}</span>
                                                            ))}
                                                        </span>
                                                    </td>
                                                    {mine && (
                                                        <td>
                                                            <span className="cr-oc-row">
                                                                {gate.write && missing && (
                                                                    <CrButton className="cr-btn-xs" icon={<Icons.Play />} data-cr-oc-mount-missing={ds.storeid}
                                                                        onClick={() => onOpen({ kind: 'simple', op: 'datastore-mount', form: { storeid: ds.storeid }, label: ds.storeid })}>
                                                                        {t('ocfs2MountMissing')}
                                                                    </CrButton>
                                                                )}
                                                                {gate.remove && (
                                                                    <CrButton className="cr-btn-xs" variant="danger" icon={<Icons.Trash />} data-cr-oc-remove={ds.storeid}
                                                                        onClick={() => onOpen({ kind: 'simple', op: 'datastore-delete', form: { storeid: ds.storeid }, label: ds.storeid })}>
                                                                        {t('ocfs2Remove')}
                                                                    </CrButton>
                                                                )}
                                                            </span>
                                                        </td>
                                                    )}
                                                </tr>
                                            );
                                        })}
                                    </tbody>
                                </table>
                            </div>
                        ) : <p className="cr-muted" data-cr-oc-no-stores="">{t('ocfs2NoDatastores')}</p>}

                        {pending.length > 0 && (
                            <div className="cr-oc-stack" data-cr-oc-aio={d.domain}>
                                <CrNcState id={`oc-aio-${d.domain}`} kind="error">{crFill(t('ocfs2AioPending'), { n: pending.length })}</CrNcState>
                                <ul className="cr-oc-items">
                                    {pending.map(g => <li key={g.vmid} data-cr-oc-aio-pending={g.vmid}><CrOcAioGuest g={g} /></li>)}
                                </ul>
                                {mine && gate.write && fixable.length > 0 && (
                                    <div className="cr-oc-row">
                                        <CrButton variant="primary" icon={<Icons.Wrench />} onClick={() => onOpen({ kind: 'aio', pending })} data-cr-oc-aio-fix={d.domain}>
                                            {t('ocfs2AioFix')}
                                        </CrButton>
                                    </div>
                                )}
                            </div>
                        )}
                        {fixed.length > 0 && (
                            <p className="cr-muted" data-cr-oc-aio-fixed="">
                                {crFill(t('ocfs2AioFixed'), { list: fixed.slice(0, 8).map(g => `${g.vmid}${g.drives.length
                                    ? ` (${g.drives.map(x => (x.mode ? `${x.drive} aio=${x.mode}` : x.drive)).join(', ')})` : ''}`).join(', ') })}
                            </p>
                        )}

                        {mine && scripts && (
                            <div className="cr-oc-stack" data-cr-oc-scripts={drift.length ? 'drift' : 'same'}>
                                <h4 className="cr-nn-sub">{t('ocfs2Scripts')}</h4>
                                <div className="cr-oc-row">
                                    <span className="cr-muted">{crFill(t('ocfs2ScriptsShipped'), { v: String(scripts.shipped || '?') })}</span>
                                    <span className="cr-oc-chips">
                                        {Object.keys(versions).sort(crCompare).map(n => (
                                            <span key={n} className="cr-oc-chip" data-on={crOcScriptState(d, n, drift)} data-cr-oc-script={n}>
                                                {`${n} ${versions[n] != null ? versions[n] : drift.includes(n) ? t('none') : t('ocfs2NotRead')}`}
                                            </span>
                                        ))}
                                    </span>
                                </div>
                                {drift.length > 0 && gate.scripts && (
                                    <div className="cr-oc-row">
                                        <CrButton icon={<Icons.Upload />} data-cr-oc-scripts-update={d.domain}
                                            onClick={() => onOpen({ kind: 'simple', op: 'scripts-update', form: {}, label: name })}>{t('ocfs2ScriptsUpdate')}</CrButton>
                                    </div>
                                )}
                            </div>
                        )}

                        {mine && d.options && typeof d.options === 'object' && (
                            <CrOcOptions clusterId={clusterId} d={d} canWrite={gate.write} onJob={onJob} onChanged={onChanged} />
                        )}

                        <h4 className="cr-nn-sub">{t('ocfs2Health')}</h4>
                        <CrOcItems id={`domain-${d.domain}`} items={d.items} empty={d.state === 'ok' && !d.stale ? t('ocfs2NothingToReport') : ''} />
                        {unknown.length > 0 && (
                            <ul className="cr-oc-items" data-cr-oc-unknown={d.domain}>
                                {unknown.map((u, i) => (
                                    <li key={i}>
                                        <CrBadge tone="neutral">{t('ocfs2NotRead')}</CrBadge>
                                        <span>{[u.what, u.node, u.why].filter(Boolean).join(' · ')}</span>
                                    </li>
                                ))}
                            </ul>
                        )}
                    </div>
                </CrNcSection>
            );
        }

        // --- the panel ------------------------------------------------------------------------------

        function CrOcfs2({ clusterId, onJobEnd }) {
            const { t } = useTranslation();
            const { user, haReadOnly, getAuthHeaders } = useAuth();
            const base = crOcBase(clusterId);
            const [st, setSt] = useState({ state: 'loading', body: null, why: '' });
            const [disc, setDisc] = useState({ state: 'idle', body: null, why: '' });
            const [running, setRunning] = useState(null);
            const [dlg, setDlg] = useState(null);
            const alive = useRef(true);
            const statusSeq = useRef(0);
            const jobsSeq = useRef(0);
            // the jobs of the last job list read, id -> { kind, running }; null until a list was read
            const seenJobs = useRef(null);
            // the jobs whose end went to onJobEnd already, from the job list or from a dialog
            const toldEnd = useRef(new Set());
            const searching = useRef(false);
            const sw = !!st.body && !!st.body.switches && st.body.switches.enabled === true;
            const gate = useMemo(() => crOcGate(user, haReadOnly, sw), [user, haReadOnly, sw]);
            const full = !!st.body && st.body.full === true;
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

            if (!gate.view) return null;
            const body = st.body;
            const domains = body ? crOcList(body.domains) : [];
            const managed = domains.filter(d => d.managed === true);
            const fromStatus = crOcRunningId(body);
            const job = running || (fromStatus ? { id: fromStatus, kind: '' } : null);
            const unread = disc.body && disc.body.nodes && typeof disc.body.nodes === 'object'
                ? Object.keys(disc.body.nodes).filter(n => !(disc.body.nodes[n] && disc.body.nodes[n].readable)).sort(crCompare) : [];
            const close = () => { setDlg(null); changed(); };

            return (
                <CrPanel className="cr-oc" data-cr-oc="" data-cr-oc-switch={body ? (sw ? 'on' : 'off') : ''}
                    title={<span className="cr-oc-row"><Icons.Database className="w-4 h-4" />{t('ocfs2Title')}</span>}
                    actions={(
                        <>
                            {gate.admin && full && (
                                <CrButton icon={<Icons.Search />} onClick={discover} disabled={disc.state === 'running'} data-cr-oc-discover="">
                                    {t('ocfs2SearchAgain')}
                                </CrButton>
                            )}
                            <CrButton icon={<Icons.RefreshCw />} onClick={changed} data-cr-oc-refresh="">{t('refresh')}</CrButton>
                        </>
                    )}>
                    <div className="cr-oc-stack">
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
                            <div className="cr-oc-row" data-cr-oc-running={job.id}>
                                <Icons.RotateCw className="w-4 h-4 animate-spin" />
                                <span>{job.kind ? crFill(t('ocfs2JobRunsKind'), { kind: job.kind }) : t('ocfs2JobRuns')}</span>
                                <CrButton className="cr-btn-xs" onClick={() => setDlg({ kind: 'job', id: job.id })} data-cr-oc-show-job={job.id}>{t('ocfs2ShowLog')}</CrButton>
                            </div>
                        )}

                        {domains.map(d => (
                            <CrOcDomain key={`${d.managed ? 'm' : 'f'}-${d.domain}`} clusterId={clusterId} d={d} gate={gate} full={full}
                                onOpen={setDlg} onJob={id => setDlg({ kind: 'job', id })} onChanged={changed} />
                        ))}
                        {body && !domains.length && (
                            <p className="cr-muted" data-cr-oc-empty={disc.state}>
                                {!full ? t('ocfs2NoneManaged') : disc.state === 'done' ? t('ocfs2NoneFound')
                                    : disc.state === 'error' ? t('ocfs2NoneManagedUnknown') : t('ocfs2NoneManaged')}
                            </p>
                        )}

                        {body && full && !managed.length && gate.domain && !job && (
                            <div className="cr-oc-row" data-cr-oc-setup="">
                                <CrButton variant="primary" icon={<Icons.Plus />} onClick={() => setDlg({ kind: 'wizard' })} data-cr-oc-wizard-open="">
                                    {t('ocfs2SetUp')}
                                </CrButton>
                                <span className="cr-muted">{t('ocfs2SetUpHint')}</span>
                            </div>
                        )}
                        {body && full && !managed.length && gate.write && !gate.domain && (
                            <p className="cr-muted" data-cr-oc-setup-admin="">{t('ocfs2SetUpAdminOnly')}</p>
                        )}
                    </div>

                    {dlg && dlg.kind === 'wizard' && <CrOcWizard clusterId={clusterId} onClose={close} onChanged={ended} />}
                    {dlg && dlg.kind === 'store' && <CrOcStoreDialog clusterId={clusterId} d={dlg.d} mode={dlg.mode} onClose={close} onChanged={ended} />}
                    {dlg && dlg.kind === 'simple' && (
                        <CrOcSimpleDialog clusterId={clusterId} op={dlg.op} form={dlg.form} label={dlg.label} onClose={close} onChanged={ended} />
                    )}
                    {dlg && dlg.kind === 'aio' && <CrOcAioDialog clusterId={clusterId} pending={dlg.pending} onClose={close} onChanged={changed} />}
                    {dlg && dlg.kind === 'job' && <CrOcJobDialog clusterId={clusterId} jobId={dlg.id} onClose={close} onChanged={ended} />}
                </CrPanel>
            );
        }
