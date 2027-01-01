        // ═══════════════════════════════════════════════════════════
        // The administration of an Incus cluster - LW Dec 2026 (#542, phase 4b)
        // What comes here: the profiles of a project (read for whoever reaches the project, made,
        // changed, renamed and removed by an administrator), the projects themselves and the
        // editor of their limits. Each change goes with the ETag of the read on screen; a profile
        // that guests use, or one of the default project that a project without profiles of its
        // own shares, asks first. Mounted from dashboard.js, cloud.js and the corporate layout,
        // each page only while incusCan() names its feature.
        // A write whose answer did not come (or that the server could not read back, 504) is
        // unknown: the page reads again and offers no second send of the same change.
        // ═══════════════════════════════════════════════════════════

        const INCUS_ADM_MASK = '***';
        // a config key or a device name PegaProx sends; the server and Incus check them again
        const INCUS_ADM_KEY = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
        const INCUS_ADM_DEV = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
        const INCUS_ADM_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/;
        // the limits the editor offers: first those Incus takes only once every guest of the project has them
        // (it names the guests that lack one), then the counts
        const INCUS_LIM_GUEST = ['limits.cpu', 'limits.memory', 'limits.processes', 'limits.disk'];
        const INCUS_LIM_COUNT = ['limits.instances', 'limits.containers', 'limits.virtual-machines', 'limits.networks'];
        // what a new project gets (D15): the server sets it, the dialog says it
        const INCUS_PJA_PRESET = [['features.images', false], ['features.profiles', false], ['features.storage.volumes', true],
                                  ['features.storage.buckets', true], ['features.networks', false]];
        const incusLimRestricted = (k) => k === 'restricted' || String(k).startsWith('restricted.');
        // LW Dec 2026 - the limits that are a size: shown in MiB or GiB, never in bytes, and typed as a number with its unit.
        // Incus takes such a value with its unit (4GiB) and counts the usage in bytes (the read of 3b)
        const INCUS_LIM_SIZE = ['limits.memory', 'limits.disk'];
        const INCUS_LIM_UNITS = { MiB: 1024 ** 2, GiB: 1024 ** 3 };
        const INCUS_LIM_FACTOR = { '': 1, B: 1, kB: 1e3, KB: 1e3, MB: 1e6, GB: 1e9, TB: 1e12, PB: 1e15, EB: 1e18,
                                   KiB: 1024, MiB: 1024 ** 2, GiB: 1024 ** 3, TiB: 1024 ** 4, PiB: 1024 ** 5, EiB: 1024 ** 6 };
        // the bytes of a size as Incus writes it (512MiB, 4GB, 1073741824), null for anything else (a percentage)
        function incusLimBytes(v) {
            const m = /^\s*(\d+(?:\.\d+)?)\s*([A-Za-z]*)\s*$/.exec(String(v == null ? '' : v));
            if (!m || !Object.prototype.hasOwnProperty.call(INCUS_LIM_FACTOR, m[2])) return null;
            const n = Number(m[1]) * INCUS_LIM_FACTOR[m[2]];
            return Number.isFinite(n) ? n : null;
        }
        // a size to read: whole GiB or MiB where it is one, else with a decimal (incusLimitText of the read of 3b)
        function incusLimSize(v) {
            const b = typeof v === 'number' ? v : incusLimBytes(v);
            if (b == null) return v == null ? '' : String(v);
            for (const u of ['GiB', 'MiB']) if (b >= INCUS_LIM_UNITS[u] && b % INCUS_LIM_UNITS[u] === 0) return `${b / INCUS_LIM_UNITS[u]} ${u}`;
            return incusLimitText(b, true);
        }
        // what the editor shows of a set size: {num, unit}; null for a value that is no size (it is typed as text)
        function incusLimSizeDraft(v) {
            if (v == null || v === '') return { num: '', unit: 'GiB' };
            const b = incusLimBytes(v);
            if (b == null) return null;
            if (b % INCUS_LIM_UNITS.GiB === 0) return { num: String(b / INCUS_LIM_UNITS.GiB), unit: 'GiB' };
            return { num: String(Math.round(b / INCUS_LIM_UNITS.MiB * 100) / 100), unit: 'MiB' };
        }
        // and what goes to the server: a whole number with its unit (1.5 GiB as 1536MiB), '' to take it away, null when
        // the number is none
        function incusLimSizeValue(d) {
            const num = String((d && d.num) || '').trim();
            if (!num) return '';
            if (!/^\d+(\.\d+)?$/.test(num) || !INCUS_LIM_UNITS[d.unit]) return null;
            const bytes = Number(num) * INCUS_LIM_UNITS[d.unit];
            if (Number.isInteger(Number(num))) return `${Number(num)}${d.unit}`;
            const mib = bytes / INCUS_LIM_UNITS.MiB;
            return Number.isInteger(mib) ? `${mib}MiB` : null;
        }
        // LW Dec 2026 - a count in words: one guest, two guests. one: the key of a count of 1, many: the key with {n}
        const incusCount = (t, n, one, many, args) => incusT(t, Number(n) === 1 ? one : many, { ...(args || {}), n });
        const incusAdmBase = (cid) => `/clusters/${encodeURIComponent(cid)}`;
        const incusAdmSort = (a, b) => String(a).localeCompare(String(b), undefined, { numeric: true });
        const incusAdmOwn = (o, k) => !!o && Object.prototype.hasOwnProperty.call(o, k);
        const incusAdmPick = (names, want) => (names.includes(want) ? want : names.includes('default') ? 'default' : (names[0] || ''));

        // the pages of this module an Incus cluster offers: the profiles to whoever reads the cluster, the projects
        // to an administrator (the server refuses one limited to a tenant or to clusters too). Nothing for any other kind
        function incusAdminPages(c, isAdmin) {
            if (clusterKind(c) !== 'incus') return [];
            return [...(incusCan(c, 'profiles') ? ['profiles'] : []), ...(isAdmin && incusCan(c, 'projectAdmin') ? ['projects'] : [])];
        }

        // LW Dec 2026 - the views of the three layouts an Incus cluster has, by the flags of INCUS_FEATURES (constants.js)
        // whose routes they ask: the tabs of a cluster, the sub tabs of Reports, Automation and Compliance and the cluster
        // pages of Cloud. On an Incus cluster a view is there only while it is listed here and each of its flags is, so a
        // view written for Proxmox VE that nobody listed stays off it. The same holds for a read a view makes beside its
        // own (the backup status of the guest list, the health score of the cluster, the notes of the guests): one not
        // listed is not sent to an Incus cluster. [] is a view of rows of PegaProx or of the guest and member lists every
        // cluster has
        const INCUS_VIEWS = {
            // the tabs of a cluster in Modern and Corporate Redesigned (dashboard.js clusterTabList; timeline and updates
            // below, as in Cloud). Reports, Automation and Compliance go by their sub tabs, the profiles and projects by
            // incusAdminPages
            overview: [], resources: [], datacenter: [], datastore: ['storage'], plugins: [], settings: [],
            // Reports and Compliance
            summary: ['reportSummary'], cve: ['cveScan'], costs: ['costs'], topology: ['topology'],
            compliance: ['compliance'], drift: ['drift'],
            // Automation: the scheduled actions are rows of PegaProx (/api/schedules), the alert rules the cluster's, and in
            // Corporate Redesigned the read-only check of a member (CrHarden, GET .../hardening); the hardening of Modern
            // applies and rolls back, which the gate refuses
            schedules: [], alerts: ['alerts'], hardenCheck: ['compliance'],
            // the cluster pages of Cloud by their id (cloud.js; the pages of no cluster are its CLOUD_GLOBAL_PAGES)
            vms: [], containers: [], nodes: [], tasks: [], timeline: [],
            datastores: ['storage'], storage: ['storage'], networks: ['networks'], updates: ['updates'], ha: ['healing'],
            incusprofiles: ['profiles'], incusprojects: ['projectAdmin'],
        };
        function incusViewShown(c, view) {
            if (clusterKind(c) !== 'incus') return true;
            const need = incusAdmOwn(INCUS_VIEWS, view) ? INCUS_VIEWS[view] : null;
            return !!need && need.every(f => incusCan(c, f));
        }

        // LW Dec 2026 - the name of a guest where a view shows no project: two Incus projects may each hold a "web1", so a
        // guest outside the default project carries its project. g is a row of the guest list, or one of another read
        // (the top lists) whose project the guest list has by vmid. A row without a project (any other kind) as before
        function incusGuestName(g, guests) {
            if (!g) return '';
            const name = g.name || `${g.type === 'lxc' ? 'CT' : 'VM'} ${g.vmid}`;
            const row = typeof g.project === 'string' ? g : (Array.isArray(guests) ? guests.find(x => x && x.vmid === g.vmid) : null);
            const pj = row && typeof row.project === 'string' ? row.project : '';
            return pj && pj !== 'default' ? `${name} (${pj})` : name;
        }

        // a device as the editor shows it, one key=value a line with the type first, and back ({dev} or {error})
        function incusDevText(dev) {
            const keys = Object.keys(dev || {}).sort((a, b) => (a === 'type' ? -1 : b === 'type' ? 1 : incusAdmSort(a, b)));
            return keys.map(k => `${k}=${dev[k]}`).join('\n');
        }
        function incusDevParse(text) {
            const dev = {};
            for (const raw of String(text || '').split('\n')) {
                const line = raw.trim();
                if (!line) continue;
                const at = line.indexOf('=');
                const k = at > 0 ? line.slice(0, at).trim() : '';
                if (!INCUS_ADM_KEY.test(k)) return { error: 'incusPrfDevLine', line };
                dev[k] = line.slice(at + 1).trim();
            }
            return dev.type ? { dev } : { error: 'incusPrfDevType' };
        }
        const incusDevSame = (a, b) => {
            const ka = Object.keys(a || {}).sort(), kb = Object.keys(b || {}).sort();
            return ka.length === kb.length && ka.every((k, i) => k === kb[i] && String(a[k]) === String(b[k]));
        };

        // the change of a profile as the server takes it (sheet 2.1): only what differs from the read on screen,
        // never a whole config, so a masked value never goes back. An existing key emptied is taken away.
        // {body: {description?, config, delete, devices, delete_devices}, errors: [[key, args]], empty}
        function incusPrfDiff(orig, draft) {
            const body = { config: {}, delete: [], devices: {}, delete_devices: [] };
            const errors = [];
            const had = (orig && orig.config) || {};
            const hadDev = (orig && orig.devices) || {};
            if ((draft.description || '') !== ((orig && orig.description) || '')) body.description = draft.description || '';
            const keys = new Set();
            (draft.config || []).forEach(r => {
                const k = String(r.key || '').trim();
                if (r.was !== undefined) {
                    if (r.gone || (!r.masked && r.value === '')) { body.delete.push(k); return; }
                    keys.add(k);
                    if (r.masked ? r.value !== '' : r.value !== r.was) body.config[k] = r.value;
                    return;
                }
                if (r.gone || (!k && !r.value)) return;
                if (!INCUS_ADM_KEY.test(k)) errors.push(['incusPrfBadKey', { key: k || '-' }]);
                else if (keys.has(k) || incusAdmOwn(had, k)) errors.push(['incusPrfDupKey', { key: k }]);
                else { keys.add(k); body.config[k] = r.value; }
            });
            const names = new Set();
            (draft.devices || []).forEach(d => {
                const n = String(d.name || '').trim();
                if (d.was !== undefined) {
                    if (d.gone) { body.delete_devices.push(n); return; }
                    names.add(n);
                    // a device shown masked stays as it is: it may only go
                    if (d.masked) return;
                    const p = incusDevParse(d.lines);
                    if (p.error) errors.push([p.error, { name: n, line: p.line || '' }]);
                    else if (!incusDevSame(p.dev, d.was)) body.devices[n] = p.dev;
                    return;
                }
                if (d.gone || (!n && !String(d.lines || '').trim())) return;
                if (!INCUS_ADM_DEV.test(n)) { errors.push(['incusPrfBadDev', { name: n || '-' }]); return; }
                if (names.has(n) || incusAdmOwn(hadDev, n)) { errors.push(['incusPrfDupDev', { name: n }]); return; }
                const p = incusDevParse(d.lines);
                if (p.error) { errors.push([p.error, { name: n, line: p.line || '' }]); return; }
                names.add(n);
                body.devices[n] = p.dev;
            });
            if (Object.values(body.config).includes(INCUS_ADM_MASK)
                || Object.values(body.devices).some(dv => Object.values(dv).includes(INCUS_ADM_MASK))) errors.push(['incusPrfMaskBack', {}]);
            const empty = body.description === undefined && !Object.keys(body.config).length && !body.delete.length
                && !Object.keys(body.devices).length && !body.delete_devices.length;
            return { body, errors, empty };
        }

        // the limits as the server takes them (sheet 2.2): {key: value, null to take one away}, only the keys typed
        // that differ from the read on screen
        function incusLimDiff(shown, draft) {
            const out = {};
            Object.keys(draft || {}).forEach(k => {
                const was = incusAdmOwn(shown, k) && shown[k] != null ? String(shown[k]) : null;
                const v = String(draft[k] == null ? '' : draft[k]).trim();
                const now = v === '' ? null : v;
                // 4096MiB typed for the 4GiB shown is the same size
                if (now !== null && was !== null && INCUS_LIM_SIZE.includes(k) && incusLimBytes(now) !== null
                    && incusLimBytes(now) === incusLimBytes(was)) return;
                if (now !== was) out[k] = now;
            });
            return out;
        }

        // what a profile write asks first (D14): the guests that take it at once, and the project whose profiles it
        // writes when the one asked has none of its own. null: nothing to ask
        function incusPrfAsk(usedBy, project, landsIn) {
            const used = Number(usedBy) > 0 ? Number(usedBy) : 0;
            const lands = typeof landsIn === 'string' && landsIn && landsIn !== project ? landsIn : '';
            return used || lands ? { used_by: used, lands_in: lands } : null;
        }

        // what the answer of a write says (sheet 0.4): done; refused (nothing changed); stale (the page's ETag is
        // old, Incus' 412 included); unknown: no answer, or the server could not read the outcome back. A lost answer
        // the server read back as before (*_LOST) changed nothing and may be sent once more
        function incusAdmOutcome(r, t, unknownCode) {
            if (r.ok) return { kind: 'done', body: r.data && typeof r.data === 'object' ? r.data : {} };
            const body = r.data && typeof r.data === 'object' ? r.data : {};
            if (r.status && /_LOST$/.test(r.code || '')) return { kind: 'refused', code: r.code, body, text: PegaProxApiErrors.coded(body, t, `HTTP ${r.status}`) };
            if (!r.status || r.status === 504 || r.code === unknownCode) return { kind: 'unknown', text: r.error || '', body };
            if (r.status === 409 && r.code === 'INCUS_CHANGED') return { kind: 'stale', text: r.error || '', body };
            return { kind: 'refused', code: r.code, body, text: PegaProxApiErrors.coded(body, t, r.status ? `HTTP ${r.status}` : t('connectionError')) };
        }

        // the outcome of a write in words: refused with the server's sentence, stale and unknown with what to do now
        function IncusAdmOutcome({ id, out, onReread }) {
            const { t } = useTranslation();
            if (!out || out.kind === 'done') return null;
            const words = out.kind === 'stale' ? t('incusAdmStale') : out.kind === 'unknown' ? t('incusAdmUnknown') : out.text;
            const said = out.kind !== 'refused' && out.text ? ` (${out.text})` : '';
            return (
                <IncusNote tone={out.kind === 'refused' ? 'error' : 'warning'} hook={{ [`data-incus-${id}-fail`]: out.kind }}>
                    <span>{words}{said}</span>
                    {onReread && out.kind !== 'refused' && (
                        <> <button type="button" className="underline" onClick={onReread} data-incus-adm-reread={id}>{t('incusAdmReread')}</button></>
                    )}
                </IncusNote>
            );
        }

        // the projects of the cluster (GET .../pools?members=0, the projects are its pools): the names, the granted
        // ones for a caller limited to a tenant. Not read is said, never "no projects"
        function useIncusAdmProjects(clusterId) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [read, setRead] = useState({ state: 'loading', rows: [], why: '' });
            const tok = useRef(0);
            const load = useCallback(() => {
                const my = ++tok.current;
                setRead(r => ({ ...r, state: 'loading' }));
                incusApi(getAuthHeaders, 'GET', `${incusAdmBase(clusterId)}/pools?members=0`).then(r => {
                    if (tok.current !== my) return;
                    const rows = r.ok && Array.isArray(r.data)
                        ? r.data.map(p => p && p.poolid).filter(n => typeof n === 'string' && n).sort(incusAdmSort) : null;
                    if (r.ok && !rows) { setRead({ state: 'unread', rows: [], why: t('incusNotRead') }); return; }
                    setRead(incusReadState(r, t, r.ok ? rows : undefined));
                });
            }, [clusterId]);
            useEffect(() => { load(); return () => { tok.current++; }; }, [load]);
            return [read, load];
        }

        function IncusAdmProjectPick({ projects, value, onChange, onRetry }) {
            const { t } = useTranslation();
            const sk = useIncusSkin();
            if (projects.state === 'unread' || projects.state === 'error') return <IncusUnread id="adm-projects" read={projects} onRetry={onRetry} />;
            return (
                <label className={sk.cr ? 'cr-vc-hint' : 'flex items-center gap-2 text-sm text-gray-300'}>
                    {t('incusProject')}
                    <select className={sk.select} style={{ width: 'auto' }} value={value} onChange={e => onChange(e.target.value)}
                        disabled={!projects.rows.length} data-incus-adm-project="">
                        {projects.rows.map(p => <option key={p} value={p}>{p}</option>)}
                    </select>
                </label>
            );
        }

        // the cluster tab of Modern and Corporate Redesigned: the profiles, and the projects for an administrator
        function IncusAdminTab({ cluster, addToast }) {
            const { t } = useTranslation();
            const { isAdmin } = useAuth();
            const sk = useIncusSkin();
            const pages = incusAdminPages(cluster, isAdmin);
            const [page, setPage] = useState(pages[0] || '');
            const on = pages.includes(page) ? page : pages[0];
            if (!on) return null;
            const label = (id) => t(id === 'profiles' ? 'incusPrfTitle' : 'incusPjaTitle');
            return (
                <div className="space-y-4" data-incus-admin={cluster.id}>
                    {pages.length > 1 && (sk.cr ? (
                        <CrTabs id="incus-admin" active={`incus-${on}`} onChange={id => setPage(id.slice(6))} label={t('incusAdmTab')}
                            tabs={pages.map(id => ({ id: `incus-${id}`, label: label(id), hook: { 'data-incus-admin-page': id } }))} />
                    ) : (
                        <div className="flex items-center gap-1">
                            {pages.map(id => (
                                <button key={id} type="button" onClick={() => setPage(id)} data-incus-admin-page={id}
                                    className={`px-4 py-1.5 rounded-lg text-sm ${on === id ? 'bg-proxmox-orange text-white' : 'text-gray-400 hover:text-white hover:bg-proxmox-hover'}`}>
                                    {label(id)}
                                </button>
                            ))}
                        </div>
                    ))}
                    {on === 'profiles' && <IncusProfilesPage key={`p-${cluster.id}`} cluster={cluster} addToast={addToast} />}
                    {on === 'projects' && <IncusProjectsPage key={`j-${cluster.id}`} cluster={cluster} addToast={addToast} />}
                </div>
            );
        }

        // ── profiles ──────────────────────────────────────────────

        // the profiles of a project (GET .../incus/profiles?project=), masked as a guest config is; the writes for
        // whoever the server says may make them (may_edit)
        function IncusProfilesPage({ cluster, addToast }) {
            const { t } = useTranslation();
            const { getAuthHeaders, haReadOnly } = useAuth();
            const sk = useIncusSkin();
            const cid = cluster.id;
            const [projects, reloadProjects] = useIncusAdmProjects(cid);
            const [want, setWant] = useState('');
            const project = incusAdmPick(projects.rows, want);
            const [got, setRead] = useState({ state: 'loading', body: null, why: '', project: '' });
            const [open, setOpen] = useState('');
            const [edit, setEdit] = useState(null);     // {name} of the one edited, {name: null} for a new one
            const [renaming, setRenaming] = useState(null);
            const [removing, setRemoving] = useState(null);
            const [note, setNote] = useState(null);     // what the last write said: {tone, text, warnings}
            const tok = useRef(0);
            // the project picked now; a write that answers for one picked before is that project's
            const shownNow = useRef(project);
            shownNow.current = project;
            useEffect(() => () => { shownNow.current = null; }, []);
            const load = useCallback(() => {
                if (!project) return;
                const my = ++tok.current;
                // LW Dec 2026 - a read is the one of the project it was made for: a refresh keeps its rows on screen,
                // the read of another project starts without any
                setRead(r => (r.project === project ? { ...r, state: 'loading' } : { state: 'loading', body: null, why: '', project }));
                incusApi(getAuthHeaders, 'GET', `${incusAdmBase(cid)}/incus/profiles?project=${encodeURIComponent(project)}`).then(r => {
                    if (tok.current !== my) return;
                    const b = r.ok && r.data && typeof r.data === 'object' && Array.isArray(r.data.profiles) ? r.data : null;
                    if (r.ok && !b) { setRead({ state: 'unread', body: null, why: t('incusNotRead'), project }); return; }
                    const st = incusReadState(r, t, []);
                    setRead({ state: st.state, body: b, why: st.why, project });
                });
            }, [cid, project]);
            useEffect(() => { load(); return () => { tok.current++; }; }, [load]);
            // a row opened or a dialog on a profile of the project before: none of them is one of this project
            useEffect(() => { setOpen(''); setEdit(null); setRenaming(null); setRemoving(null); }, [cid, project]);
            // the rows and their buttons only from the read of the project picked, never from the one before it
            const read = got.project === project ? got : { state: 'loading', body: null, why: '', project };
            const b = read.body;
            const may = !!b && b.may_edit === true && !haReadOnly;
            const lands = b && typeof b.profiles_project === 'string' && b.profiles_project !== project ? b.profiles_project : '';
            const rows = b ? b.profiles.filter(p => p && typeof p.name === 'string').sort((x, y) => incusAdmSort(x.name, y.name)) : [];
            const done = (o, words) => {
                if (shownNow.current !== project) return;
                const w = Array.isArray(o.warnings) ? o.warnings.filter(x => typeof x === 'string') : [];
                const partly = o.applied_to_all === false;
                // LW Dec 2026 - null: some guests or projects were not read, so whether every guest took it is not known (not "no")
                const unknownApplied = Object.prototype.hasOwnProperty.call(o, 'applied_to_all') && o.applied_to_all === null;
                const names = (x) => (Array.isArray(x) ? x.filter(v => typeof v === 'string' && v) : []);
                const changed = { keys: names(o.changed_keys), devices: names(o.changed_devices), description: o.description_changed === true };
                setNote({ tone: partly || unknownApplied || w.length ? 'warning' : 'success', text: (typeof o.message === 'string' && o.message) || words,
                          warnings: w, partly, unknownApplied, changed });
                if (addToast) addToast((typeof o.message === 'string' && o.message) || words);
                load();
            };
            const unknown = () => { if (shownNow.current === project) { setNote({ tone: 'warning', text: t('incusAdmUnknown'), warnings: [] }); load(); } };
            const used = (p) => (Number(p.used_by) > 0 ? Number(p.used_by) : 0);
            const btn = sk.cr ? 'cr-btn cr-btn-xs' : sk.xs;
            const actions = (p) => (may && (
                <span className="inline-flex gap-1">
                    <button type="button" className={btn} onClick={() => setEdit({ name: p.name })} data-incus-prf-edit={p.name}>{t('edit')}</button>
                    {p.name !== 'default' && <button type="button" className={btn} onClick={() => setRenaming(p)} data-incus-prf-rename={p.name}>{t('rename')}</button>}
                    {p.name !== 'default' && (
                        <button type="button" className={sk.cr ? 'cr-btn cr-btn-xs cr-btn-danger' : 'px-2 py-1 text-xs rounded border border-red-500/40 text-red-400 hover:bg-red-500/10 disabled:opacity-50'}
                            disabled={used(p) > 0} title={used(p) > 0 ? incusCount(t, used(p), 'incusPrfInUseOne', 'incusPrfInUse') : undefined}
                            onClick={() => setRemoving(p)} data-incus-prf-delete={p.name}>{t('delete')}</button>
                    )}
                </span>
            ));
            const kv = (o) => Object.keys(o || {}).sort(incusAdmSort).map(k => (
                <div key={k} className={sk.cr ? 'cr-mono' : 'font-mono text-xs text-gray-300'} data-incus-prf-kv={k}>{k} = {String(o[k])}</div>
            ));
            const th = sk.cr ? undefined : 'py-2 pr-3 text-left text-gray-400 font-medium';
            const td = sk.cr ? undefined : 'py-2 pr-3 text-gray-300 align-top';
            let body;
            // LW Dec 2026 - no project to read the profiles of: the pick says why (not read), or there is none here
            if (projects.state === 'unread' || projects.state === 'error') body = null;
            else if (projects.state === 'ok' && !project) body = <p className={sk.cr ? 'cr-muted' : 'text-sm text-gray-400'} data-incus-prf-noproject="">{t('incusProjNone')}</p>;
            else if (read.state === 'unread' || read.state === 'error') body = <IncusUnread id="profiles" read={read} onRetry={load} />;
            else if (!b) body = <p className={sk.cr ? 'cr-muted' : 'text-sm text-gray-400'}>{t('loading')}</p>;
            else if (!rows.length) body = <p className={sk.cr ? 'cr-muted' : 'text-sm text-gray-400'} data-incus-prf-none="">{t('incusPrfNone')}</p>;
            else body = (
                <table className={sk.cr ? 'cr-table' : 'w-full text-sm'}>
                    <thead><tr className={sk.cr ? undefined : 'border-b border-proxmox-border'}>
                        <th className={th}>{t('name')}</th><th className={th}>{t('description')}</th><th className={th}>{t('incusPrfUsedBy')}</th>
                        <th className={th}>{t('incusPrfConfig')}</th><th className={th}>{t('incusPrfDevices')}</th><th className={th} />
                    </tr></thead>
                    <tbody>
                        {rows.map(p => (
                            <React.Fragment key={p.name}>
                                <tr className={sk.cr ? undefined : 'border-b border-proxmox-border/50'} data-incus-prf={p.name} data-incus-prf-used={used(p)}>
                                    <td className={td}>
                                        <button type="button" className={sk.cr ? 'cr-link' : 'text-white font-medium hover:underline'} onClick={() => setOpen(open === p.name ? '' : p.name)}
                                            aria-expanded={open === p.name} data-incus-prf-open={p.name}>{p.name}</button>
                                    </td>
                                    <td className={td}>{p.description || '-'}</td>
                                    <td className={td}>{used(p)}</td>
                                    <td className={td}>{Object.keys(p.config || {}).length}</td>
                                    <td className={td}>{Object.keys(p.devices || {}).sort(incusAdmSort).join(', ') || '-'}</td>
                                    <td className={sk.cr ? undefined : 'py-2 text-right'}>{actions(p)}</td>
                                </tr>
                                {open === p.name && (
                                    <tr data-incus-prf-detail={p.name}><td colSpan={6} className={td}>
                                        <div className="grid gap-3" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))' }}>
                                            <div><div className={sk.hint}>{t('incusPrfConfig')}</div>{kv(p.config)}</div>
                                            <div><div className={sk.hint}>{t('incusPrfDevices')}</div>
                                                {Object.keys(p.devices || {}).sort(incusAdmSort).map(n => (
                                                    <div key={n} className="mb-1"><div className={sk.cr ? 'cr-strong' : 'text-xs text-white'}>{n}</div>{kv(p.devices[n])}</div>
                                                ))}
                                            </div>
                                            {Array.isArray(p.used_by_names) && p.used_by_names.length > 0 && (
                                                <div><div className={sk.hint}>{t('incusPrfUsedBy')}</div>
                                                    {p.used_by_names.map(n => <div key={n} className={sk.cr ? 'cr-mono' : 'font-mono text-xs text-gray-300'}>{n}</div>)}
                                                </div>
                                            )}
                                        </div>
                                    </td></tr>
                                )}
                            </React.Fragment>
                        ))}
                    </tbody>
                </table>
            );
            return (
                <div className={sk.cr ? 'cr-panel' : 'bg-proxmox-card border border-proxmox-border rounded-xl p-4 space-y-3'} data-incus-profiles={read.state}>
                    <div className={sk.cr ? 'cr-panel-header' : 'flex items-center justify-between gap-3 flex-wrap'}>
                        <h3 className={sk.cr ? 'cr-panel-title' : 'font-semibold text-white'}>{t('incusPrfTitle')}</h3>
                        <div className={sk.cr ? 'cr-panel-actions' : 'flex items-center gap-2'}>
                            <IncusAdmProjectPick projects={projects} value={project} onChange={setWant} onRetry={reloadProjects} />
                            <button type="button" className={sk.btn} onClick={load} data-incus-prf-refresh="">{t('refresh')}</button>
                            {may && <button type="button" className={sk.primary} onClick={() => setEdit({ name: null })} data-incus-prf-new="">{t('incusPrfNew')}</button>}
                        </div>
                    </div>
                    {lands && <IncusNote tone="info" hook={{ 'data-incus-prf-shared': lands }}>{incusT(t, 'incusPrfShared', { project, lands })}</IncusNote>}
                    {note && (
                        <IncusNote tone={note.tone} hook={{ 'data-incus-prf-note': note.tone }}>
                            <div>{note.text}</div>
                            {note.partly && <div data-incus-prf-partly="">{t('incusPrfPartly')}</div>}
                            {note.unknownApplied && <div data-incus-prf-applied-unknown="">{t('incusPrfAppliedUnknown')}</div>}
                            {note.changed && (note.changed.keys.length > 0 || note.changed.devices.length > 0 || note.changed.description) && (
                                <div className="text-xs" data-incus-prf-changed="">
                                    {note.changed.keys.length > 0 && <div data-incus-prf-changed-keys="">{incusT(t, 'incusPrfChangedKeys', { keys: note.changed.keys.join(', ') })}</div>}
                                    {note.changed.devices.length > 0 && <div data-incus-prf-changed-devices="">{incusT(t, 'incusPrfChangedDevices', { devices: note.changed.devices.join(', ') })}</div>}
                                    {note.changed.description && <div data-incus-prf-changed-desc="">{t('incusPrfChangedDesc')}</div>}
                                </div>
                            )}
                            {note.warnings.map((w, i) => <div key={i} className="text-xs" data-incus-prf-warning="">{w}</div>)}
                        </IncusNote>
                    )}
                    {b && b.cut === true && <IncusNote tone="info" hook={{ 'data-incus-prf-cut': '' }}>{t('incusPrfCut')}</IncusNote>}
                    {body}
                    {edit && (
                        <IncusProfileEditor cid={cid} project={project} name={edit.name} lands={lands} onClose={() => setEdit(null)}
                            onDone={(o) => { setEdit(null); done(o, incusT(t, edit.name ? 'incusPrfSaved' : 'incusPrfCreated', { name: o.name || edit.name || '' })); }}
                            onUnknown={unknown} />
                    )}
                    {renaming && (
                        <IncusProfileRename cid={cid} project={project} profile={renaming} lands={lands} onClose={() => setRenaming(null)}
                            onDone={(o, to) => { setRenaming(null); done(o, incusT(t, 'incusPrfRenamed', { name: renaming.name, to })); }} onUnknown={unknown} />
                    )}
                    {removing && (
                        <IncusProfileDelete cid={cid} project={project} profile={removing} lands={lands} onClose={() => setRemoving(null)}
                            onDone={(o) => { setRemoving(null); done(o, incusT(t, 'incusPrfDeleted', { name: removing.name })); }} onUnknown={unknown} />
                    )}
                </div>
            );
        }

        // the question before a profile write: its guests, and where it lands
        function IncusPrfAskBox({ ask, project, goLabel, busy, onGo, onBack }) {
            const { t } = useTranslation();
            const sk = useIncusSkin();
            return (
                <IncusNote tone="warning" hook={{ 'data-incus-prf-ask': '' }}>
                    {ask.used_by > 0 && <div data-incus-prf-ask-used={ask.used_by}>{incusCount(t, ask.used_by, 'incusPrfAskUsedOne', 'incusPrfAskUsed')}</div>}
                    {ask.lands_in && <div data-incus-prf-ask-lands={ask.lands_in}>{incusT(t, 'incusPrfAskLands', { project, lands: ask.lands_in })}</div>}
                    <div className="flex gap-2 mt-2">
                        <button type="button" className={sk.btn} onClick={onBack} disabled={busy} data-incus-prf-ask-back="">{t('cancel')}</button>
                        <button type="button" className={sk.danger} onClick={onGo} disabled={busy} data-incus-prf-ask-go="">{goLabel}</button>
                    </div>
                </IncusNote>
            );
        }

        let incusPrfRow = 0;
        const incusPrfDraft = (p) => ({
            name: p.name || '', description: p.description || '',
            config: Object.keys(p.config || {}).sort(incusAdmSort).map(k => ({ id: ++incusPrfRow, key: k, was: String(p.config[k]),
                masked: p.config[k] === INCUS_ADM_MASK, value: p.config[k] === INCUS_ADM_MASK ? '' : String(p.config[k]) })),
            devices: Object.keys(p.devices || {}).sort(incusAdmSort).map(n => ({ id: ++incusPrfRow, name: n, was: p.devices[n],
                masked: Object.values(p.devices[n] || {}).includes(INCUS_ADM_MASK), lines: incusDevText(p.devices[n]) })),
        });

        // a profile made or changed. A change reads the profile first (GET .../profiles/<name>) and sends the
        // difference with that read's ETag: a profile changed in between is refused (409 INCUS_CHANGED), and the
        // page says so and reads it again rather than writing over it
        function IncusProfileEditor({ cid, project, name, lands, onClose, onDone, onUnknown }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const sk = useIncusSkin();
            const blank = { name: '', description: '', config: {}, devices: {}, used_by: 0, etag: null };
            const [read, setRead] = useState(name ? { state: 'loading', body: null, why: '' } : { state: 'ok', body: blank, why: '' });
            const [draft, setDraft] = useState(() => incusPrfDraft(blank));
            const [ask, setAsk] = useState(null);
            const [busy, setBusy] = useState(false);
            const [out, setOut] = useState(null);
            const [invalid, setInvalid] = useState([]);
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const loadOne = () => {
                if (!name) return;
                setRead({ state: 'loading', body: null, why: '' });
                setOut(null); setAsk(null); setInvalid([]);
                incusApi(getAuthHeaders, 'GET', `${incusAdmBase(cid)}/incus/profiles/${encodeURIComponent(name)}?project=${encodeURIComponent(project)}`).then(r => {
                    if (!alive.current) return;
                    const p = r.ok && r.data && typeof r.data === 'object' && r.data.name === name ? r.data : null;
                    if (r.ok && !p) { setRead({ state: 'unread', body: null, why: t('incusNotRead') }); return; }
                    const st = incusReadState(r, t, []);
                    setRead({ state: st.state, body: p, why: st.why });
                    if (p) setDraft(incusPrfDraft(p));
                });
            };
            useEffect(loadOne, []);
            const orig = read.body;
            const etag = orig && typeof orig.etag === 'string' && orig.etag ? orig.etag : '';
            // an unknown or stale write leaves nothing to send: what is there now has to be read first
            const frozen = !!out && (out.kind === 'unknown' || out.kind === 'stale');
            const set = (part, id, field, v) => setDraft(d => ({ ...d, [part]: d[part].map(r => (r.id === id ? { ...r, [field]: v } : r)) }));
            const add = (part, row) => setDraft(d => ({ ...d, [part]: [...d[part], { id: ++incusPrfRow, ...row }] }));
            const send = async (confirmed) => {
                if (!orig || busy || frozen) return;
                const diff = incusPrfDiff(name ? orig : blank, draft);
                const bad = [...diff.errors];
                if (!name && !INCUS_ADM_NAME.test(draft.name.trim())) bad.unshift(['incusPrfBadName', {}]);
                setInvalid(bad);
                if (bad.length) return;
                if (name && diff.empty) { setOut({ kind: 'refused', text: t('incusPrfNothing') }); return; }
                const want = incusPrfAsk(name ? orig.used_by : 0, project, lands);
                if (!confirmed && want) { setAsk(want); return; }
                setBusy(true); setOut(null);
                const body = name
                    ? { project, etag, ...diff.body, confirm_used: !!confirmed }
                    : { project, name: draft.name.trim(), description: draft.description || '', config: diff.body.config,
                        devices: diff.body.devices, confirm_used: !!confirmed };
                const path = name ? `${incusAdmBase(cid)}/incus/profiles/${encodeURIComponent(name)}` : `${incusAdmBase(cid)}/incus/profiles`;
                const r = await incusApi(getAuthHeaders, name ? 'PUT' : 'POST', path, body);
                if (!alive.current) return;
                setBusy(false);
                const o = incusAdmOutcome(r, t, 'INCUS_PROFILE_UNKNOWN');
                if (o.kind === 'done') { onDone(o.body); return; }
                // the server saw users or a landing the page did not: its numbers, asked again
                if (o.kind === 'refused' && o.code === 'INCUS_PROFILE_CONFIRM' && o.body.confirm) {
                    setAsk(incusPrfAsk(o.body.confirm.used_by, project, o.body.confirm.lands_in) || { used_by: 0, lands_in: '' });
                    return;
                }
                setAsk(null);
                setOut(o);
                if (o.kind === 'unknown' && onUnknown) onUnknown();
            };
            const footer = (
                <>
                    <button type="button" className={sk.btn} onClick={onClose} disabled={busy} data-incus-prf-cancel="">{t('cancel')}</button>
                    <button type="button" className={sk.primary} onClick={() => send(false)} disabled={busy || !orig || frozen || !!ask || (name && !etag)}
                        data-incus-prf-save="">{busy ? t('saving') : t(name ? 'save' : 'incusPrfNew')}</button>
                </>
            );
            const cell = sk.cr ? 'cr-input cr-vc-input' : 'px-2 py-1 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm font-mono';
            return (
                <IncusDialog id="prf-edit" title={name ? incusT(t, 'incusPrfEditTitle', { name }) : t('incusPrfNew')}
                    sub={incusT(t, 'incusPrfEditSub', { project: lands || project })} busy={busy} onClose={onClose} footer={footer}>
                    {(read.state === 'unread' || read.state === 'error') && <IncusUnread id="profile" read={read} onRetry={loadOne} />}
                    {read.state === 'loading' && <p className={sk.hint}>{t('loading')}</p>}
                    {orig && name && !etag && <IncusNote tone="warning" hook={{ 'data-incus-prf-noetag': '' }}>{t('incusPrfNoEtag')}</IncusNote>}
                    {orig && (
                        <>
                            {!name && (
                                <IncusField label={t('name')} field="name">
                                    <input className={sk.input} value={draft.name} onChange={e => setDraft(d => ({ ...d, name: e.target.value }))}
                                        spellCheck={false} autoComplete="off" maxLength={63} data-incus-prf-field="name" />
                                </IncusField>
                            )}
                            <IncusField label={t('description')} field="description">
                                <input className={sk.input} value={draft.description} onChange={e => setDraft(d => ({ ...d, description: e.target.value }))}
                                    data-incus-prf-field="description" />
                            </IncusField>
                            <div>
                                <div className={sk.label}>{t('incusPrfConfig')}</div>
                                {draft.config.filter(r => !r.gone).map(r => (
                                    <div key={r.id} className="flex items-center gap-2 mb-1" data-incus-prf-key={r.was !== undefined ? r.key : ''}>
                                        {r.was !== undefined ? <span className={sk.cr ? 'cr-mono' : 'font-mono text-xs text-gray-300 w-56 truncate'} title={r.key}>{r.key}</span>
                                            : <input className={cell} value={r.key} onChange={e => set('config', r.id, 'key', e.target.value)} placeholder="limits.cpu"
                                                spellCheck={false} aria-label={t('incusPrfKey')} data-incus-prf-newkey="" />}
                                        <input className={cell} style={{ flex: 1 }} value={r.value} onChange={e => set('config', r.id, 'value', e.target.value)}
                                            placeholder={r.masked ? t('incusPrfMasked') : ''} spellCheck={false} aria-label={r.key || t('incusPrfValue')}
                                            data-incus-prf-value={r.was !== undefined ? r.key : ''} />
                                        <button type="button" className={sk.xs} onClick={() => set('config', r.id, 'gone', true)} aria-label={t('remove')}
                                            data-incus-prf-unset={r.key}>{t('remove')}</button>
                                    </div>
                                ))}
                                <button type="button" className={sk.xs} onClick={() => add('config', { key: '', value: '' })} data-incus-prf-add-key="">{t('incusPrfAddKey')}</button>
                                <p className={sk.hint}>{t('incusPrfKeyHint')}</p>
                            </div>
                            <div>
                                <div className={sk.label}>{t('incusPrfDevices')}</div>
                                {draft.devices.filter(d => !d.gone).map(d => (
                                    <div key={d.id} className="mb-2" data-incus-prf-dev={d.was !== undefined ? d.name : ''}>
                                        <div className="flex items-center gap-2 mb-1">
                                            {d.was !== undefined ? <span className={sk.cr ? 'cr-strong' : 'text-sm text-white'}>{d.name}</span>
                                                : <input className={cell} value={d.name} onChange={e => set('devices', d.id, 'name', e.target.value)} placeholder="eth1"
                                                    spellCheck={false} aria-label={t('incusPrfDevName')} data-incus-prf-newdev="" />}
                                            <button type="button" className={sk.xs} onClick={() => set('devices', d.id, 'gone', true)} data-incus-prf-undev={d.name}>{t('remove')}</button>
                                        </div>
                                        <textarea className={cell} style={{ width: '100%' }} rows={Math.min(6, Math.max(2, d.lines.split('\n').length))} value={d.lines}
                                            readOnly={d.masked} onChange={e => set('devices', d.id, 'lines', e.target.value)} spellCheck={false}
                                            aria-label={d.name || t('incusPrfDevName')} data-incus-prf-devtext={d.was !== undefined ? d.name : ''} />
                                        {d.masked && <p className={sk.hint}>{t('incusPrfDevMasked')}</p>}
                                    </div>
                                ))}
                                <button type="button" className={sk.xs} onClick={() => add('devices', { name: '', lines: 'type=' })} data-incus-prf-add-dev="">{t('incusPrfAddDev')}</button>
                                <p className={sk.hint}>{t('incusPrfDevHint')}</p>
                            </div>
                        </>
                    )}
                    {invalid.length > 0 && (
                        <IncusNote tone="error" hook={{ 'data-incus-prf-invalid': invalid.map(x => x[0]).join(',') }}>
                            {invalid.map(([k, a], i) => <div key={i}>{incusT(t, k, a)}</div>)}
                        </IncusNote>
                    )}
                    {ask && <IncusPrfAskBox ask={ask} project={project} busy={busy} goLabel={t('incusPrfAskGo')} onBack={() => setAsk(null)} onGo={() => send(true)} />}
                    <IncusAdmOutcome id="prf" out={out} onReread={name ? loadOne : null} />
                </IncusDialog>
            );
        }

        // a profile renamed; the guests' profile lists follow, so one in use asks first
        function IncusProfileRename({ cid, project, profile, lands, onClose, onDone, onUnknown }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const sk = useIncusSkin();
            const [to, setTo] = useState('');
            const [ask, setAsk] = useState(null);
            const [busy, setBusy] = useState(false);
            const [out, setOut] = useState(null);
            const ok = INCUS_ADM_NAME.test(to.trim()) && to.trim() !== profile.name;
            const go = async (confirmed) => {
                if (!ok || busy || (out && out.kind === 'unknown')) return;
                const want = incusPrfAsk(profile.used_by, project, lands);
                if (!confirmed && want) { setAsk(want); return; }
                setBusy(true); setOut(null);
                const r = await incusApi(getAuthHeaders, 'POST', `${incusAdmBase(cid)}/incus/profiles/${encodeURIComponent(profile.name)}/rename`,
                    { project, new_name: to.trim(), confirm_used: !!confirmed });
                setBusy(false);
                const o = incusAdmOutcome(r, t, 'INCUS_PROFILE_UNKNOWN');
                if (o.kind === 'done') { onDone(o.body, to.trim()); return; }
                if (o.kind === 'refused' && o.code === 'INCUS_PROFILE_CONFIRM' && o.body.confirm) {
                    setAsk(incusPrfAsk(o.body.confirm.used_by, project, o.body.confirm.lands_in) || { used_by: 0, lands_in: '' });
                    return;
                }
                setAsk(null);
                setOut(o);
                if (o.kind === 'unknown' && onUnknown) onUnknown();
            };
            const footer = (
                <>
                    <button type="button" className={sk.btn} onClick={onClose} disabled={busy}>{t('cancel')}</button>
                    <button type="button" className={sk.primary} onClick={() => go(false)} disabled={!ok || busy || !!ask || (out && out.kind === 'unknown')}
                        data-incus-prf-rename-go="">{t('rename')}</button>
                </>
            );
            return (
                <IncusDialog id="prf-rename" title={incusT(t, 'incusPrfRenameTitle', { name: profile.name })} busy={busy} onClose={onClose} footer={footer}>
                    <IncusField label={t('incusPrfNewName')} field="new_name">
                        <input className={sk.input} value={to} onChange={e => setTo(e.target.value)} spellCheck={false} autoComplete="off" maxLength={63}
                            data-incus-prf-field="new_name" />
                    </IncusField>
                    {ask && <IncusPrfAskBox ask={ask} project={project} busy={busy} goLabel={t('incusPrfAskGo')} onBack={() => setAsk(null)} onGo={() => go(true)} />}
                    <IncusAdmOutcome id="prf" out={out} onReread={null} />
                </IncusDialog>
            );
        }

        // a profile taken away. One in use cannot go (Incus refuses it, the page offers no button for it); one of the
        // default project that this project shares says so, and the press of Delete is the confirm
        function IncusProfileDelete({ cid, project, profile, lands, onClose, onDone, onUnknown }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const sk = useIncusSkin();
            const [busy, setBusy] = useState(false);
            const [out, setOut] = useState(null);
            const [ask, setAsk] = useState(null);
            const go = async (confirmed) => {
                if (busy || (out && out.kind === 'unknown')) return;
                setBusy(true); setOut(null);
                const q = `?project=${encodeURIComponent(project)}${confirmed ? '&confirm_used=1' : ''}`;
                const r = await incusApi(getAuthHeaders, 'DELETE', `${incusAdmBase(cid)}/incus/profiles/${encodeURIComponent(profile.name)}${q}`);
                setBusy(false);
                const o = incusAdmOutcome(r, t, 'INCUS_PROFILE_UNKNOWN');
                if (o.kind === 'done') { onDone(o.body); return; }
                if (o.kind === 'refused' && o.code === 'INCUS_PROFILE_CONFIRM' && o.body.confirm && !confirmed) {
                    setAsk(incusPrfAsk(o.body.confirm.used_by, project, o.body.confirm.lands_in) || { used_by: 0, lands_in: '' });
                    return;
                }
                setAsk(null);
                setOut(o);
                if (o.kind === 'unknown' && onUnknown) onUnknown();
            };
            const footer = (
                <>
                    <button type="button" className={sk.btn} onClick={onClose} disabled={busy}>{t('cancel')}</button>
                    <button type="button" className={sk.danger} onClick={() => go(!!lands)} disabled={busy || !!ask || (out && out.kind === 'unknown')}
                        data-incus-prf-delete-go="">{t('delete')}</button>
                </>
            );
            return (
                <IncusDialog id="prf-delete" title={incusT(t, 'incusPrfDeleteTitle', { name: profile.name })} busy={busy} onClose={onClose} footer={footer}>
                    <p className={sk.cr ? undefined : 'text-sm text-gray-300'}>{t('incusPrfDeleteText')}</p>
                    {lands && <IncusNote tone="warning" hook={{ 'data-incus-prf-delete-lands': lands }}>{incusT(t, 'incusPrfAskLands', { project, lands })}</IncusNote>}
                    {ask && <IncusPrfAskBox ask={ask} project={project} busy={busy} goLabel={t('delete')} onBack={() => setAsk(null)} onGo={() => go(true)} />}
                    <IncusAdmOutcome id="prf" out={out} onReread={null} />
                </IncusDialog>
            );
        }

        // ── projects ──────────────────────────────────────────────

        // the projects of the cluster for an administrator: made with the preset of D15, renamed and taken away while
        // they are empty (never with force), their features, description and limits
        function IncusProjectsPage({ cluster, addToast }) {
            const { t } = useTranslation();
            const { getAuthHeaders, haReadOnly } = useAuth();
            const sk = useIncusSkin();
            const cid = cluster.id;
            const [projects, reloadProjects] = useIncusAdmProjects(cid);
            const [want, setWant] = useState('');
            const project = incusAdmPick(projects.rows, want);
            // gen: how many reads of the project came, so its editors start over from each one, an ETag they had included
            const [got, setRead] = useState({ state: 'loading', body: null, why: '', project: '', gen: 0 });
            const [usage, setUsage] = useState(null);
            const [creating, setCreating] = useState(false);
            const [renaming, setRenaming] = useState(false);
            const [removing, setRemoving] = useState(false);
            const [note, setNote] = useState(null);
            const tok = useRef(0);
            const shownNow = useRef(project);
            shownNow.current = project;
            useEffect(() => () => { shownNow.current = null; }, []);
            const load = useCallback(() => {
                if (!project) return;
                const my = ++tok.current;
                // the settings and limits on screen are those of the project they were read for; another project's read
                // starts empty (a refusal of the admin stays, it is no project's)
                setRead(r => (r.project === project ? { ...r, state: 'loading' }
                    : { state: 'loading', body: null, why: '', project, gen: 0, refused: r.refused }));
                // the usage of the project shown before is none of this one's
                setUsage(null);
                const base = `${incusAdmBase(cid)}/incus/projects/${encodeURIComponent(project)}`;
                incusApi(getAuthHeaders, 'GET', base).then(r => {
                    if (tok.current !== my) return;
                    const b = r.ok && r.data && typeof r.data === 'object' && r.data.name === project ? r.data : null;
                    if (r.ok && !b) { setRead(x => ({ state: 'unread', body: null, why: t('incusNotRead'), project, gen: x.gen })); return; }
                    const st = incusReadState(r, t, []);
                    // LW Dec 2026 - a 403 without Incus' code is the server's: an admin limited to a tenant or to clusters (D14)
                    setRead(x => ({ state: st.state, body: b, why: st.why, refused: r.status === 403 && r.code !== 'INCUS_RESTRICTED',
                                    project, gen: b ? x.gen + 1 : x.gen }));
                });
                // what the guests use of the limits (3b, read only); not read is no usage of 0
                incusApi(getAuthHeaders, 'GET', `${base}/limits`).then(r => {
                    if (tok.current !== my) return;
                    setUsage(r.ok && r.data && typeof r.data.usage === 'object' && r.data.usage ? r.data.usage : null);
                });
            }, [cid, project]);
            useEffect(() => { load(); return () => { tok.current++; }; }, [load]);
            // a rename or a delete asked for the project before goes with it
            useEffect(() => { setRenaming(false); setRemoving(false); }, [cid, project]);
            const read = got.project === project ? got : { state: 'loading', body: null, why: '', project, gen: 0, refused: got.refused };
            const b = read.body;
            const def = project === 'default';
            const done = (o, words) => {
                setNote({ tone: 'success', text: (o && typeof o.message === 'string' && o.message) || words });
                if (addToast) addToast((o && typeof o.message === 'string' && o.message) || words);
            };
            const unknown = () => { setNote({ tone: 'warning', text: t('incusAdmUnknown') }); reloadProjects(); load(); };
            // no read follows this one, so its words do not promise one
            const lateUnknown = () => setNote({ tone: 'warning', text: t('incusAdmUnknownKept') });
            // LW Dec 2026 - an editor of the project picked before can answer after the next one was read: that answer is
            // the other project's, so it notes and reads nothing here (picking that project again reads it anew).
            // An editor of this project from before the last read (a refresh came while its write was on its way) gets
            // late: what it says is noted and nothing is read, since the editors on screen started over from a later
            // read and what is typed there goes with that read's ETag, which the server checks (a done or a lost answer
            // alike: if that write did land, the next send is refused as stale and asks for a reread)
            const genNow = useRef(0);
            genNow.current = read.gen;
            const mine = (fn, late) => {
                const gen = read.gen;
                return (...a) => {
                    if (shownNow.current !== project) return;
                    if (genNow.current === gen) fn(...a);
                    else if (late) late(...a);
                };
            };
            const reading = read.state === 'loading';
            const n = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
            const fact = (k, label, v) => (
                <div className={sk.cr ? undefined : 'text-sm'} data-incus-pja-fact={k}><span className={sk.muted}>{label}: </span><span>{v}</span></div>
            );
            // what keeps a project from going: Incus takes only an empty one, and PegaProx none a grant names
            const busyWhy = !b ? '' : b.empty === false ? incusCount(t, n(b.used_by) == null ? '-' : b.used_by, 'incusPjaNotEmptyOne', 'incusPjaNotEmpty')
                : n(b.grants) > 0 ? incusCount(t, b.grants, 'incusPjaGrantedOne', 'incusPjaGranted') : '';
            let detail;
            if (projects.state === 'ok' && !project) detail = <p className={sk.hint} data-incus-pja-none="">{t('incusProjNone')}</p>;
            else if (!project) detail = null;
            else if (read.state === 'unread' || read.state === 'error') detail = <IncusUnread id="project" read={read} onRetry={load} />;
            else if (!b) detail = <p className={sk.hint}>{t('loading')}</p>;
            else detail = (
                <div className="space-y-4" data-incus-pja-detail={project} data-incus-read-state={read.state}>
                    <div className="flex flex-wrap gap-x-6 gap-y-1">
                        {fact('description', t('description'), b.description || '-')}
                        {fact('used_by', t('incusPjaUsedBy'), n(b.used_by) == null ? '-' : b.used_by)}
                        {fact('grants', t('incusPjaGrants'), n(b.grants) == null ? t('incusPjaGrantsUnread') : b.grants)}
                    </div>
                    {!haReadOnly && !def && (
                        <div className="flex gap-2">
                            <button type="button" className={sk.btn} onClick={() => setRenaming(true)} disabled={!!busyWhy} title={busyWhy || undefined}
                                data-incus-pja-rename="">{t('rename')}</button>
                            <button type="button" className={sk.danger} onClick={() => setRemoving(true)} disabled={!!busyWhy} title={busyWhy || undefined}
                                data-incus-pja-delete="">{t('delete')}</button>
                            {busyWhy && <span className={sk.hint} data-incus-pja-why="">{busyWhy}</span>}
                        </div>
                    )}
                    {/* each read that came starts them over: a write whose answer was lost and that changed nothing
                        keeps its ETag, and the reread is what is there now. While a read is on its way nothing can be
                        typed into them, it would go with the start over */}
                    {!haReadOnly && <IncusProjectSettings key={`s-${b.name}-${b.etag || ''}-${read.gen}`} cid={cid} row={b} reading={reading}
                        onDone={mine((o) => { done(o, incusT(t, 'incusPjaSaved', { name: project })); load(); }, (o) => done(o, incusT(t, 'incusPjaSaved', { name: project })))}
                        onReread={load} onUnknown={mine(unknown, lateUnknown)} />}
                    <IncusLimitsEditor key={`l-${b.name}-${b.etag || ''}-${read.gen}`} cid={cid} row={b} usage={usage} readOnly={haReadOnly} reading={reading}
                        onDone={mine((o) => { done(o, incusT(t, 'incusLimSaved', { name: project })); load(); }, (o) => done(o, incusT(t, 'incusLimSaved', { name: project })))}
                        onReread={load} onUnknown={mine(unknown, lateUnknown)} />
                </div>
            );
            return (
                <div className={sk.cr ? 'cr-panel' : 'bg-proxmox-card border border-proxmox-border rounded-xl p-4 space-y-3'} data-incus-projects={projects.state}>
                    <div className={sk.cr ? 'cr-panel-header' : 'flex items-center justify-between gap-3 flex-wrap'}>
                        <h3 className={sk.cr ? 'cr-panel-title' : 'font-semibold text-white'}>{t('incusPjaTitle')}</h3>
                        <div className={sk.cr ? 'cr-panel-actions' : 'flex items-center gap-2'}>
                            <IncusAdmProjectPick projects={projects} value={project} onChange={setWant} onRetry={reloadProjects} />
                            <button type="button" className={sk.btn} onClick={() => { reloadProjects(); load(); }} data-incus-pja-refresh="">{t('refresh')}</button>
                            {!haReadOnly && !read.refused && <button type="button" className={sk.primary} onClick={() => setCreating(true)} data-incus-pja-new="">{t('incusPjaNew')}</button>}
                        </div>
                    </div>
                    {note && <IncusNote tone={note.tone} hook={{ 'data-incus-pja-note': note.tone }}>{note.text}</IncusNote>}
                    {detail}
                    {creating && (
                        <IncusProjectCreate cid={cid} onClose={() => setCreating(false)} onUnknown={unknown}
                            onDone={(o, name) => { setCreating(false); done(o, incusT(t, 'incusPjaCreated', { name })); setWant(name); reloadProjects(); }} />
                    )}
                    {renaming && b && (
                        <IncusProjectRename cid={cid} project={project} onClose={() => setRenaming(false)} onUnknown={unknown}
                            onDone={(o, to) => { setRenaming(false); done(o, incusT(t, 'incusPjaRenamed', { name: project, to })); setWant(to); reloadProjects(); }} />
                    )}
                    {removing && b && (
                        <IncusProjectDelete cid={cid} project={project} onClose={() => setRemoving(false)} onUnknown={unknown}
                            onDone={(o) => { setRemoving(false); done(o, incusT(t, 'incusPjaDeleted', { name: project })); setWant(''); reloadProjects(); }} />
                    )}
                </div>
            );
        }

        // a new project: a name and a description, the features the server gives every one (D15)
        function IncusProjectCreate({ cid, onClose, onDone, onUnknown }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const sk = useIncusSkin();
            const [name, setName] = useState('');
            const [description, setDescription] = useState('');
            const [busy, setBusy] = useState(false);
            const [out, setOut] = useState(null);
            const ok = INCUS_ADM_NAME.test(name.trim());
            const go = async () => {
                if (!ok || busy || (out && out.kind === 'unknown')) return;
                setBusy(true); setOut(null);
                const r = await incusApi(getAuthHeaders, 'POST', `${incusAdmBase(cid)}/incus/projects`, { name: name.trim(), description });
                setBusy(false);
                const o = incusAdmOutcome(r, t, 'INCUS_PROJECT_UNKNOWN');
                if (o.kind === 'done') { onDone(o.body, name.trim()); return; }
                setOut(o);
                if (o.kind === 'unknown' && onUnknown) onUnknown();
            };
            const footer = (
                <>
                    <button type="button" className={sk.btn} onClick={onClose} disabled={busy}>{t('cancel')}</button>
                    <button type="button" className={sk.primary} onClick={go} disabled={!ok || busy || (out && out.kind === 'unknown')} data-incus-pja-create="">{t('incusPjaNew')}</button>
                </>
            );
            return (
                <IncusDialog id="pja-create" title={t('incusPjaNew')} busy={busy} onClose={onClose} footer={footer}>
                    <IncusField label={t('name')} field="name">
                        <input className={sk.input} value={name} onChange={e => setName(e.target.value)} spellCheck={false} autoComplete="off" maxLength={63}
                            placeholder="tenant-c" data-incus-pja-field="name" />
                    </IncusField>
                    <IncusField label={t('description')} field="description">
                        <input className={sk.input} value={description} onChange={e => setDescription(e.target.value)} data-incus-pja-field="description" />
                    </IncusField>
                    <div data-incus-pja-preset="">
                        <div className={sk.label}>{t('incusPjaPreset')}</div>
                        {INCUS_PJA_PRESET.map(([k, v]) => (
                            <div key={k} className={sk.cr ? 'cr-mono' : 'font-mono text-xs text-gray-300'} data-incus-pja-preset-key={k}>{k} = {String(v)}</div>
                        ))}
                        <p className={sk.hint}>{t('incusPjaPresetHint')}</p>
                    </div>
                    <IncusAdmOutcome id="pja" out={out} onReread={null} />
                </IncusDialog>
            );
        }

        function IncusProjectRename({ cid, project, onClose, onDone, onUnknown }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const sk = useIncusSkin();
            const [to, setTo] = useState('');
            const [busy, setBusy] = useState(false);
            const [out, setOut] = useState(null);
            const ok = INCUS_ADM_NAME.test(to.trim()) && to.trim() !== project;
            const go = async () => {
                if (!ok || busy || (out && out.kind === 'unknown')) return;
                setBusy(true); setOut(null);
                const r = await incusApi(getAuthHeaders, 'POST', `${incusAdmBase(cid)}/incus/projects/${encodeURIComponent(project)}/rename`, { new_name: to.trim() });
                setBusy(false);
                const o = incusAdmOutcome(r, t, 'INCUS_PROJECT_UNKNOWN');
                if (o.kind === 'done') { onDone(o.body, to.trim()); return; }
                setOut(o);
                if (o.kind === 'unknown' && onUnknown) onUnknown();
            };
            const footer = (
                <>
                    <button type="button" className={sk.btn} onClick={onClose} disabled={busy}>{t('cancel')}</button>
                    <button type="button" className={sk.primary} onClick={go} disabled={!ok || busy || (out && out.kind === 'unknown')} data-incus-pja-rename-go="">{t('rename')}</button>
                </>
            );
            return (
                <IncusDialog id="pja-rename" title={incusT(t, 'incusPjaRenameTitle', { name: project })} busy={busy} onClose={onClose} footer={footer}>
                    <p className={sk.hint}>{t('incusPjaRenameHint')}</p>
                    <IncusField label={t('incusPrfNewName')} field="new_name">
                        <input className={sk.input} value={to} onChange={e => setTo(e.target.value)} spellCheck={false} autoComplete="off" maxLength={63}
                            data-incus-pja-field="new_name" />
                    </IncusField>
                    <IncusAdmOutcome id="pja" out={out} onReread={null} />
                </IncusDialog>
            );
        }

        // a project taken away: an empty one only, never with force (which would take its guests along); the name is typed
        function IncusProjectDelete({ cid, project, onClose, onDone, onUnknown }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const sk = useIncusSkin();
            const [typed, setTyped] = useState('');
            const [busy, setBusy] = useState(false);
            const [out, setOut] = useState(null);
            const go = async () => {
                if (typed !== project || busy || (out && out.kind === 'unknown')) return;
                setBusy(true); setOut(null);
                const r = await incusApi(getAuthHeaders, 'DELETE', `${incusAdmBase(cid)}/incus/projects/${encodeURIComponent(project)}`);
                setBusy(false);
                const o = incusAdmOutcome(r, t, 'INCUS_PROJECT_UNKNOWN');
                if (o.kind === 'done') { onDone(o.body); return; }
                setOut(o);
                if (o.kind === 'unknown' && onUnknown) onUnknown();
            };
            const footer = (
                <>
                    <button type="button" className={sk.btn} onClick={onClose} disabled={busy}>{t('cancel')}</button>
                    <button type="button" className={sk.danger} onClick={go} disabled={typed !== project || busy || (out && out.kind === 'unknown')}
                        data-incus-pja-delete-go="">{t('delete')}</button>
                </>
            );
            return (
                <IncusDialog id="pja-delete" title={incusT(t, 'incusPjaDeleteTitle', { name: project })} busy={busy} onClose={onClose} footer={footer}>
                    <p className={sk.cr ? undefined : 'text-sm text-gray-300'}>{t('incusPjaDeleteText')}</p>
                    <IncusField label={incusT(t, 'incusAdmTypeName', { name: project })} field="confirm">
                        <input className={sk.input} value={typed} onChange={e => setTyped(e.target.value)} spellCheck={false} autoComplete="off"
                            data-incus-pja-field="confirm" />
                    </IncusField>
                    <IncusAdmOutcome id="pja" out={out} onReread={null} />
                </IncusDialog>
            );
        }

        // the description and the features of a project, with the ETag of the read on screen
        function IncusProjectSettings({ cid, row, reading, onDone, onReread, onUnknown }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const sk = useIncusSkin();
            const feats = row.features && typeof row.features === 'object' ? row.features : {};
            const keys = Array.from(new Set([...INCUS_PJA_PRESET.map(([k]) => k), ...Object.keys(feats)])).sort(incusAdmSort);
            const [description, setDescription] = useState(row.description || '');
            const [want, setWant] = useState({});
            const [busy, setBusy] = useState(false);
            const [out, setOut] = useState(null);
            const def = row.name === 'default';
            const changed = Object.keys(want).filter(k => want[k] !== (feats[k] === true));
            const dirty = description !== (row.description || '') || changed.length > 0;
            const frozen = !!out && (out.kind === 'unknown' || out.kind === 'stale');
            const hold = frozen || !!reading;
            const go = async () => {
                if (!dirty || busy || hold || !row.etag) return;
                setBusy(true); setOut(null);
                const body = { etag: row.etag };
                if (description !== (row.description || '')) body.description = description;
                if (changed.length) body.features = Object.fromEntries(changed.map(k => [k, want[k]]));
                const r = await incusApi(getAuthHeaders, 'PUT', `${incusAdmBase(cid)}/incus/projects/${encodeURIComponent(row.name)}`, body);
                setBusy(false);
                const o = incusAdmOutcome(r, t, 'INCUS_PROJECT_UNKNOWN');
                if (o.kind === 'done') { onDone(o.body); return; }
                setOut(o);
                if (o.kind === 'unknown' && onUnknown) onUnknown();
            };
            return (
                <div className="space-y-2" data-incus-pja-settings={row.name}>
                    <IncusField label={t('description')} field="pja-description">
                        <input className={sk.input} value={description} onChange={e => setDescription(e.target.value)} disabled={hold} data-incus-pja-desc="" />
                    </IncusField>
                    <div className="flex flex-wrap gap-x-4 gap-y-1">
                        {keys.map(k => (
                            <label key={k} className={sk.cr ? 'cr-vc-hint' : 'flex items-center gap-2 text-sm text-gray-300'}>
                                <input type="checkbox" checked={incusAdmOwn(want, k) ? want[k] : feats[k] === true} disabled={def || hold}
                                    onChange={e => setWant(w => ({ ...w, [k]: e.target.checked }))} data-incus-pja-feature={k} />
                                <span className="font-mono text-xs">{k}</span>
                            </label>
                        ))}
                    </div>
                    <p className={sk.hint}>{t(def ? 'incusPjaFeaturesDefault' : 'incusPjaFeaturesHint')}</p>
                    <button type="button" className={sk.primary} onClick={go} disabled={!dirty || busy || hold || !row.etag} data-incus-pja-save="">{t('save')}</button>
                    <IncusAdmOutcome id="pja" out={out} onReread={onReread} />
                </div>
            );
        }

        // the limits of a project (D16): the per-guest ones first, then the counts, the pools and the restricted keys.
        // Only what is typed and differs goes, with the ETag of the read; a restricted key asks once more, and the
        // guests Incus would refuse the write for (they lack the key) are listed first
        function IncusLimitsEditor({ cid, row, usage, readOnly, reading, onDone, onReread, onUnknown }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const sk = useIncusSkin();
            const shown = { ...(row.limits || {}), ...(row.restricted || {}) };
            const [draft, setDraft] = useState({});
            const [extra, setExtra] = useState([]);
            const [newKey, setNewKey] = useState('');
            const [ask, setAsk] = useState(false);
            const [busy, setBusy] = useState(false);
            const [out, setOut] = useState(null);
            const [missing, setMissing] = useState(null);
            const [missingCut, setMissingCut] = useState(0);
            // a size limit as typed: {key: {num, unit}}; one not touched shows what is set
            const [sizes, setSizes] = useState({});
            const others = Object.keys(shown).filter(k => !INCUS_LIM_GUEST.includes(k) && !INCUS_LIM_COUNT.includes(k));
            const keys = [...INCUS_LIM_GUEST, ...INCUS_LIM_COUNT, ...Array.from(new Set([...others, ...extra])).sort(incusAdmSort)];
            const diff = incusLimDiff(shown, draft);
            const restricted = Object.keys(diff).filter(incusLimRestricted);
            const frozen = !!out && (out.kind === 'unknown' || out.kind === 'stale');
            const hold = frozen || !!reading;
            const isSize = (k) => INCUS_LIM_SIZE.includes(k);
            const now = (k) => (incusAdmOwn(shown, k) && shown[k] != null ? String(shown[k]) : null);
            const sizeOf = (k) => (incusAdmOwn(sizes, k) ? sizes[k] : incusLimSizeDraft(now(k)));
            const setSize = (k, part, v) => {
                const next = { ...(sizeOf(k) || { num: '', unit: 'GiB' }), [part]: v };
                setSizes(x => ({ ...x, [k]: next }));
                const val = incusLimSizeValue(next);
                setDraft(d => ({ ...d, [k]: val === null ? `${next.num}${next.unit}` : val }));
            };
            // a number that is no whole MiB is not sent
            const badSizes = Object.keys(sizes).filter(k => incusLimSizeValue(sizes[k]) === null);
            const used = (k) => {
                if (!usage || !k.startsWith('limits.')) return '';
                const u = usage[k.slice(7)];
                if (typeof u !== 'number' || !Number.isFinite(u)) return '';
                // Incus counts memory and disk in bytes
                return isSize(k) ? incusLimSize(u) : String(u);
            };
            const go = async (confirmed) => {
                if (!Object.keys(diff).length || busy || hold || !row.etag || badSizes.length) return;
                if (restricted.length && !confirmed) { setAsk(true); return; }
                setBusy(true); setOut(null); setMissing(null); setMissingCut(0);
                const r = await incusApi(getAuthHeaders, 'PUT', `${incusAdmBase(cid)}/incus/projects/${encodeURIComponent(row.name)}/limits`,
                    { etag: row.etag, limits: diff, confirm_restricted: !!confirmed });
                setBusy(false);
                const o = incusAdmOutcome(r, t, 'INCUS_PROJECT_UNKNOWN');
                if (o.kind === 'done') { setAsk(false); onDone(o.body); return; }
                if (o.kind === 'refused' && o.code === 'INCUS_LIMIT_CONFIRM') { setAsk(true); return; }
                setAsk(false);
                if (o.kind === 'refused' && o.code === 'INCUS_PROJECT_LIMIT' && Array.isArray(o.body.missing)) {
                    setMissing(o.body.missing.filter(m => m && typeof m.name === 'string' && typeof m.key === 'string'));
                    setMissingCut(Number(o.body.missing_cut) > 0 ? Number(o.body.missing_cut) : 0);
                }
                setOut(o);
                if (o.kind === 'unknown' && onUnknown) onUnknown();
            };
            const addKey = () => {
                const k = newKey.trim();
                if (!(k.startsWith('limits.') || incusLimRestricted(k)) || !INCUS_ADM_KEY.test(k) || keys.includes(k)) return;
                setExtra(x => [...x, k]);
                setNewKey('');
            };
            const th = sk.cr ? undefined : 'py-1 pr-3 text-left text-gray-400 font-medium';
            const td = sk.cr ? undefined : 'py-1 pr-3 text-gray-300';
            const cell = sk.cr ? 'cr-input cr-vc-input' : 'px-2 py-1 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm font-mono';
            return (
                <div className="space-y-2" data-incus-lim={row.name}>
                    <div className={sk.label}>{t('incusLimTitle')}</div>
                    {missing && missing.length > 0 && (
                        <IncusNote tone="error" hook={{ 'data-incus-lim-missing': String(missing.length) }}>
                            <div>{t('incusLimMissing')}</div>
                            {missing.map((m, i) => <div key={i} className="font-mono text-xs" data-incus-lim-missing-row={`${m.name}:${m.key}`}>{m.name} - {m.key}</div>)}
                            {missingCut > 0 && <div className="text-xs" data-incus-lim-missing-cut={missingCut}>{incusT(t, 'incusLimMissingMore', { n: missingCut })}</div>}
                        </IncusNote>
                    )}
                    <table className={sk.cr ? 'cr-table' : 'text-sm'}>
                        <thead><tr><th className={th}>{t('incusLimKey')}</th><th className={th}>{t('incusLimNow')}</th><th className={th}>{t('incusLimUsed')}</th><th className={th}>{t('incusLimNew')}</th></tr></thead>
                        <tbody>
                            {keys.map(k => {
                                const size = isSize(k) ? sizeOf(k) : null;
                                return (
                                    <tr key={k} data-incus-lim-key={k} data-incus-lim-guest={INCUS_LIM_GUEST.includes(k) ? '' : undefined}>
                                        <td className={td}><span className="font-mono text-xs">{k}</span></td>
                                        <td className={td} title={size && now(k) ? now(k) : undefined}>{now(k) == null ? '-' : isSize(k) ? incusLimSize(now(k)) : now(k)}</td>
                                        <td className={td}>{used(k) || '-'}</td>
                                        <td className={td}>
                                            {!readOnly && size && (
                                                <span className="inline-flex items-center gap-1">
                                                    <input className={cell} style={{ width: '6.5rem' }} type="number" min="0" step="any" value={size.num}
                                                        onChange={e => setSize(k, 'num', e.target.value)} disabled={hold} aria-label={k} data-incus-lim-input={k} />
                                                    <select className={sk.select} style={{ width: 'auto' }} value={size.unit} onChange={e => setSize(k, 'unit', e.target.value)}
                                                        disabled={hold} aria-label={`${k} ${t('incusLimUnit')}`} data-incus-lim-unit={k}>
                                                        {Object.keys(INCUS_LIM_UNITS).map(u => <option key={u} value={u}>{u}</option>)}
                                                    </select>
                                                </span>
                                            )}
                                            {!readOnly && !size && <input className={cell} style={{ width: '10rem' }} value={incusAdmOwn(draft, k) ? draft[k] : (now(k) == null ? '' : now(k))}
                                                onChange={e => setDraft(d => ({ ...d, [k]: e.target.value }))} disabled={hold} spellCheck={false}
                                                aria-label={k} data-incus-lim-input={k} />}
                                        </td>
                                    </tr>
                                );
                            })}
                        </tbody>
                    </table>
                    {!readOnly && (
                        <>
                            <div className="flex items-center gap-2">
                                <input className={cell} style={{ width: '16rem' }} value={newKey} onChange={e => setNewKey(e.target.value)} placeholder="limits.disk.pool.local"
                                    disabled={hold} spellCheck={false} aria-label={t('incusLimAddKey')} data-incus-lim-newkey="" />
                                <button type="button" className={sk.xs} onClick={addKey} disabled={hold} data-incus-lim-add="">{t('incusLimAddKey')}</button>
                            </div>
                            <p className={sk.hint}>{t('incusLimHint')}</p>
                            {badSizes.length > 0 && (
                                <IncusNote tone="error" hook={{ 'data-incus-lim-badsize': badSizes.join(',') }}>
                                    {incusT(t, 'incusLimSizeBad', { keys: badSizes.join(', ') })}
                                </IncusNote>
                            )}
                            {ask && (
                                <IncusNote tone="warning" hook={{ 'data-incus-lim-ask': restricted.join(',') }}>
                                    <div>{incusT(t, 'incusLimAskRestricted', { keys: restricted.join(', ') })}</div>
                                    {diff.restricted === 'true' && (row.features || {})['features.profiles'] !== true && (
                                        <div data-incus-lim-ask-profiles="">{t('incusLimRestrictedProfiles')}</div>
                                    )}
                                    <div className="flex gap-2 mt-2">
                                        <button type="button" className={sk.btn} onClick={() => setAsk(false)} disabled={busy}>{t('cancel')}</button>
                                        <button type="button" className={sk.danger} onClick={() => go(true)} disabled={busy || hold} data-incus-lim-ask-go="">{t('incusLimAskGo')}</button>
                                    </div>
                                </IncusNote>
                            )}
                            <button type="button" className={sk.primary} onClick={() => go(false)} disabled={!Object.keys(diff).length || busy || hold || ask || !row.etag || badSizes.length > 0}
                                data-incus-lim-save="">{busy ? t('saving') : t('incusLimSave')}</button>
                        </>
                    )}
                    <IncusAdmOutcome id="lim" out={out} onReread={onReread} />
                </div>
            );
        }

        // LW Dec 2026 - the members of the CVE scan of an Incus cluster as the server counts them: those whose CVEs were read
        // and showed findings (nodes_with_findings) and those whose CVEs were not read (nodes_not_checked); '' without them
        function incusCveCounts(summary, t) {
            const s = summary && typeof summary === 'object' ? summary : {};
            const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
            const found = num(s.nodes_with_findings), unchecked = num(s.nodes_not_checked);
            const parts = [];
            if (found !== null) parts.push(incusCount(t, found, 'incusCveCountFindingsOne', 'incusCveCountFindings'));
            if (unchecked) parts.push(incusCount(t, unchecked, 'incusCveCountUncheckedOne', 'incusCveCountUnchecked'));
            return parts.join(', ');
        }
        // why the CVEs of a member were not checked: what debsecan said where it is installed and did not answer (cve_error,
        // core/incus_hardening.py), the words of a member without debsecan (key) otherwise
        function incusCveWhyUnchecked(row, t, key) {
            const why = row && row.debsecan_installed !== false && typeof row.cve_error === 'string' ? row.cve_error.trim() : '';
            return why || t(key);
        }

        // ── the client certificate ─────────────────────────────────

        // LW Dec 2026 - the old client certificates of PegaProx a rotation did not see leave the trust store of Incus, as the
        // cluster list names them (incus_old_certificates, null when that list could not be read), each with the command
        // that removes it on a member. One listed under another server certificate than the one pinned now
        // (incus_old_certificates_elsewhere) says which: the server pinned now cannot tell whether it is gone there
        function IncusOldCertificates({ cluster }) {
            const { t } = useTranslation();
            if (clusterKind(cluster) !== 'incus' || !incusAdmOwn(cluster, 'incus_old_certificates')) return null;
            const list = cluster.incus_old_certificates;
            const away = cluster.incus_old_certificates_elsewhere;
            const box = 'mt-4 pt-4 border-t border-proxmox-border';
            const head = <div className="text-xs font-semibold uppercase tracking-wider text-gray-500 mb-1">{t('incusOldCertsTitle')}</div>;
            if (list === null) {
                return <div className={box} data-incus-old-certs="unread">{head}<p className="text-xs text-yellow-300">{t('incusOldCertsUnread')}</p></div>;
            }
            const fps = Array.isArray(list) ? list.filter(fp => typeof fp === 'string' && fp) : [];
            if (!fps.length) return null;
            const where = away && typeof away === 'object' ? away : {};
            return (
                <div className={box} data-incus-old-certs={String(fps.length)}>
                    {head}
                    <p className="text-xs text-gray-400">{t('incusOldCertsHint')}</p>
                    {fps.map(fp => (
                        <div key={fp} className="mt-2 text-xs" data-incus-old-cert={fp}>
                            <div className="font-mono text-gray-300 break-all">incus config trust remove {fp}</div>
                            {typeof where[fp] === 'string' && where[fp] && (
                                <div className="text-yellow-300" data-incus-old-cert-server={where[fp]}>{incusT(t, 'incusOldCertsElsewhere', { server: where[fp] })}</div>
                            )}
                        </div>
                    ))}
                    {away === null && <p className="text-xs text-yellow-300 mt-2" data-incus-old-certs-server-unread="">{t('incusOldCertsServerUnread')}</p>}
                </div>
            );
        }

        // the words of what a delete of an Incus cluster left in its trust store: the certificate PegaProx signed in with
        // last, and the old ones of a rotation (the first 12 characters each, with the server where one is listed under
        // another). [] when it left nothing to say
        function incusDeleteLeft(done, t) {
            const out = [];
            if (!done || typeof done !== 'object') return out;
            const left = done.incus_trust_left;
            if (left && typeof left === 'object') {
                out.push(t('incusTrustLeft').replace('{name}', left.cert_name || '').replace('{fingerprint}', left.fingerprint || ''));
            }
            const old = Array.isArray(done.incus_old_certificates_left) ? done.incus_old_certificates_left.filter(fp => typeof fp === 'string' && fp) : [];
            const away = done.incus_old_certificates_elsewhere && typeof done.incus_old_certificates_elsewhere === 'object'
                ? done.incus_old_certificates_elsewhere : {};
            if (old.length) {
                const named = old.map(fp => (away[fp] ? incusT(t, 'incusDelOldOne', { fp, server: away[fp] }) : `${fp}...`)).join(', ');
                out.push(incusT(t, 'incusDelOldLeft', { list: named }));
            }
            if (done.incus_old_certificates_unread === true) out.push(t('incusDelOldUnread'));
            return out;
        }


        // the Connection check of an Incus cluster: a new client certificate for PegaProx (D23), behind the typed name
        // of the cluster. The answer says what Incus confirmed, the old certificate's removal included; no answer is
        // an unknown outcome, and nothing is offered again before the check has run once more
        function IncusRotateIdentity({ cluster, check, checkFrom, onRotated }) {
            const { t } = useTranslation();
            const { getAuthHeaders, isAdmin, haReadOnly } = useAuth();
            const [open, setOpen] = useState(false);
            const [typed, setTyped] = useState('');
            const [busy, setBusy] = useState(false);
            const [out, setOut] = useState(null);
            // a check that ran after it tells which certificate Incus trusts. LW Dec 2026 - after it: started once the
            // outcome was unknown (checkFrom, the performance.now() of its start); one already under way when the answer
            // was lost may have read the certificate from before
            useEffect(() => {
                setOut(o => (o && o.kind === 'unknown' && typeof checkFrom === 'number' && checkFrom > o.at ? null : o));
            }, [check, checkFrom]);
            if (!isAdmin || haReadOnly || !incusCan(cluster, 'identity')) return null;
            const name = cluster.name || '';
            const stuck = !!out && out.kind === 'unknown';
            const go = async () => {
                if (!name || typed !== name || busy || stuck) return;
                setBusy(true); setOut(null);
                const r = await incusApi(getAuthHeaders, 'POST', `${incusAdmBase(cluster.id)}/incus/identity/rotate`, { confirm: typed });
                setBusy(false);
                if (r.ok) {
                    setOut({ kind: 'done', body: r.data && typeof r.data === 'object' ? r.data : {} });
                    setTyped('');
                    if (onRotated) onRotated();
                    return;
                }
                if (!r.status || r.status === 504) { setOut({ kind: 'unknown', text: r.error || '', at: performance.now() }); return; }
                const body = r.data && typeof r.data === 'object' ? r.data : {};
                const text = PegaProxApiErrors.coded(r.data, t, `HTTP ${r.status}`);
                // not rotated, and whether the old certificate still signs in could not be read (signs_in null, a 502
                // or 503 of api/incus_cluster_api.py): as unknown as a lost answer, the server keeps the rotation locked
                if (body.rotated === false && body.signs_in === null) { setOut({ kind: 'unknown', said: true, text, at: performance.now() }); return; }
                setOut({ kind: 'refused', body, text });
            };
            const b = out && out.body ? out.body : {};
            const fp = (s) => (typeof s === 'string' && s ? <span className="font-mono">{s.slice(0, 16)}</span> : '-');
            return (
                <div className="mt-4 pt-4 border-t border-proxmox-border" data-incus-rot={cluster.id}>
                    <div className="text-xs font-semibold uppercase tracking-wider text-gray-500 mb-1">{t('incusRotTitle')}</div>
                    <p className="text-xs text-gray-400">{t('incusRotIntro')}</p>
                    {!open ? (
                        <button type="button" onClick={() => setOpen(true)} disabled={stuck}
                            className="mt-2 px-3 py-1.5 text-sm rounded-lg border border-proxmox-border text-gray-300 hover:text-white hover:bg-proxmox-hover disabled:opacity-50"
                            data-incus-rot-open="">{t('incusRotOpen')}</button>
                    ) : (
                        <div className="mt-2 space-y-2">
                            <label className="block text-sm text-gray-300">
                                {incusT(t, 'incusAdmTypeName', { name })}
                                <input className="mt-1 w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" value={typed}
                                    onChange={e => setTyped(e.target.value)} spellCheck={false} autoComplete="off" disabled={busy || stuck} data-incus-rot-confirm="" />
                            </label>
                            <div className="flex gap-2">
                                <button type="button" onClick={() => { setOpen(false); setTyped(''); }} disabled={busy}
                                    className="px-3 py-1.5 text-sm rounded-lg border border-proxmox-border text-gray-300 hover:text-white">{t('cancel')}</button>
                                <button type="button" onClick={go} disabled={!name || typed !== name || busy || stuck}
                                    className="px-3 py-1.5 text-sm rounded-lg bg-red-600 text-white hover:bg-red-700 disabled:opacity-50 flex items-center gap-2" data-incus-rot-go="">
                                    {busy && <Icons.Loader className="w-4 h-4 animate-spin" />}{t('incusRotGo')}
                                </button>
                            </div>
                        </div>
                    )}
                    {out && out.kind === 'done' && (
                        <div className="mt-3 p-3 rounded-lg text-sm bg-green-500/10 border border-green-500/30 text-green-300" data-incus-rot-out="done">
                            {/* not_after is the new certificate's (the server reads it from the one it made) */}
                            <div data-incus-rot-new="">{t('incusRotDone')} {fp(b.fingerprint)}{b.not_after ? ` - ${t('validUntil')} ${new Date(b.not_after).toLocaleDateString()}` : ''}</div>
                            <div className="text-xs text-gray-300" data-incus-rot-was="">{t('incusRotOld')}: {fp(b.old_fingerprint)}</div>
                            {b.old_removed === true
                                ? <div className="text-xs" data-incus-rot-old="removed">{t('incusRotOldRemoved')}</div>
                                : <div className="text-xs text-yellow-300" data-incus-rot-old="kept">{t('incusRotOldMayStay')}</div>}
                            {b.connected === false && <div className="text-xs text-yellow-300" data-incus-rot-offline="">{t('incusRotNotConnected')}</div>}
                            {(Array.isArray(b.warnings) ? b.warnings : []).filter(w => typeof w === 'string').map((w, i) => (
                                <div key={i} className="text-xs text-yellow-300" data-incus-rot-warning="">{w}</div>
                            ))}
                        </div>
                    )}
                    {out && out.kind === 'refused' && (
                        <div className="mt-3 p-3 rounded-lg text-sm bg-red-500/10 border border-red-500/30 text-red-300" data-incus-rot-out="refused">
                            <div>{out.text}</div>
                            {b.rotated === false && (
                                <div className="text-xs" data-incus-rot-signs-in={String(b.signs_in)}>
                                    {t(b.signs_in === true ? 'incusRotOldSignsIn' : b.signs_in === false ? 'incusRotOldSignsOut' : 'incusRotSignsUnknown')}
                                </div>
                            )}
                        </div>
                    )}
                    {stuck && (
                        <div className="mt-3 p-3 rounded-lg text-sm bg-yellow-500/10 border border-yellow-500/30 text-yellow-300" data-incus-rot-out="unknown">
                            {out.said ? (
                                <>
                                    <div>{out.text}</div>
                                    <div className="text-xs" data-incus-rot-signs-in="null">{t('incusRotSignsUnknown')}</div>
                                </>
                            ) : <>{t('incusRotUnknown')}{out.text ? ` (${out.text})` : ''}</>}
                        </div>
                    )}
                </div>
            );
        }
