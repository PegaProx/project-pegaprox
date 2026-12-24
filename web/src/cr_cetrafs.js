        // ═══════════════════════════════════════════════════════════
        // Corporate Redesigned: CetraFS cluster filesystem - Dec 2026
        // A four-step wizard that installs CetraFS on cluster nodes,
        // discovers iSCSI LUNs, formats one and mounts it on all nodes
        // as shared Proxmox VE storage.
        // CetraFS is an experimental open-source cluster filesystem.
        // Copyrights to Massimo Cetra — https://cetrafs.com
        // ═══════════════════════════════════════════════════════════

        const CR_CF_POLL = 2000;
        const crCfBase = (cid) => `/clusters/${cid}/cetrafs`;

        // one request: { ok, status, data, error, timedOut }
        async function crCfCall(getAuthHeaders, method, path, body, timeoutMs) {
            const ms = timeoutMs || 60000;
            const ctrl = new AbortController();
            const timer = setTimeout(() => ctrl.abort(), ms);
            try {
                const res = await fetch(`${API_URL}${path}`, {
                    method, credentials: 'include', signal: ctrl.signal,
                    headers: { ...getAuthHeaders(), ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
                    body: body !== undefined ? JSON.stringify(body) : undefined,
                });
                const data = await res.json().catch(e => { if (e && e.name === 'AbortError') throw e; return null; });
                const said = !!data && typeof data === 'object';
                return {
                    ok: res.ok && said && !data.error, status: res.status, data,
                    error: said && typeof data.error === 'string' ? data.error.trim() : '',
                };
            } catch (e) {
                return { ok: false, status: 0, data: null, error: '', timedOut: !!(e && e.name === 'AbortError') };
            } finally {
                clearTimeout(timer);
            }
        }

        // job states: 'running' | 'done' | 'failed' | 'partial' | 'interrupted'
        const CR_CF_TERMINAL = new Set(['done', 'failed', 'partial', 'interrupted']);

        // convert the job's steps array to a readable log string
        function crCfStepsLog(steps) {
            if (!Array.isArray(steps)) return '';
            return steps.map(s => `[${s.state}] ${s.step}: ${s.message || ''}`.trim()).join('\n');
        }

        // poll a cetrafs job until it ends, calling cb(data) on each tick
        function crCfPollJob(getAuthHeaders, clusterId, jobId, cb) {
            const id = setInterval(async () => {
                const r = await crCfCall(getAuthHeaders, 'GET', `${crCfBase(clusterId)}/jobs/${jobId}`, undefined, 10000);
                // skip only true network failures — a failed job has data.error set which makes
                // crCfCall return ok:false, but we still need to pass the job state to the callback
                if (r.timedOut || !r.data || typeof r.data !== 'object') return;
                cb(r.data);
                if (CR_CF_TERMINAL.has(r.data.state)) clearInterval(id);
            }, CR_CF_POLL);
            return id;
        }

        // ── Step 0: overview ────────────────────────────────────────────────────
        function CrCfOverview({ onInstall, t }) {
            return (
                <div className="cr-nc-panel" data-cr-cf-step="overview">
                    <div style={{ maxWidth: 560 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 14 }}>
                            <Icons.Layers style={{ width: 28, height: 28, flexShrink: 0, color: 'var(--cr-accent)' }} />
                            <h2 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>CetraFS</h2>
                        </div>
                        <p style={{ margin: '0 0 8px' }}>{t('cetrafDesc')}</p>
                        <p style={{ margin: '0 0 20px', fontSize: 13, color: 'var(--corp-text-muted)' }}>
                            <a href="https://cetrafs.com" target="_blank" rel="noopener noreferrer"
                               style={{ color: 'var(--cr-accent)' }}>cetrafs.com</a>
                            {' \u2014 '}{t('cetrafCopyright')}
                        </p>
                        <CrButton variant="primary" icon={<Icons.Download />} onClick={onInstall}
                                  data-cr-cf-install-open="">
                            {t('cetrafInstall')}
                        </CrButton>
                    </div>
                </div>
            );
        }

        // ── Step 1: select nodes & run install ──────────────────────────────────
        function CrCfNodes({ clusterId, clusterNodes, onBack, onDone, t, getAuthHeaders }) {
            const [selected, setSelected] = useState([]);
            const [phase, setPhase] = useState('idle'); // idle | running | done | error
            const [log, setLog] = useState('');
            const [why, setWhy] = useState('');
            const alive = useRef(true);
            const pollId = useRef(null);

            useEffect(() => {
                alive.current = true;
                return () => { alive.current = false; clearInterval(pollId.current); };
            }, []);

            const nodes = Array.isArray(clusterNodes) ? clusterNodes.filter(n => n && n.name) : [];

            const toggle = (name) => setSelected(prev =>
                prev.includes(name) ? prev.filter(n => n !== name) : [...prev, name]
            );

            const proceed = async () => {
                if (!selected.length) return;
                setPhase('running');
                setLog('');
                setWhy('');
                const r = await crCfCall(getAuthHeaders, 'POST', `${crCfBase(clusterId)}/install`,
                    { nodes: selected }, 300000);
                if (!alive.current) return;
                if (!r.ok) {
                    setPhase('error');
                    setWhy(r.error || `HTTP ${r.status}`);
                    return;
                }
                const jobId = r.data && r.data.job_id;
                if (!jobId) { setPhase('done'); return; }
                pollId.current = crCfPollJob(getAuthHeaders, clusterId, jobId, (d) => {
                    if (!alive.current) return;
                    const logText = crCfStepsLog(d.steps);
                    if (logText) setLog(logText);
                    if (d.state === 'done') setPhase('done');
                    else if (CR_CF_TERMINAL.has(d.state) && d.state !== 'done') {
                        setPhase('error');
                        setWhy(d.error || d.state);
                    }
                });
            };

            const busy = phase === 'running';
            const done = phase === 'done';

            return (
                <div className="cr-nc-panel" data-cr-cf-step="nodes">
                    <div style={{ maxWidth: 560 }}>
                        <h3 style={{ marginTop: 0, marginBottom: 6, fontSize: 16, fontWeight: 600 }}>
                            {t('cetrafSelectNodes')}
                        </h3>
                        <p style={{ margin: '0 0 16px', fontSize: 13, color: 'var(--corp-text-muted)' }}>
                            {t('cetrafSelectNodesHint')}
                        </p>
                        {nodes.length === 0 && (
                            <CrNcState id="cf-no-nodes" kind="warning">{t('cetrafNoNodes')}</CrNcState>
                        )}
                        {nodes.length > 0 && (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 20 }}>
                                {nodes.map(n => (
                                    <label key={n.name}
                                           style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 14,
                                                    cursor: busy || done ? 'default' : 'pointer' }}>
                                        <input type="checkbox" checked={selected.includes(n.name)}
                                               onChange={() => toggle(n.name)} disabled={busy || done} />
                                        <span>{n.name}</span>
                                        {n.online === 0 && (
                                            <span style={{ fontSize: 12, color: 'var(--corp-text-muted)' }}>
                                                (offline)
                                            </span>
                                        )}
                                    </label>
                                ))}
                            </div>
                        )}
                        {busy && <CrNcState id="cf-installing" kind="loading">{t('cetrafInstalling')}</CrNcState>}
                        {done && <CrNcState id="cf-install-done" kind="info">{t('cetrafInstallDone')}</CrNcState>}
                        {phase === 'error' && (
                            <CrNcState id="cf-install-err" kind="error">
                                {crFill(t('cetrafInstallFailed'), { why: why || t('cetrafUnknownError') })}
                            </CrNcState>
                        )}
                        {log && (
                            <pre style={{ fontSize: 11, background: 'var(--corp-bg-alt, #f5f5f5)',
                                          borderRadius: 6, padding: 10, overflowX: 'auto',
                                          maxHeight: 200, margin: '8px 0 12px', whiteSpace: 'pre-wrap',
                                          wordBreak: 'break-all' }}>{log}</pre>
                        )}
                        <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
                            {!done && (
                                <CrButton onClick={onBack} disabled={busy}>{t('cetrafBack')}</CrButton>
                            )}
                            {!done && (
                                <CrButton variant="primary"
                                          icon={busy ? <Icons.RotateCw style={{ animation: 'spin 1s linear infinite' }} /> : <Icons.ChevronRight />}
                                          onClick={proceed}
                                          disabled={busy || !selected.length}
                                          data-cr-cf-proceed="">
                                    {t('cetrafProceed')}
                                </CrButton>
                            )}
                            {done && (
                                <CrButton variant="primary" icon={<Icons.ChevronRight />} onClick={onDone}
                                          data-cr-cf-next="">
                                    {t('cetrafNext')}
                                </CrButton>
                            )}
                        </div>
                    </div>
                </div>
            );
        }

        // ── Step 2: iSCSI target → LUN → name → format ─────────────────────────
        function CrCfFormat({ clusterId, onBack, onDone, t, getAuthHeaders }) {
            const [iscsiIp, setIscsiIp] = useState('');
            const [lunsPhase, setLunsPhase] = useState('idle'); // idle | loading | done | error
            const [lunsError, setLunsError] = useState('');
            const [luns, setLuns] = useState([]);
            const [device, setDevice] = useState('');
            const [fsName, setFsName] = useState('');
            const [formatPhase, setFormatPhase] = useState('idle'); // idle | running | done | error
            const [formatError, setFormatError] = useState('');
            const alive = useRef(true);
            const pollId = useRef(null);

            useEffect(() => {
                alive.current = true;
                return () => { alive.current = false; clearInterval(pollId.current); };
            }, []);

            const discoverLuns = async () => {
                if (!iscsiIp.trim()) return;
                setLunsPhase('loading');
                setLunsError('');
                setLuns([]);
                setDevice('');
                const r = await crCfCall(getAuthHeaders, 'GET',
                    `${crCfBase(clusterId)}/luns?iscsi_ip=${encodeURIComponent(iscsiIp.trim())}`,
                    undefined, 60000);
                if (!alive.current) return;
                if (r.ok && Array.isArray(r.data)) {
                    setLuns(r.data);
                    setLunsPhase('done');
                } else {
                    setLunsPhase('error');
                    setLunsError(r.error || `HTTP ${r.status}`);
                }
            };

            const startFormat = async () => {
                if (!device || !fsName.trim()) return;
                setFormatPhase('running');
                setFormatError('');
                const r = await crCfCall(getAuthHeaders, 'POST', `${crCfBase(clusterId)}/format`,
                    { device, name: fsName.trim() }, 300000);
                if (!alive.current) return;
                if (!r.ok) {
                    setFormatPhase('error');
                    setFormatError(r.error || `HTTP ${r.status}`);
                    return;
                }
                const jobId = r.data && r.data.job_id;
                if (!jobId) { setFormatPhase('done'); return; }
                pollId.current = crCfPollJob(getAuthHeaders, clusterId, jobId, (d) => {
                    if (!alive.current) return;
                    if (d.state === 'done') setFormatPhase('done');
                    else if (CR_CF_TERMINAL.has(d.state) && d.state !== 'done') {
                        setFormatPhase('error');
                        setFormatError(d.error || d.state);
                    }
                });
            };

            const lunsLoading = lunsPhase === 'loading';
            const busy = formatPhase === 'running';
            const done = formatPhase === 'done';
            const ipOk = /^(\d{1,3}\.){3}\d{1,3}$/.test(iscsiIp.trim());
            const canFormat = !!device && fsName.trim().length > 0 && !busy && !done;

            const lunLabel = (l) => {
                let s = l.device || '';
                if (l.lun !== undefined && l.lun !== null) s += ` (LUN ${l.lun})`;
                if (l.size) s += ` — ${l.size}`;
                return s;
            };

            return (
                <div className="cr-nc-panel" data-cr-cf-step="format">
                    <div style={{ maxWidth: 560 }}>
                        <h3 style={{ marginTop: 0, marginBottom: 16, fontSize: 16, fontWeight: 600 }}>
                            {t('cetrafIscsiTitle')}
                        </h3>

                        {/* iSCSI target IP */}
                        <div style={{ marginBottom: 12 }}>
                            <label style={{ display: 'block', fontSize: 13, fontWeight: 500, marginBottom: 4 }}>
                                {t('cetrafIscsiIp')}
                            </label>
                            <div style={{ display: 'flex', gap: 8 }}>
                                <input type="text" value={iscsiIp}
                                       onChange={e => { setIscsiIp(e.target.value); setLunsPhase('idle'); setLuns([]); setDevice(''); }}
                                       placeholder="192.168.1.100"
                                       disabled={lunsLoading || busy || done}
                                       style={{ flex: 1, padding: '5px 10px', borderRadius: 6,
                                                border: '1px solid var(--corp-border)', fontSize: 13,
                                                background: 'var(--corp-bg)', color: 'var(--corp-text)' }} />
                                <CrButton onClick={discoverLuns}
                                          disabled={!ipOk || lunsLoading || busy || done}
                                          icon={lunsLoading
                                              ? <Icons.RotateCw style={{ animation: 'spin 1s linear infinite' }} />
                                              : <Icons.Search />}>
                                    {t('cetrafDiscoverLuns')}
                                </CrButton>
                            </div>
                        </div>

                        {lunsPhase === 'error' && (
                            <CrNcState id="cf-luns-err" kind="error">{lunsError}</CrNcState>
                        )}
                        {lunsPhase === 'done' && luns.length === 0 && (
                            <CrNcState id="cf-no-luns" kind="warning">{t('cetrafNoLuns')}</CrNcState>
                        )}

                        {/* LUN selector */}
                        {luns.length > 0 && (
                            <div style={{ marginBottom: 12 }}>
                                <label style={{ display: 'block', fontSize: 13, fontWeight: 500, marginBottom: 4 }}>
                                    {t('cetrafSelectLun')}
                                </label>
                                <select value={device} onChange={e => setDevice(e.target.value)}
                                        disabled={busy || done}
                                        style={{ width: '100%', padding: '5px 10px', borderRadius: 6,
                                                 border: '1px solid var(--corp-border)', fontSize: 13,
                                                 background: 'var(--corp-bg)', color: 'var(--corp-text)' }}>
                                    <option value="">{t('cetrafSelectLunPlaceholder')}</option>
                                    {luns.map(l => (
                                        <option key={l.device} value={l.device}>{lunLabel(l)}</option>
                                    ))}
                                </select>
                            </div>
                        )}

                        {/* Filesystem name */}
                        {luns.length > 0 && (
                            <div style={{ marginBottom: 20 }}>
                                <label style={{ display: 'block', fontSize: 13, fontWeight: 500, marginBottom: 4 }}>
                                    {t('cetrafFsName')}
                                </label>
                                <input type="text" value={fsName}
                                       onChange={e => setFsName(e.target.value)}
                                       placeholder="cetra-data"
                                       disabled={busy || done}
                                       style={{ width: '100%', padding: '5px 10px', borderRadius: 6,
                                                border: '1px solid var(--corp-border)', fontSize: 13,
                                                background: 'var(--corp-bg)', color: 'var(--corp-text)',
                                                boxSizing: 'border-box' }} />
                                <p style={{ fontSize: 12, color: 'var(--corp-text-muted)', margin: '4px 0 0' }}>
                                    {t('cetrafFsNameHint')}
                                </p>
                            </div>
                        )}

                        {busy && (
                            <CrNcState id="cf-formatting" kind="loading">{t('cetrafFormatting')}</CrNcState>
                        )}
                        {done && (
                            <CrNcState id="cf-format-done" kind="info">{t('cetrafFormatDone')}</CrNcState>
                        )}
                        {formatPhase === 'error' && (
                            <CrNcState id="cf-format-err" kind="error">
                                {crFill(t('cetrafFormatFailed'), { why: formatError || t('cetrafUnknownError') })}
                            </CrNcState>
                        )}

                        <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
                            {!done && (
                                <CrButton onClick={onBack} disabled={busy}>{t('cetrafBack')}</CrButton>
                            )}
                            {!done && luns.length > 0 && (
                                <CrButton variant="primary"
                                          icon={busy
                                              ? <Icons.RotateCw style={{ animation: 'spin 1s linear infinite' }} />
                                              : <Icons.HardDrive />}
                                          onClick={startFormat}
                                          disabled={!canFormat}
                                          data-cr-cf-format="">
                                    {t('cetrafFormat')}
                                </CrButton>
                            )}
                            {done && (
                                <CrButton variant="primary" icon={<Icons.ChevronRight />}
                                          onClick={() => onDone({ device, name: fsName.trim() })}
                                          data-cr-cf-next="">
                                    {t('cetrafNext')}
                                </CrButton>
                            )}
                        </div>
                    </div>
                </div>
            );
        }

        // ── Step 3: mount on all nodes & register in Proxmox VE ────────────────
        function CrCfMount({ clusterId, device, fsName, onJobEnd, t, getAuthHeaders }) {
            const [phase, setPhase] = useState('idle'); // idle | running | done | error
            const [why, setWhy] = useState('');
            const alive = useRef(true);
            const pollId = useRef(null);
            const triggered = useRef(false);

            useEffect(() => {
                alive.current = true;
                return () => { alive.current = false; clearInterval(pollId.current); };
            }, []);

            const startMount = async () => {
                setPhase('running');
                setWhy('');
                const r = await crCfCall(getAuthHeaders, 'POST', `${crCfBase(clusterId)}/mount`,
                    { device, name: fsName }, 300000);
                if (!alive.current) return;
                if (!r.ok) {
                    setPhase('error');
                    setWhy(r.error || `HTTP ${r.status}`);
                    return;
                }
                const jobId = r.data && r.data.job_id;
                if (!jobId) {
                    setPhase('done');
                    if (onJobEnd) onJobEnd();
                    return;
                }
                pollId.current = crCfPollJob(getAuthHeaders, clusterId, jobId, (d) => {
                    if (!alive.current) return;
                    if (d.state === 'done') {
                        setPhase('done');
                        if (onJobEnd) onJobEnd();
                    } else if (CR_CF_TERMINAL.has(d.state) && d.state !== 'done') {
                        setPhase('error');
                        setWhy(d.error || d.state);
                    }
                });
            };

            // auto-start once
            useEffect(() => {
                if (triggered.current) return;
                triggered.current = true;
                startMount();
            }, []);

            const retry = () => { clearInterval(pollId.current); setPhase('idle'); triggered.current = false; startMount(); };

            return (
                <div className="cr-nc-panel" data-cr-cf-step="mount">
                    <div style={{ maxWidth: 560 }}>
                        <h3 style={{ marginTop: 0, marginBottom: 16, fontSize: 16, fontWeight: 600 }}>
                            {t('cetrafMountTitle')}
                        </h3>
                        {(phase === 'idle' || phase === 'running') && (
                            <CrNcState id="cf-mounting" kind="loading">{t('cetrafMounting')}</CrNcState>
                        )}
                        {phase === 'done' && (
                            <>
                                <CrNcState id="cf-mount-done" kind="info">{t('cetrafMountDone')}</CrNcState>
                                <p style={{ marginTop: 12, fontSize: 13, color: 'var(--corp-text-muted)' }}>
                                    {crFill(t('cetrafMountedAs'), { name: fsName })}
                                </p>
                            </>
                        )}
                        {phase === 'error' && (
                            <>
                                <CrNcState id="cf-mount-err" kind="error">
                                    {crFill(t('cetrafMountFailed'), { why: why || t('cetrafUnknownError') })}
                                </CrNcState>
                                <div style={{ marginTop: 8 }}>
                                    <CrButton onClick={retry}>{t('cetrafRetry')}</CrButton>
                                </div>
                            </>
                        )}
                    </div>
                </div>
            );
        }

        // ── Main panel ──────────────────────────────────────────────────────────
        function CrCetrafs({ clusterId, clusterNodes, onJobEnd }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            // step 0: overview, 1: nodes, 2: format, 3: mount
            const [step, setStep] = useState(0);
            const [mountArgs, setMountArgs] = useState(null); // { device, name }

            return (
                <div className="cr-oc" data-cr-cf-panel="">
                    {step === 0 && (
                        <CrCfOverview t={t} onInstall={() => setStep(1)} />
                    )}
                    {step === 1 && (
                        <CrCfNodes
                            clusterId={clusterId}
                            clusterNodes={clusterNodes}
                            t={t}
                            getAuthHeaders={getAuthHeaders}
                            onBack={() => setStep(0)}
                            onDone={() => setStep(2)}
                        />
                    )}
                    {step === 2 && (
                        <CrCfFormat
                            clusterId={clusterId}
                            t={t}
                            getAuthHeaders={getAuthHeaders}
                            onBack={() => setStep(1)}
                            onDone={(args) => { setMountArgs(args); setStep(3); }}
                        />
                    )}
                    {step === 3 && mountArgs && (
                        <CrCfMount
                            clusterId={clusterId}
                            device={mountArgs.device}
                            fsName={mountArgs.name}
                            t={t}
                            getAuthHeaders={getAuthHeaders}
                            onJobEnd={onJobEnd}
                        />
                    )}
                </div>
            );
        }
