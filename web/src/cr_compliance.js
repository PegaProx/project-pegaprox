        // ═══════════════════════════════════════════════════════════
        // Corporate Layout - Redesigned: the compliance dashboard - LW Oct 2026
        // ComplianceDashboardTab keeps the reads, the profiles, the framework mapping and the
        // report; this draws what came back. A control without a result is "not checked": it
        // is never added to the passed ones and no score or rate divides by it. There is no
        // server time for a check, so "last check" is when this browser got the answers.
        // ═══════════════════════════════════════════════════════════

        const CR_CMP_TONE = { failed: 'error', compensated: 'info', partly: 'warning', unchecked: 'neutral', passed: 'success' };
        const CR_CMP_ORDER = ['failed', 'compensated', 'partly', 'unchecked', 'passed'];

        // a few classic titles and notes carry a long dash; the redesign shows a hyphen
        const crDash = (s) => String(s == null ? '' : s).replace(/\s*\u2014\s*/g, ' - ');

        function crScoreTone(s) {
            return s == null ? null : s >= 90 ? 'success' : s >= 70 ? 'warning' : 'error';
        }

        // the control results of one cluster, one row per control and the sums over the nodes.
        // LW Nov 2026 - no evidence column: the page asks without verbose (one SSH audit per node is
        // enough), so the server sends a verdict per control and nothing else. The Hardening page
        // shows the evidence of a node
        // LW Dec 2026 - markOf says passed, failed, compensated or null (not checked): a failed check
        // under a compensating control that holds is compensated, checked but never passed (#728)
        function crComplianceRows(perNode, markOf, titles, frameworks) {
            const nodes = Object.entries(perNode || {}).filter(([k]) => k !== '_cluster');
            const answered = nodes.filter(([, i]) => i && i.controls);
            const rows = {};
            const nodeComp = {};
            let passed = 0, compensated = 0, checked = 0, notChecked = 0;
            answered.forEach(([node, info]) => {
                Object.entries(info.controls).forEach(([id, raw]) => {
                    const m = markOf(id, raw);
                    const r = rows[id] || (rows[id] = { id, title: crDash(titles[id] || id), passed: [], failed: [], compensated: [], unchecked: [] });
                    if (m === null) { r.unchecked.push(node); notChecked++; return; }
                    checked++;
                    if (m === 'passed') { r.passed.push(node); passed++; }
                    else if (m === 'compensated') { r.compensated.push(node); compensated++; nodeComp[node] = (nodeComp[node] || 0) + 1; }
                    else r.failed.push(node);
                });
            });
            const list = Object.values(rows).map(r => ({
                ...r,
                state: r.failed.length ? 'failed' : r.compensated.length ? 'compensated'
                    : !r.passed.length ? 'unchecked' : r.unchecked.length ? 'partly' : 'passed',
                fws: frameworks.filter(fw => fw.controls.includes(r.id)).map(fw => fw.id),
            }));
            return { nodes, answered, list, passed, compensated, failed: checked - passed - compensated, checked, notChecked, nodeComp };
        }

        // passed, compensated, failed and not checked as one bar; the parts are the counts, nothing scaled
        function CrCmpBar({ passed, compensated = 0, failed, notChecked, label }) {
            const all = passed + compensated + failed + notChecked;
            const w = (n) => (all ? `${(n * 100 / all).toFixed(2)}%` : '0%');
            return (
                <span className="cr-cmp-bar" role="img" aria-label={label}>
                    <span className="cr-cmp-bar-pass" style={{ width: w(passed) }} />
                    {compensated > 0 && <span className="cr-cmp-bar-comp" style={{ width: w(compensated) }} />}
                    <span className="cr-cmp-bar-fail" style={{ width: w(failed) }} />
                    <span className="cr-cmp-bar-none" style={{ width: w(notChecked) }} />
                </span>
            );
        }

        function CrFrameworkCard({ fw, s, custom, canReport, onReport, onShow, t }) {
            const tone = s.total ? crScoreTone(s.score) : null;
            const comp = s.compensated || 0;
            const failed = s.total - s.passed - comp;
            const label = comp
                ? crFill(t('crCmpBarLabelComp'), { passed: s.passed, compensated: comp, failed, notChecked: s.notChecked })
                : crFill(t('crCmpBarLabel'), { passed: s.passed, failed, notChecked: s.notChecked });
            return (
                <div className={`cr-fw${custom ? ' cr-fw-custom' : ''}`} data-cr-fw={custom ? 'custom' : fw.id}
                    {...(custom ? { 'data-hp-score': '' } : {})}>
                    <div className="cr-fw-head">
                        <span className="cr-fw-name" title={fw.description || fw.name}>
                            {custom ? <><span className="cr-muted">{t('hpCustomProfile')}:</span> {fw.name}</> : fw.name}
                        </span>
                        {fw.informational && <CrBadge tone="info" dot={false} title={crDash(fw.note)}>{t('crCmpIndicator')}</CrBadge>}
                        {fw.region && <span className="cr-fw-region">{fw.region}</span>}
                    </div>
                    <div className="cr-fw-main">
                        <span className={`cr-fw-score${tone ? ' cr-tone-text cr-tone-' + tone : ''}`} data-cr-fw-score={s.score == null ? '' : s.score}>
                            {s.score == null ? '-' : `${s.score}%`}
                        </span>
                        <span className="cr-fw-of">
                            {s.total ? crFill(t('crCmpPassedOf'), { passed: s.passed, total: s.total }) : t('crCmpNoChecked')}
                        </span>
                    </div>
                    <CrCmpBar passed={s.passed} compensated={comp} failed={failed} notChecked={s.notChecked} label={label} />
                    <div className="cr-fw-counts">
                        <span className="cr-cmp-n cr-cmp-n-pass">{crFill(t('crCmpPassedN'), { n: s.passed })}</span>
                        {comp > 0 && (
                            <span className="cr-cmp-n cr-cmp-n-comp" title={t('crCmpCompHint')} data-cr-fw-compensated={comp}>
                                {crFill(t('crCmpCompensatedN'), { n: comp })}
                            </span>
                        )}
                        <span className={`cr-cmp-n${failed ? ' cr-cmp-n-fail' : ''}`}>{crFill(t('crCmpFailedN'), { n: failed })}</span>
                        <span className={`cr-cmp-n${s.notChecked ? ' cr-cmp-n-none' : ''}`} title={t('hardenNotCheckedHint')} data-cr-fw-notchecked={s.notChecked}>
                            {crFill(t('crCmpNotCheckedN'), { n: s.notChecked })}
                        </span>
                    </div>
                    {comp > 0 && s.withComp != null && (
                        <p className="cr-fw-withcomp" title={t('crCmpCompHint')} data-cr-fw-withcomp={s.withComp}>{crFill(t('crCmpWithComp'), { pct: s.withComp })}</p>
                    )}
                    {fw.note && <p className="cr-fw-note" title={crDash(fw.note)}>{crDash(fw.note)}</p>}
                    <div className="cr-fw-actions">
                        <button type="button" className="cr-btn cr-btn-ghost" onClick={onShow} data-cr-fw-show="">
                            <span className="cr-ico" aria-hidden="true"><Icons.List /></span>{t('crCmpShowControls')}
                        </button>
                        {onReport && (
                            <button type="button" className="cr-btn" onClick={onReport} disabled={!canReport} data-cr-fw-report=""
                                title={fw.informational ? crDash(fw.note) : undefined}>
                                <span className="cr-ico" aria-hidden="true"><Icons.Download /></span>{t('crCmpReport')}
                            </button>
                        )}
                    </div>
                </div>
            );
        }

        // --- compensating controls (#728) - LW Dec 2026 ----------------------------------------------
        // A failed control the organisation covers in another way, marked per cluster with a
        // justification. The server keeps every version and says whether a mark holds today; this
        // only draws it. Evidence that is one http(s) address is a link, anything else stays text.
        const CR_CMP_URL = /^https?:\/\/[^\s<>"']+$/i;
        const crCmpAt = (at) => (at ? crFmtDate(at, { second: undefined }) : '');

        function CrCmpEvidence({ text }) {
            if (!text) return <span className="cr-muted">-</span>;
            return CR_CMP_URL.test(text)
                ? <a href={text} target="_blank" rel="noopener noreferrer" className="cr-cmp-link" title={text}>{text}</a>
                : <span className="cr-cmp-clamp" title={text}>{text}</span>;
        }

        // holds, expired (the control counts as failed again) or withdrawn
        function CrCmpCompBadge({ c, t }) {
            if (!c) return null;
            if (c.state === 'compensated' && c.active === true) return <CrBadge tone="info">{t('crCmpCompensated')}</CrBadge>;
            if (c.state === 'compensated') {
                return <CrBadge tone="warning" title={crFill(t('crCmpCompExpiredOn'), { date: c.review_by || '-' })}>{t('crCmpCompExpired')}</CrBadge>;
            }
            return <CrBadge tone="neutral">{c.state === 'withdrawn' ? t('crCmpCompWithdrawn') : c.state}</CrBadge>;
        }

        const crCmpFormOf = (c) => {
            const holds = !!c && c.state === 'compensated';
            return { justification: holds ? c.justification || '' : '', evidence: holds ? c.evidence || '' : '',
                     review_by: holds ? c.review_by || '' : '' };
        };

        // marks the control, changes the mark or withdraws it; for a reader the mark and its history.
        // base is the version the form was filled from, taken when the dialog opens and kept: a list
        // read that lands meanwhile changes c, never what the save is made on, so a mark stored by
        // someone else in between is refused (409) instead of overwritten. Load the newer version
        // fills the form and base from the newest stored version together
        function CrCmpCompDialog({ control, title, c, canManage, today, onClose, compSend, compHistory, onReload, addToast, t }) {
            const [base, setBase] = useState(() => c || null);
            const holds = !!base && base.state === 'compensated';
            // what the dialog shows as the mark: for a reader the newest read, there is nothing to save
            const shown = canManage ? base : c;
            const [form, setForm] = useState(() => crCmpFormOf(c));
            const [busy, setBusy] = useState(false);
            const [error, setError] = useState('');
            const [conflict, setConflict] = useState(false);
            const [withdrawing, setWithdrawing] = useState(false);
            const [reason, setReason] = useState('');
            const [hist, setHist] = useState({ loading: true });
            const histRun = useRef(0);
            const loadHistory = () => {
                const run = ++histRun.current;
                setHist({ loading: true });
                return compHistory(control).then(h => { if (histRun.current === run) setHist(h); return h; });
            };
            useEffect(() => {
                loadHistory();
                return () => { histRun.current += 1; };
            }, [control]);  // eslint-disable-line react-hooks/exhaustive-deps
            const version = base ? base.version : 0;
            const newer = conflict || (!!c && c.version > version);
            const reload = async () => {
                setBusy(true);
                const h = await loadHistory();
                setBusy(false);
                if (onReload) onReload();
                if (!h || !h.ok) { setError((h && h.error) || ''); return; }
                const top = h.versions[0] || null;
                setBase(top);
                setForm(crCmpFormOf(top));
                setWithdrawing(false);
                setConflict(false);
                setError('');
            };
            const send = async (method, body, done) => {
                setBusy(true);
                setError('');
                const r = await compSend(control, method, { ...body, version });
                setBusy(false);
                if (!r.ok) {
                    setError(r.error || '');
                    if (r.status === 409) setConflict(true);
                    return;
                }
                addToast(done(r.data), 'success');
                onClose();
            };
            const save = () => send('PUT', form, d => ((d.changed || []).length ? t('crCmpCompSaved') : t('crCmpCompUnchanged')));
            const withdraw = () => send('DELETE', { reason }, () => t('crCmpCompWithdrawnToast'));
            const set = (k) => (e) => setForm(f => ({ ...f, [k]: e.target.value }));
            const footer = !canManage ? <CrButton onClick={onClose}>{t('close')}</CrButton>
                : withdrawing ? (
                    <>
                        <CrButton onClick={() => { setWithdrawing(false); setError(''); }} disabled={busy}>{t('back')}</CrButton>
                        <CrButton variant="danger" onClick={withdraw} disabled={busy || newer} data-cr-cmp-comp-withdraw-confirm="">{t('crCmpCompWithdraw')}</CrButton>
                    </>
                ) : (
                    <>
                        <CrButton onClick={onClose} disabled={busy}>{t('cancel')}</CrButton>
                        {holds && <CrButton variant="danger" onClick={() => { setWithdrawing(true); setError(''); }} disabled={busy} data-cr-cmp-comp-withdraw="">{t('crCmpCompWithdraw')}</CrButton>}
                        <CrButton variant="primary" onClick={save} disabled={busy || newer || !form.justification.trim()} data-cr-cmp-comp-save="">
                            {busy ? t('crNcSaving') : t('save')}
                        </CrButton>
                    </>
                );
            return (
                <CrUpdDialog id="cmp-comp" title={title} sub={<span className="cr-mono">{control}</span>} busy={busy} onCancel={onClose} wide footer={footer}>
                    <div className="cr-cmp-comp" data-cr-cmp-comp-dialog={control}>
                        <p className="cr-cmp-comp-note">{t('crCmpCompNote')}</p>
                        {shown && (
                            <p className="cr-cmp-comp-now" data-cr-cmp-comp-now={shown.version}>
                                <CrCmpCompBadge c={shown} t={t} />
                                <span className="cr-muted">{crFill(t('crCmpCompVersionBy'), { n: shown.version, who: shown.by || '-', when: crCmpAt(shown.at) })}</span>
                            </p>
                        )}
                        {error && (
                            <div className="cr-callout cr-callout-error" role="alert" data-cr-cmp-comp-error="">
                                <Icons.AlertTriangle className="w-4 h-4" />
                                <div>{error}</div>
                            </div>
                        )}
                        {canManage && newer && (
                            <div className="cr-callout cr-callout-warning" role="status" data-cr-cmp-comp-stale="">
                                <Icons.AlertTriangle className="w-4 h-4" />
                                <div>
                                    <p>{t('crCmpCompStale')}</p>
                                    <button type="button" className="cr-btn" onClick={reload} disabled={busy} data-cr-cmp-comp-reload="">
                                        <span className="cr-ico" aria-hidden="true"><Icons.RefreshCw /></span>{t('crCmpCompReload')}
                                    </button>
                                </div>
                            </div>
                        )}
                        {canManage && !withdrawing && (
                            <div className="cr-nc-form">
                                <CrNcField id="cmp-comp-just" label={t('crCmpCompJustification')} wide
                                    hint={`${t('crCmpCompJustificationHint')} ${form.justification.length} / 2000`}>
                                    <textarea id="cr-nc-cmp-comp-just" className="cr-input cr-rt-textarea" rows={4} maxLength={2000}
                                        value={form.justification} onChange={set('justification')} data-cr-cmp-field="justification" />
                                </CrNcField>
                                <CrNcField id="cmp-comp-evid" label={t('crCmpEvidence')} wide hint={t('crCmpCompEvidenceHint')}>
                                    <input id="cr-nc-cmp-comp-evid" className="cr-input" maxLength={2000} value={form.evidence}
                                        onChange={set('evidence')} data-cr-cmp-field="evidence" />
                                </CrNcField>
                                <CrNcField id="cmp-comp-review" label={t('crCmpCompReviewBy')} hint={t('crCmpCompReviewHint')}>
                                    <input id="cr-nc-cmp-comp-review" type="date" className="cr-input" min={today || undefined}
                                        value={form.review_by} onChange={set('review_by')} data-cr-cmp-field="review_by" />
                                </CrNcField>
                            </div>
                        )}
                        {canManage && withdrawing && (
                            <div className="cr-nc-form">
                                <CrNcField id="cmp-comp-reason" label={t('crCmpCompWithdrawReason')} wide hint={`${reason.length} / 500`}>
                                    <textarea id="cr-nc-cmp-comp-reason" className="cr-input cr-rt-textarea" rows={3} maxLength={500}
                                        value={reason} onChange={e => setReason(e.target.value)} data-cr-cmp-field="reason" />
                                </CrNcField>
                            </div>
                        )}
                        {!canManage && shown && shown.state === 'compensated' && (
                            <CrNcKv id="cmp-comp" rows={[
                                { k: 'justification', label: t('crCmpCompJustification'), value: <span className="cr-cmp-pre">{shown.justification}</span> },
                                { k: 'evidence', label: t('crCmpEvidence'), value: shown.evidence ? <CrCmpEvidence text={shown.evidence} /> : '', missing: '-' },
                                { k: 'review', label: t('crCmpCompReviewBy'), value: shown.review_by, missing: t('crCmpCompNoReview') },
                            ]} />
                        )}
                        <h4 className="cr-nn-sub">{t('crCmpCompHistory')}</h4>
                        {hist.loading ? <p className="cr-muted">{t('loading')}</p>
                            : !hist.ok ? <p className="cr-tone-text cr-tone-error" role="alert" data-cr-cmp-history-error="">{hist.error}</p>
                            : !hist.versions.length ? <p className="cr-muted">{t('crCmpCompHistoryNone')}</p>
                            : (
                                <ol className="cr-cmp-hist" data-cr-cmp-history={hist.versions.length}>
                                    {hist.versions.map(v => (
                                        <li key={v.version} data-cr-cmp-version={v.version} data-cr-cmp-version-state={v.state}>
                                            <div className="cr-cmp-hist-head">
                                                <span className="cr-mono">v{v.version}</span>
                                                <CrBadge tone={v.state === 'compensated' ? 'info' : 'neutral'} dot={false}>
                                                    {v.state === 'compensated' ? t('crCmpCompensated') : v.state === 'withdrawn' ? t('crCmpCompWithdrawn') : v.state}
                                                </CrBadge>
                                                <span className="cr-muted">{crFill(t('rasrConfirmBy'), { who: v.by || '-', when: crCmpAt(v.at) })}</span>
                                                {v.review_by && <span className="cr-muted">{crFill(t('crCmpCompUntil'), { date: v.review_by })}</span>}
                                            </div>
                                            {v.justification && <p className="cr-cmp-pre">{v.justification}</p>}
                                            {v.evidence && <p className="cr-cmp-hist-ev"><CrCmpEvidence text={v.evidence} /></p>}
                                        </li>
                                    ))}
                                </ol>
                            )}
                        {hist.ok && hist.truncated && <p className="cr-muted">{t('crCmpCompHistoryMore')}</p>}
                    </div>
                </CrUpdDialog>
            );
        }

        // every mark of the cluster, those that hold and the expired ones, with who and when
        function CrCmpCompList({ items, titles, canManage, onOpen, t }) {
            const rows = useMemo(() => Object.values(items || {}).filter(c => c && c.state === 'compensated'), [items]);
            const cols = useMemo(() => [
                { key: 'state', label: t('status'), width: 118, sortValue: c => (c.active === true ? 0 : 1),
                  render: c => <span data-cr-cmp-comp-state={c.active === true ? 'active' : 'expired'}><CrCmpCompBadge c={c} t={t} /></span> },
                { key: 'control', label: t('control'), width: 230, sortValue: c => crDash(titles[c.control] || c.control),
                  render: c => <span title={c.control}><span className="cr-strong">{crDash(titles[c.control] || c.control)}</span> <span className="cr-muted cr-mono">{c.control}</span></span> },
                { key: 'justification', label: t('crCmpCompJustification'), flex: true, min: 200, text: c => c.justification,
                  render: c => <span className="cr-cmp-clamp" title={c.justification}>{c.justification}</span> },
                { key: 'evidence', label: t('crCmpEvidence'), width: 200, text: c => c.evidence, render: c => <CrCmpEvidence text={c.evidence} /> },
                { key: 'review', label: t('crCmpCompReviewBy'), width: 112, sortValue: c => c.review_by || '9999-12-31',
                  render: c => (c.review_by ? <span className={`cr-mono${c.active === true ? '' : ' cr-tone-text cr-tone-warning'}`}>{c.review_by}</span>
                      : <span className="cr-muted" title={t('crCmpCompNoReview')}>-</span>) },
                { key: 'by', label: t('crCmpCompMarkedBy'), width: 210, sortValue: c => c.at || '',
                  render: c => crFill(t('rasrConfirmBy'), { who: c.by || '-', when: crCmpAt(c.at) }) },
                { key: 'version', label: t('version'), width: 86, align: 'right', mono: true, sortValue: c => c.version, render: c => c.version },
                { key: 'act', label: '', menuLabel: t('crCmpCompColumn'), width: 96, resizable: false,
                  render: c => (
                      <button type="button" className="cr-btn cr-btn-ghost cr-btn-xs" data-cr-cmp-comp-open={c.control}
                          onClick={e => { e.stopPropagation(); onOpen(c.control); }}>{canManage ? t('edit') : t('details')}</button>
                  ) },
            ], [t, titles, canManage]);  // eslint-disable-line react-hooks/exhaustive-deps
            return (
                <CrTable id="cmp-comps" columns={cols} rows={rows} rowKey={c => c.control} ariaLabel={t('crCmpCompList')} maxHeight={360}
                    initialSort={{ key: 'state', dir: 'asc' }} emptyText={t('crCmpCompListEmpty')}
                    toolbar={<span className="cr-table-title">{t('crCmpCompList')}</span>} />
            );
        }

        function CrCompliance({ t, selectedCluster, profile, setProfile, customProfiles, customSel, perNode, loading, checkedAt,
                                frameworks, frameworkScore, verdictOf, sshReason, titles, overallScore, onRefresh, onReport,
                                auditCounts, progress, markOf, comps, overallWithComp, compSend, compHistory, onCompRetry, addToast }) {
            const [show, setShow] = useState('all');
            const [fwPick, setFwPick] = useState('');
            // LW Dec 2026 - an Incus cluster (#542, phase 4b): its members are checked against their own control set
            // (incus-debian-cis) whatever profile is picked; the profiles, the compensating controls and the framework
            // catalogue are Proxmox VE's
            const incus = clusterKind(selectedCluster) === 'incus';
            const named = useMemo(() => {
                if (!incus) return titles;
                const out = { ...titles };
                Object.values(perNode || {}).forEach(i => Object.keys((i && i.controls) || {}).forEach(id => {
                    out[id] = crTOr(t, `incusCis_${id}`, titles[id] || id);
                }));
                return out;
            }, [incus, perNode, t]);  // eslint-disable-line react-hooks/exhaustive-deps
            // LW Dec 2026 - the control whose compensation dialog is open (#728), of the cluster it was
            // opened on: another cluster picked meanwhile closes it, its form belongs to the first one
            const [dlg, setDlg] = useState(null);
            const dlgCid = selectedCluster ? selectedCluster.id : '';
            // read when clicked: the tables keep their columns, and this with them, across a pick
            const dlgCidNow = useRef(dlgCid);
            dlgCidNow.current = dlgCid;
            const openDlg = (control) => setDlg({ cid: dlgCidNow.current, control });
            useEffect(() => { setDlg(null); }, [dlgCid]);
            const tableRef = useRef(null);
            const compOk = !!comps && comps.status === 'ok';
            const items = compOk ? comps.items : {};
            // a cluster of another site of the federation: the relay carries the reads of its marks but
            // not the writes, so they are made at that site, whatever its account may do there
            const canManage = compOk && comps.canManage === true && !(selectedCluster && selectedCluster.fed);
            const data = useMemo(() => crComplianceRows(perNode, markOf, named, frameworks),
                // the framework list is a fixed table rebuilt on every render; the titles change
                // only with the language, and t changes with it; the marks with what came back
                [perNode, profile, t, comps, incus ? named : null]);
            const clusterErr = perNode && perNode._cluster;
            const fwById = useMemo(() => {
                const m = {};
                frameworks.forEach(fw => { m[fw.id] = fw; });
                return m;
            }, [profile]);
            const coverage = data.checked + data.notChecked ? Math.round(data.checked * 100 / (data.checked + data.notChecked)) : null;
            const unavailable = data.nodes.length - data.answered.length;
            const scoreTone = crScoreTone(overallScore);

            const pick = (id) => {
                setFwPick(id);
                setShow('all');
                const el = tableRef.current;
                if (el) {
                    el.scrollIntoView({ block: 'start' });
                    const sel = el.querySelector('[data-cr-cmp-fw]');
                    if (sel) sel.focus({ preventScroll: true });
                }
            };
            const scope = fwPick === 'custom' && customSel ? customSel.controls : fwPick && fwById[fwPick] ? fwById[fwPick].controls : null;
            const filter = useMemo(() => {
                const inScope = scope ? new Set(scope) : null;
                return (r) => (!inScope || inScope.has(r.id)) && (show === 'all' || (show === 'failed' && r.state === 'failed')
                    || (show === 'compensated' && r.state === 'compensated')
                    || (show === 'unchecked' && (r.state === 'unchecked' || r.state === 'partly')) || (show === 'passed' && r.state === 'passed'));
            }, [scope, show]);
            const counts = useMemo(() => {
                const inScope = scope ? new Set(scope) : null;
                const c = { all: 0, failed: 0, compensated: 0, unchecked: 0, passed: 0 };
                data.list.forEach(r => {
                    if (inScope && !inScope.has(r.id)) return;
                    c.all++;
                    if (r.state === 'failed') c.failed++;
                    else if (r.state === 'compensated') c.compensated++;
                    else if (r.state === 'passed') c.passed++;
                    else c.unchecked++;
                });
                return c;
            }, [data, scope]);
            useEffect(() => {
                if (show === 'compensated' && !counts.compensated) setShow('all');
            }, [show, counts.compensated]);
            const stateLabel = (s) => ({ failed: t('failed'), compensated: t('crCmpCompensated'), passed: t('passed'),
                                         unchecked: t('crCmpNotChecked'), partly: t('crCmpPartly') })[s];
            const nodeList = (a) => (a.length > 4 ? `${a.slice(0, 4).join(', ')} +${a.length - 4}` : a.join(', '));

            const controlCols = useMemo(() => [
                { key: 'dot', label: '', menuLabel: t('status'), width: 30, resizable: false, sortValue: r => CR_CMP_ORDER.indexOf(r.state),
                  render: r => <span className={`cr-dot cr-dot-${CR_CMP_TONE[r.state] === 'neutral' ? 'none' : CR_CMP_TONE[r.state]}`} aria-hidden="true" /> },
                { key: 'title', label: t('control'), flex: true, min: 200, sortValue: r => r.title,
                  render: r => <span className="cr-strong" title={r.title}>{r.title}</span> },
                { key: 'id', label: 'ID', width: 170, mono: true, sortValue: r => r.id, render: r => <span title={r.id}>{r.id}</span> },
                { key: 'state', label: t('status'), width: 150, sortValue: r => CR_CMP_ORDER.indexOf(r.state),
                  render: r => <span data-cr-cmp-state={r.state}><CrBadge tone={CR_CMP_TONE[r.state]}>{stateLabel(r.state)}</CrBadge></span> },
                // LW Dec 2026 - next to the state: the mark of the control on this cluster, and the way to set
                // one where it failed. The state says Compensated already; the badge here is for what it does
                // not say: an expired mark, or one on a control that failed nowhere this time (#728)
                { key: 'comp', label: t('crCmpCompColumn'), width: 168,
                  sortValue: r => { const c = items[r.id]; return c && c.state === 'compensated' ? (c.active === true ? 2 : 1) : 0; },
                  render: r => {
                      const c = items[r.id];
                      const marked = !!c && c.state === 'compensated';
                      const offer = compOk && (c ? true : canManage && r.failed.length > 0);
                      const badge = marked && (c.active !== true || r.state !== 'compensated');
                      return (
                          <span className="cr-cmp-compcell" data-cr-cmp-comp={marked ? (c.active === true ? 'active' : 'expired') : ''}
                              title={marked && c.review_by ? crFill(t('crCmpCompUntil'), { date: c.review_by }) : undefined}>
                              {badge && <CrCmpCompBadge c={c} t={t} />}
                              {offer && (
                                  <button type="button" className="cr-btn cr-btn-ghost cr-btn-xs" data-cr-cmp-comp-mark={r.id}
                                      onClick={e => { e.stopPropagation(); openDlg(r.id); }}>
                                      {!canManage ? t('details') : marked ? t('edit') : t('crCmpCompMark')}
                                  </button>
                              )}
                          </span>
                      );
                  } },
                { key: 'passed', label: t('passed'), width: 76, align: 'right', mono: true, sortValue: r => r.passed.length, render: r => r.passed.length },
                { key: 'failed', label: t('failed'), width: 76, align: 'right', mono: true, sortValue: r => r.failed.length,
                  render: r => (r.failed.length ? <span className="cr-tone-text cr-tone-error">{r.failed.length}</span> : 0) },
                { key: 'unchecked', label: t('crCmpNotChecked'), width: 118, align: 'right', mono: true, sortValue: r => r.unchecked.length,
                  title: t('hardenNotCheckedHint'), render: r => r.unchecked.length },
                { key: 'reason', label: t('crCmpReason'), width: 240, sortValue: r => r.failed.join(',') || r.compensated.join(',') || r.unchecked.join(','),
                  render: r => {
                      const text = r.failed.length ? crFill(t('crCmpFailedOn'), { nodes: nodeList(r.failed) })
                          : r.compensated.length ? crFill(t('crCmpCompOn'), { nodes: nodeList(r.compensated) })
                          : r.unchecked.length ? crFill(t('crCmpNoResultFrom'), { nodes: nodeList(r.unchecked) }) : '';
                      return <span title={[...r.failed, ...r.compensated, ...r.unchecked].join(', ')}>{text}</span>;
                  } },
                { key: 'fws', label: t('crCmpFrameworks'), width: 150, sortValue: r => r.fws.length,
                  render: r => <span title={r.fws.map(id => fwById[id] && fwById[id].name).join('\n')}>{r.fws.length ? r.fws.map(id => id.toUpperCase()).join(', ') : '-'}</span> },
            ], [t, fwById, comps]);  // eslint-disable-line react-hooks/exhaustive-deps

            const nodeRows = useMemo(() => data.nodes.map(([name, info]) => ({ name, info, comp: data.nodeComp[name] || 0 })), [data]);
            const anyComp = data.compensated > 0;
            const nodeCols = useMemo(() => [
                { key: 'dot', label: '', menuLabel: t('status'), width: 30, resizable: false, sortValue: x => (x.info.controls ? 1 : 0),
                  render: x => <span className={`cr-dot cr-dot-${x.info.controls ? (crScoreTone(x.info.score) || 'none') : 'warning'}`} aria-hidden="true" /> },
                { key: 'name', label: t('node'), flex: true, min: 140, sortValue: x => x.name, render: x => <span className="cr-strong">{x.name}</span> },
                { key: 'score', label: t('crCmpScore'), width: 90, align: 'right', mono: true, sortValue: x => (x.info.controls ? x.info.score : null),
                  render: x => (x.info.controls && x.info.score != null
                      ? <span className={`cr-tone-text cr-tone-${crScoreTone(x.info.score)}`}>{x.info.score}%</span> : '-') },
                { key: 'passed', label: t('passed'), width: 80, align: 'right', mono: true, sortValue: x => (x.info.controls ? x.info.passed : null),
                  render: x => (x.info.controls ? x.info.passed : '-') },
                { key: 'failed', label: t('failed'), width: 80, align: 'right', mono: true, sortValue: x => (x.info.controls ? x.info.total - x.info.passed - x.comp : null),
                  render: x => (x.info.controls ? x.info.total - x.info.passed - x.comp : '-') },
                // only while anything is compensated, so the columns of a cluster without marks stay as they were
                anyComp ? { key: 'compensated', label: t('crCmpCompensated'), width: 124, align: 'right', mono: true,
                  sortValue: x => (x.info.controls ? x.comp : null), render: x => (x.info.controls ? x.comp : '-') } : null,
                { key: 'unchecked', label: t('crCmpNotChecked'), width: 118, align: 'right', mono: true, sortValue: x => (x.info.controls ? x.info.notChecked : null),
                  render: x => (x.info.controls ? x.info.notChecked : '-') },
                { key: 'state', label: t('status'), width: 300, sortValue: x => (x.info.controls ? '' : 'z'),
                  render: x => (x.info.controls
                      ? <CrBadge tone="success">{t('crCmpAnswered')}</CrBadge>
                      : <span title={crDash(sshReason(x.info)[1])}><CrBadge tone="warning">{t('unavailable')}</CrBadge> <span className="cr-muted">{crDash(sshReason(x.info)[0]) || `HTTP ${x.info.error}`}</span></span>) },
            ].filter(Boolean), [t, anyComp]);  // eslint-disable-line react-hooks/exhaustive-deps

            const profileLabel = incus ? t('incusCisSet') : customSel ? customSel.name : profile === 'vs-nfd' ? 'VS-NfD (BSI Grundschutz)' : profile.toUpperCase();
            const chips = [['all', t('all')], ['failed', t('failed')], counts.compensated ? ['compensated', t('crCmpCompensated')] : null,
                           ['unchecked', t('crCmpNotChecked')], ['passed', t('passed')]].filter(Boolean);
            return (
                <div className="cr-dash cr-cmp" data-cr-compliance="">
                    <CrPageHeader icon={<Icons.Lock />} title={t('complianceDashboard')}
                        sub={selectedCluster ? `${clusterLabel(selectedCluster)} · ${profileLabel}` : null}
                        actions={(
                            <>
                                {incus ? (
                                    <span className="cr-cmp-profile" data-cr-cmp-set="incus-debian-cis">
                                        <span className="cr-muted">{t('crCmpProfile')}</span>
                                        <span className="cr-strong" title={t('incusCisSetHint')}>{t('incusCisSet')}</span>
                                    </span>
                                ) : (
                                <label className="cr-cmp-profile">
                                    <span className="cr-muted">{t('crCmpProfile')}</span>
                                    <select className="cr-select" value={profile} onChange={e => setProfile(e.target.value)} data-cr-cmp-profile="">
                                        <option value="cis-l1">CIS Level 1 (default)</option>
                                        <option value="vs-nfd">VS-NfD (BSI Grundschutz)</option>
                                        <option value="dr">Diffusion Restreinte (ANSSI II 901)</option>
                                        <option value="rgs">RGS (ANSSI-BP-028)</option>
                                        {(customProfiles || []).length > 0 && (
                                            <optgroup label={t('hpCustomProfiles')}>
                                                {customProfiles.map(p => <option key={p.id} value={`custom:${p.id}`}>{p.name}</option>)}
                                            </optgroup>
                                        )}
                                    </select>
                                </label>
                                )}
                                <button type="button" className="cr-btn" onClick={onRefresh} data-cr-cmp-refresh="">
                                    <span className="cr-ico" aria-hidden="true"><Icons.RefreshCw /></span>{t('refresh')}
                                </button>
                                <button type="button" className="cr-btn cr-btn-ghost"
                                    onClick={() => window.dispatchEvent(new CustomEvent('open-settings', { detail: { tab: 'compliance' } }))}>
                                    <span className="cr-ico" aria-hidden="true"><Icons.Settings /></span>{t('openSettingsCompliance')}
                                </button>
                            </>
                        )} />
                    <p className="cr-cmp-hint">{t('complianceDashboardHint')}</p>
                    {!selectedCluster ? (
                        <div className="cr-panel cr-empty" data-cr-empty="">
                            <Icons.Server className="w-6 h-6" />
                            <p>{t('noClusterSelected')}</p>
                        </div>
                    ) : (
                        <>
                            {clusterErr && (
                                <div className="cr-callout cr-callout-warning" role="alert" data-cr-cmp-cluster-error={clusterErr.code || ''}>
                                    <Icons.AlertTriangle className="w-4 h-4" />
                                    <div>
                                        <p className="cr-strong">{clusterErr.code === 'NODES_UNREAD' ? t('cmpNodesUnreadTitle') : t('complianceUnavailable')}</p>
                                        <p>{crDash(sshReason(clusterErr)[0])}</p>
                                        {sshReason(clusterErr)[1] && <p className="cr-muted">{crDash(sshReason(clusterErr)[1])}</p>}
                                        {clusterErr.code === 'NODES_UNREAD' && (
                                            <button type="button" className="cr-btn" onClick={onRefresh} disabled={loading} data-cr-cmp-retry="">
                                                <span className="cr-ico" aria-hidden="true"><Icons.RefreshCw /></span>{t('retry')}
                                            </button>
                                        )}
                                    </div>
                                </div>
                            )}
                            {incus && (
                                <div className="cr-callout cr-callout-info" role="status" data-cr-cmp-incus="check">
                                    <Icons.Info className="w-4 h-4" />
                                    <div><p>{t('incusCmpNote')}</p><p className="cr-muted">{t('incusCmpNoComp')}</p></div>
                                </div>
                            )}
                            {!incus && comps && comps.status === 'error' && (
                                <div className="cr-callout cr-callout-warning" role="status" data-cr-cmp-comp-unread={comps.code || ''}>
                                    <Icons.AlertTriangle className="w-4 h-4" />
                                    <div>
                                        <p className="cr-strong">{t('crCmpCompUnread')}</p>
                                        <p>{t('crCmpCompUnreadHint')}</p>
                                        <button type="button" className="cr-btn" onClick={onCompRetry} data-cr-cmp-comp-retry="">
                                            <span className="cr-ico" aria-hidden="true"><Icons.RefreshCw /></span>{t('retry')}
                                        </button>
                                    </div>
                                </div>
                            )}
                            <section className="cr-stat-row" aria-label={t('crSummary')} data-cr-cmp-summary="">
                                <CrStat id="score" label={t('overallScore')} value={overallScore == null ? '-' : `${overallScore}%`}
                                    tone={scoreTone === 'error' ? 'error' : scoreTone === 'warning' ? 'warning' : null}
                                    sub={overallScore == null ? t('crCmpNothingChecked') : crFill(t('crCmpScoreSub'), { n: data.answered.length })} />
                                <CrStat id="passed" label={t('passed')} value={data.passed}
                                    sub={crFill(t('crCmpOfChecked'), { n: data.checked })} />
                                {/* LW Dec 2026 - apart from passed and failed; the score above counts passed only (#728) */}
                                <CrStat id="compensated" label={t('crCmpCompensated')} value={data.compensated} tone={data.compensated ? 'info' : null}
                                    title={t('crCmpCompHint')}
                                    sub={data.compensated && overallWithComp != null ? crFill(t('crCmpWithCompShort'), { pct: overallWithComp }) : t('crCmpCompNotPassed')} />
                                <CrStat id="failed" label={t('failed')} value={data.failed} tone={data.failed ? 'error' : null}
                                    sub={crFill(t('crCmpOfChecked'), { n: data.checked })} />
                                <CrStat id="unchecked" label={t('crCmpNotChecked')} value={data.notChecked} tone={data.notChecked ? 'warning' : null}
                                    sub={t('crCmpNotCounted')} title={t('hardenNotCheckedHint')} />
                                <CrStat id="coverage" label={t('coverage')} value={coverage == null ? '-' : `${coverage}%`}
                                    sub={crFill(t('crCmpCoverageSub'), { checked: data.checked, total: data.checked + data.notChecked })} />
                                {/* LW Nov 2026 - while the checks run, how many of the nodes are in */}
                                <CrStat id="nodes" label={t('nodes')} value={data.answered.length}
                                    unit={`/ ${loading && progress ? progress.total : data.nodes.length}`}
                                    tone={unavailable ? 'warning' : null}
                                    sub={loading && progress ? crFill(t('cmpReadNofN'), { n: progress.done, total: progress.total })
                                        : unavailable ? crFill(t('crCmpUnavailableN'), { n: unavailable }) : (data.nodes.length ? t('crCmpAllAnswered') : '-')} />
                                <CrStat id="checked" label={t('lastCheck')} value={checkedAt ? crFmtTime(checkedAt) : '-'}
                                    sub={loading ? t('loading') : t('crCmpThisSession')} />
                            </section>

                            {[{ region: 'EU', label: t('regionEU') }, { region: 'US', label: t('regionUS') }].map(group => (
                                <CrPanel key={group.region} title={group.label} className="cr-fw-panel" data-cr-fw-group={group.region}>
                                    <div className="cr-fw-grid">
                                        {group.region === 'EU' && customSel && (
                                            <CrFrameworkCard fw={customSel} s={frameworkScore(customSel)} custom t={t} onShow={() => pick('custom')} />
                                        )}
                                        {frameworks.filter(fw => fw.region === group.region).map(fw => {
                                            const s = frameworkScore(fw);
                                            return (
                                                <CrFrameworkCard key={fw.id} fw={fw} s={s} t={t} onShow={() => pick(fw.id)}
                                                    canReport={s.total > 0 && !!selectedCluster && !fw.informational} onReport={() => onReport(fw)} />
                                            );
                                        })}
                                    </div>
                                </CrPanel>
                            ))}

                            <div ref={tableRef} className="cr-cmp-controls">
                                <CrTable id="cmp-controls" columns={controlCols} rows={data.list} rowKey={r => r.id} filter={filter} searchable
                                    loading={loading} ariaLabel={t('crCmpControls')} maxHeight={480} initialSort={{ key: 'state', dir: 'asc' }}
                                    emptyText={t('noData')}
                                    toolbar={(
                                        <>
                                            <span className="cr-table-title">{t('crCmpControls')}</span>
                                            <select className="cr-select" value={fwPick} onChange={e => setFwPick(e.target.value)}
                                                aria-label={t('crCmpFrameworks')} data-cr-cmp-fw="">
                                                <option value="">{t('crCmpAllControls')}</option>
                                                {customSel && <option value="custom">{customSel.name}</option>}
                                                {frameworks.map(fw => <option key={fw.id} value={fw.id}>{fw.name}</option>)}
                                            </select>
                                            <div className="cr-seg" role="group" aria-label={t('filter')}>
                                                {chips.map(([id, label]) => (
                                                    <button key={id} type="button" className={show === id ? 'active' : ''} aria-pressed={show === id}
                                                        data-cr-cmp-show={id} onClick={() => setShow(id)}>
                                                        {label}<span className="cr-seg-n">{counts[id]}</span>
                                                    </button>
                                                ))}
                                            </div>
                                        </>
                                    )} />
                            </div>
                            <CrTable id="cmp-nodes" columns={nodeCols} rows={nodeRows} rowKey={x => x.name} loading={loading}
                                ariaLabel={t('nodes')} maxHeight={360} initialSort={{ key: 'name', dir: 'asc' }}
                                emptyText={t('noData')} toolbar={<span className="cr-table-title">{t('nodes')}</span>} />
                            {compOk && (
                                <div className="cr-cmp-comps" data-cr-cmp-comps={Object.values(items).filter(c => c && c.state === 'compensated').length}>
                                    <CrCmpCompList items={items} titles={titles} canManage={canManage} onOpen={openDlg} t={t} />
                                </div>
                            )}
                            {dlg && dlg.cid === dlgCid && compOk && (
                                <CrCmpCompDialog key={`${dlg.cid}:${dlg.control}`} control={dlg.control} title={crDash(titles[dlg.control] || dlg.control)}
                                    c={items[dlg.control] || null}
                                    canManage={canManage} today={comps.today} onClose={() => setDlg(null)} onReload={onCompRetry}
                                    compSend={compSend} compHistory={compHistory} addToast={addToast} t={t} />
                            )}
                        </>
                    )}
                    {auditCounts && (
                        <CrPanel title={t('auditActivity')} data-cr-cmp-audit=""
                            actions={<span className="cr-table-sub">{t('lastEntries')}</span>}>
                            <div className="cr-stat-row cr-stat-row-flat">
                                {[['auth', 'Auth/Login'], ['rbac', 'RBAC'], ['vm', 'VM ops'], ['settings', 'Settings'], ['other', 'Other']].map(([k, label]) => (
                                    <CrStat key={k} id={`audit-${k}`} label={label} value={auditCounts[k]} />
                                ))}
                            </div>
                        </CrPanel>
                    )}
                </div>
            );
        }
