        // ═══════════════════════════════════════════════════════════
        // Corporate Redesigned: the migrations of the ESXi page and All migrations - LW Dec 2026
        // The Migrations tab of an ESXi host and the page All migrations (the runs of every host) are one
        // view: a table of the runs, a bulk migration as one row that opens to its guests, filters, and a
        // run in a panel on the right with its switchover, phases, disks, key figures, what it left behind
        // and its log. The dashboard keeps every read, poll and write (crEsxiRunKit in dashboard.js); what
        // a switchover, a cancel or the rest of a bulk run does is asked in a dialog here first.
        // ═══════════════════════════════════════════════════════════

        // the transfer modes by their names (the wizard explains them)
        const CR_ESXI_MODE = { vmkfstools_clone: 'crEsxiModeClone', sshfs_boot: 'crEsxiModeMirror', snapshot_zero: 'crEsxiModeSnapshot',
                               auto: 'crEsxiModeAuto', offline: 'crEsxiModeOffline' };
        const crEsxiMode = (t, mode) => (CR_ESXI_MODE[mode] ? t(CR_ESXI_MODE[mode]) : (mode || ''));
        const CR_ESXI_ITEM_TONE = { wait: 'neutral', starting: 'info', migrating: 'info', done: 'success', failed: 'error',
                                    skipped: 'warning', cancelled: 'neutral', unknown: 'neutral' };
        // the words of a bulk run's guest sit lower case in the old run view; a badge starts upper case
        const crEsxiCap = (s) => (s ? s.charAt(0).toLocaleUpperCase(crLocale()) + s.slice(1) : s);
        const crEsxiMs = (s) => { const v = s ? Date.parse(s) : NaN; return Number.isFinite(v) ? v : 0; };
        const crEsxiPctOf = (m) => { const n = Number(m && m.progress); return Number.isFinite(n) ? Math.max(0, Math.min(100, n)) : null; };

        // a run of the filters: running, done, or a problem (failed, interrupted, done with warnings)
        function crEsxiRunIs(m, kind) {
            if (kind === 'running') return m.status === 'running';
            if (kind === 'done') return m.status === 'completed';
            if (kind === 'problem') return m.status === 'failed' || m.status === 'interrupted' || (m.status === 'completed' && (m.warnings || []).length > 0);
            return true;
        }
        // the bar of a run in the colour of its badge; a run that is copying is blue, not green
        function crEsxiBarTone(m) {
            if (crEsxiHolds(m)) return 'warning';
            if (m.status === 'running') return 'info';
            if (m.status === 'completed') return (m.warnings || []).length ? 'warning' : 'success';
            if (m.status === 'failed') return 'error';
            if (m.status === 'interrupted') return 'warning';
            return 'neutral';
        }

        // --- the rows: a bulk run with its guests, every other run on its own ---------------------------

        function crEsxiGroupTone(t, run, members) {
            const c = run.counts || {};
            if (run.state === 'running') return members.some(crEsxiHolds) ? ['warning', t('crEsxiRunAwaiting')] : ['info', esxiBulkRunLabel(t, 'running')];
            if (run.state === 'done') return (c.failed || c.unknown || c.skipped) ? ['warning', t('crEsxiBulkDoneSome')] : ['success', esxiBulkRunLabel(t, 'done')];
            if (run.state === 'stopped') return ['error', esxiBulkRunLabel(t, 'stopped')];
            return ['neutral', esxiBulkRunLabel(t, run.state) || '-'];
        }
        // how far a bulk run got, its guests together: a guest done counts whole, one that runs as far as it is
        function crEsxiGroupPct(run, byId) {
            const items = run.items || [];
            if (!items.length) return null;
            const sum = items.reduce((s, it) => {
                if (it.state === 'done') return s + 100;
                if (it.state !== 'migrating' && it.state !== 'starting') return s;
                const m = it.migration_id && byId[it.migration_id];
                return s + (crEsxiPctOf(m) != null ? crEsxiPctOf(m) : (Number(it.progress) || 0));
            }, 0);
            return Math.round(sum / items.length);
        }
        function crEsxiGroupIs(g, kind) {
            const run = g._bulk;
            const c = run.counts || {};
            if (kind === 'running') return run.state === 'running';
            if (kind === 'done') return run.state === 'done';
            if (kind === 'problem') return run.state === 'stopped' || !!(c.failed || c.unknown || c.skipped) || g.members.some(m => crEsxiRunIs(m, 'problem'));
            return true;
        }
        // The rows of the list: a bulk run is one row and its guests' runs sit under it, every other run is
        // a row of its own. What holds for its switchover comes first, then what runs, then the newest
        function crEsxiRows(runs, bulks) {
            const byId = {};
            runs.forEach(m => { if (m && m.id) byId[m.id] = m; });
            const grouped = {};
            const groups = (bulks || []).filter(b => b && b.id && Array.isArray(b.items)).map(b => {
                const members = [];
                b.items.forEach(it => {
                    if (!it.migration_id) return;
                    grouped[it.migration_id] = b.id;
                    if (byId[it.migration_id]) members.push(byId[it.migration_id]);
                });
                return { _bulk: b, members, byId, at: (Number(b.created) || 0) * 1000 };
            });
            const rank = (r) => (r._bulk ? (r.members.some(crEsxiHolds) ? 0 : r._bulk.state === 'running' ? 1 : 2)
                : crEsxiHolds(r) ? 0 : r.status === 'running' ? 1 : 2);
            const at = (r) => (r._bulk ? r.at : crEsxiMs(r.started_at));
            const rows = groups.concat(runs.filter(m => m && m.id && !grouped[m.id]));
            rows.sort((a, b) => (rank(a) - rank(b)) || (at(b) - at(a)));
            return { rows, grouped, byBulk: Object.fromEntries(groups.map(g => [g._bulk.id, g])) };
        }

        // --- the view ------------------------------------------------------------------------------------

        // kit: what crEsxiRunKit hands in. all: the page of every host (a Source column and a host filter).
        // pick / picked: the run open in the panel and what is known of it; onGuest / onHost lead away
        function CrEsxiRunsView({ kit, id, all, runs, read, more, onOlder, onReload, pick, picked, pickErr, onPick, onClose, onGuest, onHost, emptyText,
                                  focus, onFocused }) {
            const { t } = useTranslation();
            const [query, setQuery] = useState('');
            const [show, setShow] = useState('all');
            const [host, setHost] = useState('');
            const [open, setOpen] = useState({});
            const [ask, setAsk] = useState(null);
            const list = Array.isArray(runs) ? runs : [];
            const bulkOk = !!(kit.bulkRead && kit.bulkRead.ok);
            const { rows, grouped, byBulk } = useMemo(() => crEsxiRows(list, kit.bulkRuns), [list, kit.bulkRuns]);
            const servers = kit.servers || [];
            const hostName = (vid) => { const s = servers.find(v => v.id === vid); return s ? (s.name || s.host) : (vid || ''); };
            const is = (r, kind) => (r._bulk ? crEsxiGroupIs(r, kind) : crEsxiRunIs(r, kind));
            const onHostRows = all && host ? rows.filter(r => (r._bulk ? r._bulk.vmware_id : r.vmware_id) === host) : rows;
            const counts = ['all', 'running', 'done', 'problem'].reduce((o, k) => ({ ...o, [k]: onHostRows.filter(r => is(r, k)).length }), {});
            const q = query.trim().toLowerCase();
            const words = (r) => (r._bulk
                ? [t('crEsxiBulkRun'), ...(r._bulk.items || []).map(it => it.name || it.vm_id), hostName(r._bulk.vmware_id), (r._bulk.settings || {}).target_node]
                : [r.vm_name, r.vm_id, r.id, kit.clusterName(r.target_cluster), r.target_node, all ? hostName(r.vmware_id) : '']);
            const shown = onHostRows.filter(r => is(r, show)).filter(r => !q || words(r).some(v => String(v || '').toLowerCase().includes(q)));
            const keyOf = (r) => (r._bulk ? `bulk:${r._bulk.id}` : r.id);
            const pickGroup = pick && grouped[pick] ? grouped[pick] : null;
            const expanded = {};
            rows.forEach(r => {
                if (!r._bulk) return;
                const k = r._bulk.id;
                expanded[`bulk:${k}`] = open[k] !== undefined ? open[k] : (r._bulk.state === 'running' || pickGroup === k);
            });
            const toggle = (bid) => setOpen(o => ({ ...o, [bid]: !(o[bid] !== undefined ? o[bid] : expanded[`bulk:${bid}`]) }));
            // a bulk run handed over (just started, or opened from the task center): opened and in sight once its row is
            // there; the filters step aside for it
            const focusId = focus && focus.id;
            const focusRow = !!(focusId && byBulk[focusId]);
            useEffect(() => {
                if (!focusRow) return;
                setOpen(o => ({ ...o, [focusId]: true }));
                setShow('all');
                setQuery('');
                setHost('');
                crEsxiScrollTo(`[data-esxi-group-row="${focusId}"]`);
                if (onFocused) onFocused();
            }, [focus && focus.seq, focusRow]);
            // the run of a guest of a bulk run: in the panel when this list has it, else on its host's page
            const openRun = (mid, vid) => {
                if (list.some(m => m.id === mid) || !all || !onHost) onPick(mid);
                else onHost({ id: mid, vmware_id: vid });
            };
            const go = async () => {
                const a = ask;
                setAsk({ ...a, busy: true, error: null });
                const r = a.kind === 'rest' ? await kit.cancelBulk(a.run.id) : await kit.cutover(a.m.id, a.kind === 'abort' ? 'cancel' : 'confirm');
                if (r && r.ok) setAsk(null);
                else setAsk(cur => (cur ? { ...cur, busy: false, error: (r && r.error) || t('unknown') } : cur));
            };
            const may = kit.mayMigrate;
            // with a run open beside it the list keeps the columns that fit; the host and the switchover are in the panel
            const narrow = !!pick;

            const cols = [
                { key: 'guest', label: t('crEsxiColGuestStarted'), flex: true, min: 170,
                  sortValue: r => (r._bulk ? r.at : crEsxiMs(r.started_at)),
                  render: r => (r._bulk ? (
                      <span className="cr-esxi-cell">
                          <span className="cr-esxi-chev" aria-hidden="true">{expanded[keyOf(r)] ? <Icons.ChevronDown /> : <Icons.ChevronRight />}</span>
                          <span className="cr-ico cr-esxi-grp-ico" aria-hidden="true"><Icons.Layers /></span>
                          <span className="cr-strong">{t('crEsxiBulkRun')}</span>
                          <span className="cr-esxi-sub">{[crFill(t('crEsxiGuestsN'), { n: r._bulk.total || (r._bulk.items || []).length }), crEsxiWhen(r.at ? new Date(r.at).toISOString() : '')].filter(Boolean).join(', ')}</span>
                      </span>
                  ) : (
                      <span className="cr-esxi-cell" title={r.vm_name || r.vm_id}>
                          <span className="cr-strong cr-esxi-cut">{r.vm_name || r.vm_id}</span>
                          <span className="cr-esxi-sub">{crEsxiWhen(r.started_at)}</span>
                      </span>
                  )) },
                all && !narrow && { key: 'source', label: t('source'), width: 120, sortValue: r => hostName(r._bulk ? r._bulk.vmware_id : r.vmware_id),
                  render: r => <span className="cr-esxi-cut" data-esxi-mig-source="">{hostName(r._bulk ? r._bulk.vmware_id : r.vmware_id)}</span> },
                { key: 'status', label: t('status'), width: narrow ? 176 : 200, sortValue: r => (r._bulk ? r._bulk.state : r.status),
                  render: r => {
                      if (r._bulk) {
                          const [tone, word] = crEsxiGroupTone(t, r._bulk, r.members);
                          const c = r._bulk.counts || {};
                          const title = Object.keys(c).map(s => `${crEsxiCap(esxiBulkStateLabel(t, s))}: ${c[s]}`).join(', ');
                          return <span className="cr-esxi-badge" data-esxi-group-state={r._bulk.state}><CrBadge tone={tone} title={title}>{word}</CrBadge></span>;
                      }
                      // the phase of a run that copies; where an interrupted one stopped is in the Target column
                      const phase = r.status === 'running' && !crEsxiHolds(r);
                      const warnings = r.warnings || [];
                      const kept = r.two_stage && r.two_stage.state === 'kept_sata';
                      return (
                          <span className="cr-esxi-cell">
                              <CrEsxiRunBadge m={r} plain />
                              {warnings.length > 0 && (
                                  // beside an open panel the count alone, the words in its title
                                  <span className="cr-badge cr-badge-warning cr-badge-plain cr-esxi-warncount" data-v2p-warnings=""
                                      title={`${t('migrationWarnings')}: ${warnings.length}\n${warnings.join('\n')}`} aria-label={`${t('migrationWarnings')}: ${warnings.length}`}>
                                      {narrow ? <><Icons.AlertTriangle className="w-3 h-3" />{warnings.length}</> : `${t('migrationWarnings')}: ${warnings.length}`}
                                  </span>
                              )}
                              {kept && <span className="cr-badge cr-badge-warning cr-badge-plain" title={r.two_stage.why || ''} data-v2p-kept-sata="">{t('v2pBadgeKeptSata')}</span>}
                              {phase && <span className="cr-esxi-sub" data-v2p-phase-chip="">{crEsxiPhase(t, r.phase)}</span>}
                          </span>
                      );
                  } },
                { key: 'progress', label: t('progress'), width: 112, sortValue: r => (r._bulk ? crEsxiGroupPct(r._bulk, r.byId) : crEsxiPctOf(r)),
                  render: r => {
                      const pct = r._bulk ? crEsxiGroupPct(r._bulk, r.byId) : crEsxiPctOf(r);
                      const tone = r._bulk ? (r.members.some(crEsxiHolds) ? 'warning' : r._bulk.state === 'running' ? 'info' : crEsxiGroupTone(t, r._bulk, r.members)[0]) : crEsxiBarTone(r);
                      return <span className="cr-esxi-meter"><CrMeter value={pct} tone={tone} /></span>;
                  } },
                { key: 'target', label: t('target'), flex: true, min: 140,
                  sortValue: r => (r._bulk ? kit.clusterName((r._bulk.settings || {}).target_cluster) : kit.clusterName(r.target_cluster)),
                  render: r => {
                      if (r._bulk) {
                          const s = r._bulk.settings || {};
                          return (
                              <span className="cr-esxi-cell">
                                  <span className="cr-mono cr-esxi-cut">{[kit.clusterName(s.target_cluster), s.target_node].filter(Boolean).join(' / ')}</span>
                                  {r._bulk.width > 1 && <span className="cr-esxi-sub">{crFill(t('crEsxiBulkWidth'), { n: r._bulk.width })}</span>}
                              </span>
                          );
                      }
                      const why = r.status === 'failed' ? (r.error || '') : r.status === 'interrupted' ? crFill(t('crEsxiRunStopped'), { phase: crEsxiPhase(t, r.phase) || '-' }) : '';
                      const where = [kit.clusterName(r.target_cluster), r.target_node].filter(Boolean).join(' / ');
                      return (
                          <span className="cr-esxi-cell" title={why || where} data-v2p-route="">
                              <span className="cr-mono cr-esxi-cut">{where}</span>
                              {why && <span className={`cr-esxi-sub${r.status === 'failed' ? ' cr-esxi-why-bad' : ''}`}>{why}</span>}
                          </span>
                      );
                  } },
                { key: 'downtime', label: t('downtime'), width: 100, align: 'right', sortValue: r => (r._bulk ? null : r.total_downtime_seconds),
                  render: r => (r._bulk || r.total_downtime_seconds == null ? <span className="cr-muted">-</span>
                      : <span data-v2p-downtime="">{v2pDuration(t, r.total_downtime_seconds)}</span>) },
                may && !narrow && shown.some(r => !r._bulk && crEsxiHolds(r)) && { key: 'act', label: '', menuLabel: t('actions'), width: 130, align: 'right', sortable: false, resizable: false, text: () => '',
                  render: r => (!r._bulk && crEsxiHolds(r) ? (
                      <span onClick={e => e.stopPropagation()} onKeyDown={e => e.stopPropagation()}>
                          <button type="button" className="cr-btn cr-btn-xs cr-esxi-switch-btn" onClick={() => setAsk({ kind: 'switch', m: r })} data-esxi-mig-switch={r.id}>
                              <span className="cr-ico" aria-hidden="true"><Icons.Play /></span>{t('crEsxiSwitchShort')}
                          </button>
                      </span>
                  ) : null) },
            ].filter(Boolean);

            const filters = [['all', t('all')], ['running', t('crEsxiShowRunning')], ['done', t('crEsxiShowDone')], ['problem', t('crEsxiShowProblem')]];
            const failed = read && read.error;
            const group = (g) => (
                <CrEsxiGroup run={g._bulk} byId={g.byId} pick={pick} may={may} onOpen={openRun}
                    onRest={() => setAsk({ kind: 'rest', run: g._bulk })} onSwitch={(m) => setAsk({ kind: 'switch', m })} />
            );
            const groupOf = pick && grouped[pick] ? byBulk[grouped[pick]] : null;
            return (
                <div className="cr-esxi-runs" data-esxi-runs={all ? 'all' : 'host'}>
                    {failed && (
                        <CrNcState id="esxi-runs" kind="error" onRetry={onReload} data-esxi-runs-error="">{crFill(t('crEsxiRunsFailed'), { why: read.error })}</CrNcState>
                    )}
                    {kit.bulkRead && kit.bulkRead.error && (
                        <CrNcState id="esxi-bulk" kind="warning" onRetry={kit.readBulk} data-esxi-bulk-error="">{crFill(t('crEsxiBulkNotRead'), { why: kit.bulkRead.error })}</CrNcState>
                    )}
                    <CrTable id={id} columns={cols} rows={shown} rowKey={keyOf} ariaLabel={all ? t('crEsxiAllRuns') : t('crEsxiTabMigrations')}
                        onRowClick={r => (r._bulk ? toggle(r._bulk.id) : onPick(r.id))} selectedKey={pick && !pickGroup ? pick : null}
                        loading={!read && !list.length} error={failed && !list.length ? t('crEsxiRunsNotRead') : null}
                        emptyText={emptyText} expanded={expanded} renderExpanded={group}
                        rowAttrs={r => (r._bulk ? { 'data-esxi-group-row': r._bulk.id, 'aria-expanded': String(!!expanded[keyOf(r)]) }
                            : { 'data-esxi-mig': r.id, 'data-esxi-mig-state': crEsxiHolds(r) ? 'hold' : r.status })}
                        rowClassName={r => [r._bulk ? 'cr-esxi-row-group' : '', (r._bulk ? r.members.some(crEsxiHolds) : crEsxiHolds(r)) ? 'cr-esxi-row-hold' : ''].filter(Boolean).join(' ')}
                        actions={more ? <CrButton variant="ghost" className="cr-btn-xs" onClick={onOlder} data-v2p-older="">{t('v2pHistoryOlder')}</CrButton> : null}
                        toolbar={(
                            <>
                                <div className="cr-search-box">
                                    <Icons.Search className="cr-search-ico" />
                                    <input type="search" className="cr-input" value={query} onChange={e => setQuery(e.target.value)}
                                        placeholder={t('crEsxiFilterRuns')} aria-label={t('crEsxiFilterRuns')} data-esxi-mig-search="" />
                                </div>
                                <div className="cr-seg" role="group" aria-label={t('crEsxiShowLabel')}>
                                    {filters.map(([k, label]) => (
                                        <button key={k} type="button" className={show === k ? 'active' : undefined} aria-pressed={show === k}
                                            onClick={() => setShow(k)} data-esxi-mig-filter={k}>
                                            {label}<span className="cr-seg-n">{counts[k]}</span>
                                        </button>
                                    ))}
                                </div>
                                {all && servers.length > 1 && (
                                    <select className="cr-select cr-esxi-hostpick" value={host} onChange={e => setHost(e.target.value)}
                                        aria-label={t('crEsxiHostPick')} data-esxi-mig-host="">
                                        <option value="">{t('crEsxiAllHosts')}</option>
                                        {servers.map(s => <option key={s.id} value={s.id}>{s.name || s.host}</option>)}
                                    </select>
                                )}
                            </>
                        )} />
                    {list.length > 0 && (
                        <p className="cr-sb-fine cr-esxi-foot"><Icons.Info className="w-3.5 h-3.5" /><span>{t('crEsxiRunsFoot')}</span></p>
                    )}
                    {pick && (
                        <CrEsxiRunPanel kit={kit} id={pick} m={picked} err={pickErr} all={all} hostName={hostName} group={groupOf}
                            onClose={onClose} onAsk={setAsk} onGuest={onGuest} onHost={all ? onHost : null}
                            onGroup={(bid) => { setOpen(o => ({ ...o, [bid]: true })); crEsxiScrollTo(`[data-esxi-group-row="${bid}"]`); }} />
                    )}
                    {ask && <CrEsxiAsk ask={ask} kit={kit} onCancel={() => setAsk(null)} onGo={go} />}
                </div>
            );
        }

        function crEsxiScrollTo(sel) {
            setTimeout(() => {
                const el = document.querySelector(sel);
                if (el && el.scrollIntoView) el.scrollIntoView({ block: 'nearest' });
            }, 0);
        }

        // the guests of a bulk run, under its row: each with its state and where its migration got to,
        // Open for the migration it became, and the rest of the run cancelled from here
        function CrEsxiGroup({ run, byId, pick, may, onOpen, onRest, onSwitch }) {
            const { t } = useTranslation();
            const items = run.items || [];
            const what = (it, m) => {
                if (it.state === 'wait') return t('crEsxiItemWaits');
                if (m && crEsxiHolds(m)) {
                    return [m.proxmox_vmid != null ? crFill(t('crEsxiVmid'), { vmid: m.proxmox_vmid }) : '', crEsxiPctOf(m) != null ? crPct(crEsxiPctOf(m)) : ''].filter(Boolean).join(', ');
                }
                if (it.state === 'migrating' || it.state === 'starting') {
                    const pct = m ? crEsxiPctOf(m) : Number(it.progress);
                    return [crEsxiPhase(t, (m && m.phase) || it.phase), Number.isFinite(pct) ? crPct(pct) : ''].filter(Boolean).join(', ');
                }
                if (it.state === 'done') {
                    const vmid = (m && m.proxmox_vmid) != null ? m.proxmox_vmid : it.proxmox_vmid;
                    return [vmid != null ? crFill(t('crEsxiVmid'), { vmid }) : '',
                        m && m.total_downtime_seconds != null ? `${t('downtime')} ${v2pDuration(t, m.total_downtime_seconds)}` : ''].filter(Boolean).join(', ');
                }
                return it.note || '';
            };
            return (
                <div className="cr-esxi-group" data-esxi-group={run.id}>
                    {items.map(it => {
                        const m = it.migration_id ? byId[it.migration_id] : null;
                        const hold = !!(m && crEsxiHolds(m));
                        const on = !!it.migration_id && it.migration_id === pick;
                        const text = what(it, m);
                        return (
                            <div key={it.vm_id} className={`cr-esxi-group-row${on ? ' cr-esxi-group-on' : ''}${hold ? ' cr-esxi-group-hold' : ''}`}
                                data-esxi-bulk-item={it.vm_id} data-esxi-bulk-state={hold ? 'hold' : it.state}>
                                <span className="cr-esxi-badge">
                                    {hold ? <CrBadge tone="warning">{t('crEsxiRunAwaiting')}</CrBadge>
                                        : <CrBadge tone={CR_ESXI_ITEM_TONE[it.state] || 'neutral'}>{crEsxiCap(esxiBulkStateLabel(t, it.state))}</CrBadge>}
                                </span>
                                <span className="cr-strong cr-esxi-cut">{it.name || it.vm_id}</span>
                                {text && <span className={`cr-esxi-sub${it.state === 'failed' ? ' cr-esxi-why-bad' : ''}`} title={text}>{text}</span>}
                                <span className="cr-esxi-push" />
                                {hold && may && (
                                    <button type="button" className="cr-btn cr-btn-xs cr-esxi-switch-btn" onClick={() => onSwitch(m)} data-esxi-group-switch={m.id}>
                                        <span className="cr-ico" aria-hidden="true"><Icons.Play /></span>{t('crEsxiSwitchShort')}
                                    </button>
                                )}
                                {it.migration_id && (
                                    <button type="button" className="cr-esxi-link" onClick={() => onOpen(it.migration_id, run.vmware_id)} data-esxi-group-open={it.migration_id}>
                                        {t('crEsxiOpen')}
                                    </button>
                                )}
                            </div>
                        );
                    })}
                    {(run.cancelled_by || run.reason || (run.may_cancel && may)) && (
                        <div className="cr-esxi-group-foot">
                            {run.cancelled_by && <span className="cr-muted">{crFill(t('esxiBulkCancelledBy'), { user: run.cancelled_by })}</span>}
                            {run.reason && <span className="cr-esxi-why-bad">{run.reason}</span>}
                            {run.may_cancel && may && (
                                <>
                                    <span className="cr-muted">{t('esxiBulkCancelHint')}</span>
                                    <span className="cr-esxi-push" />
                                    <CrButton variant="danger" className="cr-btn-xs" onClick={onRest} data-esxi-bulk-cancel="">{t('esxiBulkCancelRest')}</CrButton>
                                </>
                            )}
                        </div>
                    )}
                </div>
            );
        }

        // --- the questions -------------------------------------------------------------------------------

        // switch: the switchover of a run that holds for it; abort: its cancel; rest: no further guest of a bulk run
        function CrEsxiAsk({ ask, kit, onCancel, onGo }) {
            const { t } = useTranslation();
            const m = ask.m;
            const name = m ? (m.vm_name || m.vm_id) : '';
            const err = ask.error ? <CrNcState id="esxi-ask" kind="error">{ask.error}</CrNcState> : null;
            if (ask.kind === 'rest') {
                const waiting = (ask.run.counts || {}).wait || 0;
                return (
                    <CrNcConfirm id="esxi-bulk-cancel" title={t('crEsxiRestTitle')} goLabel={t('esxiBulkCancelRest')} busy={ask.busy}
                        busyLabel={t('crEsxiCancelling')} onCancel={onCancel} onConfirm={onGo}>
                        <p>{crFill(t('crEsxiRestText'), { n: waiting })}</p>
                        {err}
                    </CrNcConfirm>
                );
            }
            if (ask.kind === 'abort') {
                return (
                    <CrNcConfirm id="esxi-abort" title={crFill(t('crEsxiAbortTitle'), { name })} goLabel={t('cancelMigration')} busy={ask.busy}
                        busyLabel={t('crEsxiCancelling')} onCancel={onCancel} onConfirm={onGo}>
                        <p>{t('crEsxiAbortText')}</p>
                        {err}
                    </CrNcConfirm>
                );
            }
            const cfg = m.config || {};
            return (
                <CrUpdDialog id="esxi-switch" title={crFill(t('crEsxiSwitchTitle'), { name })} busy={ask.busy} onCancel={onCancel}
                    footer={(
                        <>
                            <CrButton onClick={onCancel} disabled={ask.busy}>{t('cancel')}</CrButton>
                            <CrButton variant="primary" icon={<Icons.Play />} onClick={onGo} disabled={ask.busy} data-esxi-switch-go="">
                                {ask.busy ? t('crEsxiSwitching') : t('crEsxiSwitchNow')}
                            </CrButton>
                        </>
                    )}>
                    <div className="cr-nc-confirm" data-esxi-switch-ask={m.id}>
                        <p>{crFill(t('crEsxiSwitchText'), { node: m.target_node || '-', vm: m.proxmox_vmid != null ? crFill(t('crEsxiVmid'), { vmid: m.proxmox_vmid }) : t('crEsxiTheVm') })}</p>
                        {cfg.remove_source && <CrNcState id="esxi-switch-remove" kind="warning">{t('crEsxiSwitchRemoves')}</CrNcState>}
                        {cfg.start_after === false && <p className="cr-muted">{t('crEsxiSwitchStaysOff')}</p>}
                        {err}
                    </div>
                </CrUpdDialog>
            );
        }

        // --- one run in the panel ------------------------------------------------------------------------

        function CrEsxiRunPanel({ kit, id, m, err, all, hostName, group, onClose, onAsk, onGuest, onHost, onGroup }) {
            const { t } = useTranslation();
            const name = m ? (m.vm_name || m.vm_id) : id;
            const [tone, word] = m ? crEsxiRunTone(t, m) : ['neutral', ''];
            const sub = [crFill(t('crEsxiRunSub'), { id }), all && m ? hostName(m.vmware_id) : '', word].filter(Boolean).join(' · ');
            const vmOk = m && kit.vmOpenable(m);
            const footer = m ? (
                <div className="cr-esxi-sp-foot">
                    {all && onHost && <CrButton variant="ghost" icon={<Icons.Cloud />} onClick={() => onHost(m)} data-esxi-run-host="">{crFill(t('crEsxiOnHost'), { host: hostName(m.vmware_id) })}</CrButton>}
                    {onGuest && m.vm_id && <CrButton variant="ghost" icon={<Icons.Monitor />} onClick={() => onGuest(m)} data-esxi-run-guest="">{t('crEsxiShowGuest')}</CrButton>}
                    {vmOk && (
                        <CrButton variant="ghost" icon={<Icons.ExternalLink />} onClick={() => kit.openVm(m)} data-esxi-run-vm={m.proxmox_vmid}>
                            {crFill(t('crEsxiOpenVm'), { vmid: m.proxmox_vmid })}
                        </CrButton>
                    )}
                </div>
            ) : null;
            let body;
            if (!m && err) body = <CrNcState id="esxi-run" kind="error">{crFill(t('crEsxiRunFailed'), { why: err })}</CrNcState>;
            else if (!m) body = <CrNcState id="esxi-run" kind="loading" />;
            else {
                body = (
                    <>
                        <CrEsxiRunTop kit={kit} m={m} onAsk={onAsk} />
                        <CrPanel title={t('crEsxiPhases')} data-esxi-run-phases="">
                            <CrEsxiPhases m={m} />
                        </CrPanel>
                        <CrEsxiDisks m={m} />
                        <CrEsxiWin m={m} />
                        <CrPanel title={t('crEsxiFacts')} data-esxi-run-facts="">
                            <CrEsxiFacts kit={kit} m={m} host={hostName(m.vmware_id)} group={group} onGroup={onGroup} />
                        </CrPanel>
                        <CrEsxiLog key={m.id} kit={kit} m={m} />
                    </>
                );
            }
            return (
                <CrSidePanel open id="esxi-run" focusKey={id} onClose={onClose} title={name} sub={sub} footer={footer}>
                    <div className="cr-esxi-sp" data-cr-esxi-run={id} data-esxi-run-state={m ? (crEsxiHolds(m) ? 'hold' : m.status) : 'loading'} data-esxi-run-tone={tone}>
                        {body}
                    </div>
                </CrSidePanel>
            );
        }

        // what the run waits for or how it ended, on top: the switchover, the cause of a stop, the VM it left
        function CrEsxiRunTop({ kit, m, onAsk }) {
            const { t } = useTranslation();
            const warnings = m.warnings || [];
            let top = null;
            if (crEsxiHolds(m)) {
                top = (
                    <div className="cr-callout cr-callout-warning" role="status" data-esxi-run-gate="">
                        <Icons.AlertTriangle className="w-4 h-4" />
                        <div className="cr-esxi-callout-text">
                            <p className="cr-strong">{t('crEsxiGateTitle')}</p>
                            <p>{crFill(t('crEsxiGateText'), { node: m.target_node || '-', vm: m.proxmox_vmid != null ? crFill(t('crEsxiVmid'), { vmid: m.proxmox_vmid }) : t('crEsxiTheVm') })}</p>
                            {kit.mayMigrate ? (
                                <div className="cr-esxi-gate-acts">
                                    <CrButton variant="primary" icon={<Icons.Play />} onClick={() => onAsk({ kind: 'switch', m })} data-esxi-run-switch="">{t('crEsxiSwitchNow')}</CrButton>
                                    <CrButton variant="danger" onClick={() => onAsk({ kind: 'abort', m })} data-esxi-run-abort="">{t('cancelMigration')}</CrButton>
                                </div>
                            ) : kit.consolesElsewhere ? (
                                <div className="cr-esxi-gate-acts"><span className="cr-muted">{t('crEsxiGateOnActive')}</span><HaOnActiveLink className="cr-btn cr-btn-xs" iconClass="w-3.5 h-3.5" /></div>
                            ) : null}
                        </div>
                    </div>
                );
            } else if (m.status === 'completed') {
                const where = [kit.clusterName(m.target_cluster), m.target_node].filter(Boolean).join(' / ');
                top = (
                    <div className="cr-callout cr-callout-success" role="status" data-esxi-run-result="completed">
                        <Icons.CheckCircle className="w-4 h-4" />
                        <div className="cr-esxi-callout-text">
                            <p className="cr-strong">{warnings.length ? t('crEsxiRunDoneWarn') : t('crTaskCompleted')}</p>
                            <p>{[m.proxmox_vmid != null ? crFill(t('crEsxiDoneOn'), { vm: crFill(t('crEsxiVmid'), { vmid: m.proxmox_vmid }), where }) : '',
                                m.total_downtime_seconds != null ? `${t('downtime')} ${v2pDuration(t, m.total_downtime_seconds)}` : ''].filter(Boolean).join(', ')}</p>
                        </div>
                    </div>
                );
            } else if (m.status === 'failed') {
                top = (
                    <div className="cr-callout cr-callout-error" role="alert" data-esxi-run-result="failed">
                        <Icons.AlertCircle className="w-4 h-4" />
                        <div className="cr-esxi-callout-text">
                            <p className="cr-strong">{crFill(t('crEsxiFailedIn'), { phase: crEsxiPhase(t, crEsxiLastPhase(m)) || '-' })}</p>
                            {m.error && <p className="cr-esxi-wrap" data-esxi-run-error="">{m.error}</p>}
                        </div>
                    </div>
                );
            } else if (m.status === 'interrupted') {
                top = (
                    <div className="cr-callout cr-callout-warning" role="status" data-esxi-run-result="interrupted">
                        <Icons.AlertTriangle className="w-4 h-4" />
                        <div className="cr-esxi-callout-text">
                            <p className="cr-strong">{crFill(t('crEsxiRunStopped'), { phase: crEsxiPhase(t, m.phase) || '-' })}</p>
                            <p>{t('crEsxiInterruptedText')}</p>
                            {m.error && <p className="cr-esxi-wrap">{m.error}</p>}
                        </div>
                    </div>
                );
            } else if (m.status === 'cancelled') {
                top = (
                    <div className="cr-callout cr-callout-info" role="status" data-esxi-run-result="cancelled">
                        <Icons.Info className="w-4 h-4" />
                        <div className="cr-esxi-callout-text">
                            <p className="cr-strong">{v2pStatusLabel(t, 'cancelled')}</p>
                            {m.error && <p className="cr-esxi-wrap">{m.error}</p>}
                        </div>
                    </div>
                );
            }
            return (
                <>
                    {top}
                    {warnings.length > 0 && (
                        <div className="cr-callout cr-callout-warning cr-esxi-warnings" role="status" data-v2p-warnings="">
                            <Icons.AlertTriangle className="w-4 h-4" />
                            <div className="cr-esxi-callout-text">
                                <p className="cr-strong">{t('migrationWarnings')}</p>
                                {warnings.map((w, i) => <p key={i} className="cr-esxi-wrap">{w}</p>)}
                            </div>
                        </div>
                    )}
                </>
            );
        }

        // the phase a run ended in: its last one before failed or cancelled
        function crEsxiLastPhase(m) {
            const times = m.phase_times || {};
            const ended = Object.keys(times).filter(ph => !['failed', 'cancelled', 'completed'].includes(ph))
                .sort((a, b) => String(times[a].start || '').localeCompare(String(times[b].start || '')));
            return ended.length ? ended[ended.length - 1] : m.phase;
        }

        // The phases of the run top down, each with how long it took. The hold for the switchover is one of
        // them where the run held; a phase the mode does not have is skipped, and where it stopped is marked
        function CrEsxiPhases({ m }) {
            const { t } = useTranslation();
            const times = m.phase_times || {};
            const steps = v2pPhaseSteps(m);
            const tone = (st) => (st.state !== 'stopped' ? st.state : m.status === 'interrupted' ? 'stopped-warn' : m.status === 'cancelled' ? 'stopped-off' : 'stopped');
            return (
                <ol className="cr-esxi-phases" aria-label={t('crEsxiPhases')}>
                    {steps.map(st => {
                        const label = crEsxiPhase(t, st.phase);
                        const since = (st.state === 'current' || st.state === 'hold') && times[st.phase] ? crFmtClock(times[st.phase].start) : '';
                        const right = st.state === 'skipped' ? t('v2pSkipped') : st.duration ? v2pDuration(t, st.duration) : since ? crFill(t('crEsxiSince'), { time: since }) : '';
                        const title = `${label}${st.state === 'skipped' ? `: ${t('v2pSkipped')}` : st.duration ? ` (${v2pDuration(t, st.duration)})` : ''}`;
                        return (
                            <li key={st.phase} data-v2p-step={st.phase} data-v2p-step-state={st.state} data-tone={tone(st)} title={title}>
                                <span className="cr-esxi-ph-dot" aria-hidden="true" />
                                <span className="cr-esxi-ph-name">{label}</span>
                                {right && <span className="cr-esxi-ph-t">{right}</span>}
                            </li>
                        );
                    })}
                </ol>
            );
        }

        // the copy of each disk; a run that has not copied yet says so while it runs
        function CrEsxiDisks({ m }) {
            const { t } = useTranslation();
            const disks = Object.entries(m.disk_progress || {}).filter(([, d]) => d && typeof d === 'object');
            if (!disks.length && m.status !== 'running') return null;
            return (
                <CrPanel title={t('crEsxiDisks')} data-esxi-run-disks={disks.length}>
                    {!disks.length ? <p className="cr-vc-hint">{t('crEsxiDisksNone')}</p> : (
                        <div className="cr-esxi-disks">
                            {disks.map(([k, d]) => {
                                const pct = Number(d.pct);
                                return (
                                    <div key={k} className="cr-esxi-disk" data-esxi-run-disk={k}>
                                        <span className="cr-esxi-cut" title={k}>{k}</span>
                                        <span className="cr-esxi-disk-bar" aria-hidden="true">
                                            <span style={{ width: `${Number.isFinite(pct) ? Math.max(0, Math.min(100, pct)) : 0}%` }} className={pct >= 100 ? 'cr-esxi-disk-done' : undefined} />
                                        </span>
                                        <span className="cr-esxi-disk-n">{`${crBytes(Number(d.copied) || 0)} / ${crBytes(Number(d.total) || 0)}`}</span>
                                    </div>
                                );
                            })}
                        </div>
                    )}
                </CrPanel>
            );
        }

        // what the Windows preparation and the two-stage boot did (the lines of v2pWinOutcome)
        function CrEsxiWin({ m }) {
            const { t } = useTranslation();
            const lines = v2pWinOutcome(m, t);
            if (!lines.length) return null;
            return (
                <CrPanel title={t('v2pWinTitle')} data-v2p-win-result="">
                    <div className="cr-esxi-lines cr-esxi-win">
                        {lines.map(l => (
                            <p key={l.k} {...{ [l.hook]: true }} className={l.bad ? 'cr-tone-text cr-tone-warning' : l.good ? 'cr-tone-text cr-tone-success' : undefined}>
                                {l.label}: {l.disk ? <><span className="cr-mono">{l.disk}</span> ({l.value})</> : l.value}
                            </p>
                        ))}
                    </div>
                </CrPanel>
            );
        }

        function CrEsxiFacts({ kit, m, host, group, onGroup }) {
            const { t } = useTranslation();
            const cfg = m.config || {};
            const target = [kit.clusterName(m.target_cluster), m.target_node, m.target_storage].filter(Boolean).join(' / ');
            const after = crEsxiCap([cfg.start_after === false ? t('crEsxiFactStaysOff') : cfg.start_after ? t('crEsxiFactStarts') : '',
                cfg.remove_source ? t('crEsxiFactRemoves') : ''].filter(Boolean).join(', '));
            return (
                <CrNcKv id="esxi-run-facts" label={t('crEsxiFacts')} rows={[
                    { k: 'source', label: t('source'), value: [host, `${m.vm_name || ''}${m.vm_id ? ` (${m.vm_id})` : ''}`.trim()].filter(Boolean).join(', ') },
                    { k: 'target', label: t('target'), value: target ? (
                        <span><span className="cr-mono">{target}</span>{m.proxmox_vmid != null ? `, ${crFill(t('crEsxiVmid'), { vmid: m.proxmox_vmid })}` : ''}</span>
                    ) : '' },
                    cfg.transfer_mode && { k: 'mode', label: t('crEsxiFactMode'), value: crEsxiMode(t, cfg.transfer_mode) },
                    { k: 'switch', label: t('crEsxiFactSwitch'), value: m.wait_for_confirmation ? t('crEsxiFactOnConfirm') : t('crEsxiFactAuto') },
                    after && { k: 'after', label: t('crEsxiFactAfter'), value: after },
                    { k: 'started', label: t('started'), value: m.started_at ? crFmtDate(m.started_at) : '' },
                    m.completed_at && { k: 'ended', label: t('crEsxiFactEnded'), value: crFmtDate(m.completed_at) },
                    m.total_downtime_seconds != null && { k: 'downtime', label: t('downtime'), value: v2pDuration(t, m.total_downtime_seconds) },
                    group && { k: 'group', label: t('crEsxiFactPartOf'), value: (
                        <button type="button" className="cr-esxi-link" onClick={() => onGroup(group._bulk.id)} data-esxi-run-group={group._bulk.id}>
                            {crFill(t('crEsxiFactBulk'), { n: group._bulk.total || (group._bulk.items || []).length })}
                        </button>
                    ) },
                    { k: 'id', label: t('crEsxiFactId'), value: m.id, mono: true },
                ]} />
            );
        }

        // --- the log -------------------------------------------------------------------------------------

        // a line of the log: its time apart, the phases, the errors and a gap in their colours
        const crEsxiLogTone = (line) => (/^\.\.\. \d+ lines left out/.test(line) ? 'cut'
            : line.includes('FAIL') || line.includes('ERROR') ? 'bad'
            : line.includes('Phase:') ? 'phase'
            : line.includes('===') ? 'head' : '');
        const CrEsxiLogLines = React.memo(function CrEsxiLogLines({ lines }) {
            return lines.map((line, i) => {
                const s = String(line);
                const at = /^\[(\d\d:\d\d:\d\d)\]\s?/.exec(s);
                const tone = crEsxiLogTone(s);
                return (
                    <div key={i} className={tone ? `cr-esxi-log-${tone}` : undefined}>
                        {at && <span className="cr-esxi-log-t">[{at[1]}]</span>}
                        {at ? ` ${s.slice(at[0].length)}` : s}
                    </div>
                );
            });
        });

        // the whole log, read in pieces by useEsxiMigrationLog (dashboard.js) as Modern reads it: every 3 s
        // while the run goes on, once for one that ended; the last lines of the run stand in until then
        function CrEsxiLog({ kit, m }) {
            const { t } = useTranslation();
            const live = m.status === 'running';
            const { blocks, total, busy, failed, tried, cut, box, onScroll, download } = useEsxiMigrationLog(m.id, live, kit.logReader);
            const fallback = Array.isArray(m.log) ? m.log : [];
            const count = !blocks ? '' : total === 1 ? t(live ? 'crEsxiLogOneLive' : 'crEsxiLogOne') : crFill(t(live ? 'crEsxiLogLinesLive' : 'v2pLogLines'), { n: total });
            return (
                <CrPanel title={t('crEsxiLogTitle')} className="cr-esxi-logpanel" data-v2p-log=""
                    actions={(
                        <>
                            {count && <span className="cr-table-count" data-esxi-log-count={total}>{count}</span>}
                            <CrButton variant="ghost" className="cr-btn-xs" icon={<Icons.Download />} onClick={download} disabled={busy} data-esxi-log-download="">
                                {t('v2pLogDownload')}
                            </CrButton>
                        </>
                    )}>
                    {cut && <p className="cr-esxi-log-note cr-tone-text cr-tone-warning" data-v2p-log-cut="">{t('v2pLogCut')}</p>}
                    {failed && <p className="cr-esxi-log-note cr-tone-text cr-tone-error" data-esxi-log-failed="">{t('v2pLogDownloadFailed')}</p>}
                    <div ref={box} onScroll={onScroll} className="cr-esxi-log" role="log" tabIndex={0} aria-label={t('crEsxiLogTitle')}>
                        {blocks ? (blocks.length ? blocks.map((b, i) => <CrEsxiLogLines key={i} lines={b} />) : <span className="cr-muted">{t('crEsxiLogEmpty')}</span>)
                            : fallback.length ? <CrEsxiLogLines lines={fallback} />
                            : <span className="cr-muted">{tried ? t('crEsxiLogEmpty') : t('v2pLogLoading')}</span>}
                    </div>
                </CrPanel>
            );
        }

        // --- the Migrations tab of an ESXi host, All migrations, the entry of the sidebar --------------------

        function CrEsxiMigrations({ esxi }) {
            const { t } = useTranslation();
            const x = esxi;
            const row = x.run ? (x.runs || []).find(m => m.id === x.run) || null : null;
            // the list and the run's own read, the newer phase times of the latter over the former
            const picked = row || x.runDetail ? { ...(row || {}), ...(x.runDetail || {}) } : null;
            return (
                <>
                    <CrEsxiRunsView kit={x} id="esxi-runs" runs={x.runs} read={x.runsRead} more={x.runsMore} onOlder={x.older} onReload={x.readRuns}
                        pick={x.run} picked={picked} pickErr={x.runErr} onPick={x.pickRun} onClose={x.closeRun}
                        focus={x.focusGroup} onFocused={x.focusDone}
                        onGuest={(m) => { x.setTab('vms'); x.openGuest(m.vm_id); }}
                        emptyText={x.may.migrate ? t('crEsxiRunsNone') : t('crEsxiRunsNoneRead')} />
                    {x.sees.events && <CrEsxiEvents esxi={x} />}
                </>
            );
        }

        // the ESXi entries of the audit log (of every host), until the Source tab has them
        function CrEsxiEvents({ esxi }) {
            const { t } = useTranslation();
            const x = esxi;
            const read = x.eventsRead;
            // the server reads only the ESXi actions (?action=)
            const list = (Array.isArray(x.events) ? x.events : []).filter(Boolean).slice(0, 50).map((e, i) => ({ ...e, _k: i }));
            const cols = [
                { key: 'when', label: t('crEsxiEvWhen'), width: 150, sortValue: e => crEsxiMs(e.timestamp), render: e => <span className="cr-muted">{e.timestamp ? crFmtDate(e.timestamp) : ''}</span> },
                { key: 'user', label: t('user'), width: 120, render: e => e.user || 'system' },
                { key: 'action', label: t('crEsxiEvAction'), width: 230, mono: true, render: e => e.action || '' },
                { key: 'details', label: t('details'), flex: true, min: 200, render: e => <span title={e.details || ''}>{e.details || ''}</span> },
            ];
            return (
                <CrPanel title={t('recentEsxiEvents')} className="cr-esxi-flushpanel" data-esxi-events={!read ? 'loading' : read.error ? 'error' : list.length}
                    actions={<CrButton variant="ghost" className="cr-btn-xs" icon={<Icons.RotateCw />} onClick={x.readEvents} data-esxi-events-reload="">{t('refresh')}</CrButton>}>
                    {read && read.error ? <CrNcState id="esxi-events" kind="error" onRetry={x.readEvents}>{crFill(t('crEsxiEventsFailed'), { why: read.error })}</CrNcState>
                        : <CrTable id="esxi-events" columns={cols} rows={list} rowKey={e => e._k} ariaLabel={t('recentEsxiEvents')}
                            loading={!read} emptyText={t('noEsxiEventsHint')} maxHeight={300} columnMenu={false} />}
                </CrPanel>
            );
        }

        function CrEsxiAllRuns({ esxi }) {
            const { t } = useTranslation();
            const x = esxi;
            const [pick, setPick] = useState(null);
            const runs = Array.isArray(x.runs) ? x.runs : [];
            const picked = pick ? runs.find(m => m.id === pick) || null : null;
            // a run the list no longer has (paged out) leaves the panel instead of reading for ever
            const read = x.runsRead;
            useEffect(() => { if (pick && read && read.ok && !picked) setPick(null); }, [pick, read, picked]);
            const live = runs.filter(m => m.status === 'running');
            const hold = live.filter(crEsxiHolds).length;
            if (!x.seesRuns) {
                return (
                    <div className="cr-esxi-page" data-cr-esxi-all="">
                        <CrNcState id="esxi-all" kind="info">{t('crEsxiAllNoRight')}</CrNcState>
                    </div>
                );
            }
            return (
                <div className={`cr-esxi-page${pick ? ' cr-esxi-with-panel' : ''}`} data-cr-esxi-all="">
                    <CrObjectHeader kind="esxi-runs" icon={<Icons.FolderInput />} name={t('crEsxiAllRuns')}
                        meta={[
                            { key: 'hosts', label: t('crEsxiMetaHosts'), value: String((x.servers || []).length) },
                            read && read.ok && { key: 'running', label: t('running'), value: <span data-esxi-all-count="running">{live.length - hold}</span> },
                            read && read.ok && { key: 'waiting', label: t('crEsxiRunAwaiting'), value: <span data-esxi-all-count="waiting">{hold}</span> },
                        ]}
                        actions={(
                            <button type="button" className="cr-icon-btn" onClick={x.reload} title={t('crEsxiReadAgain')} aria-label={t('crEsxiReadAgain')} data-esxi-all-reload="">
                                <span className="cr-ico" aria-hidden="true"><Icons.RotateCw /></span>
                            </button>
                        )} />
                    <p className="cr-sb-fine">{t('crEsxiAllHint')}</p>
                    <CrEsxiRunsView kit={x} id="esxi-all-runs" all runs={runs} read={read} more={x.runsMore} onOlder={x.older} onReload={x.reload}
                        pick={pick} picked={picked} onPick={setPick} onClose={() => setPick(null)}
                        onGuest={(m) => x.openGuest(m.vmware_id, m.vm_id)} onHost={(m) => x.openOnHost(m.vmware_id, m.id)}
                        emptyText={t('crEsxiAllNone')} />
                </div>
            );
        }

        // All migrations in the sidebar, first in the ESXi section, with how many run or wait for a switchover
        function CrEsxiAllRunsEntry({ active, live, onOpen }) {
            const { t } = useTranslation();
            const runs = Array.isArray(live) ? live.filter(m => m && m.status === 'running') : [];
            const hold = runs.filter(crEsxiHolds).length;
            return (
                <button type="button" className={`cr-esxi-sb-entry${active ? ' cr-esxi-sb-on' : ''}`} onClick={onOpen}
                    aria-current={active ? 'page' : undefined} data-esxi-all-runs="">
                    <span className="cr-ico" aria-hidden="true"><Icons.FolderInput /></span>
                    <span className="cr-esxi-sb-name">{t('crEsxiAllRuns')}</span>
                    {runs.length > 0 && (
                        <span className={`cr-esxi-tabn ${hold ? 'cr-esxi-tabn-hold' : 'cr-esxi-tabn-live'}`} data-esxi-all-live={runs.length}>
                            {hold ? crFill(t('crEsxiTabWaiting'), { n: hold }) : crFill(t('crEsxiTabRunning'), { n: runs.length })}
                        </span>
                    )}
                </button>
            );
        }
