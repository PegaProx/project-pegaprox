        // ═══════════════════════════════════════════════════════════
        // Corporate Redesigned: the ESXi page - LW Dec 2026
        // An ESXi host as the source of migrations to Proxmox VE: a head that says how the host answers,
        // the tabs Guests, Migrations and Source, and a guest in a panel on the right. PegaProx brings
        // guests over, it does not run the ESXi host: power and snapshots prepare a migration and stay in
        // sight, what else changes a guest on the host sits folded away in its panel.
        // The dashboard keeps every read, poll and write of the ESXi view, for Modern and for this page,
        // and hands them in as one object (esxi); nothing here keeps a copy of them. The Migrations tab is
        // cr_esxi_runs.js, the migration wizard of one guest cr_esxi_migrate.js, the bulk migration
        // cr_esxi_bulk.js, and the Source tab with the connection dialog cr_esxi_source.js.
        // ═══════════════════════════════════════════════════════════

        const crEsxiId = (vm) => (vm ? (vm.vm || vm.vm_id || vm.id || null) : null);
        // the views of Modern that are the Source tab here, as the dashboard names them (the tab keeps the first)
        const CR_ESXI_SOURCE = ['hosts', 'datastores', 'networks', 'clusters'];
        // the power of a guest in the words of the state badge the guest lists of the redesign have
        const crEsxiPower = (vm) => (!vm ? '' : vm.power_state === 'POWERED_ON' ? 'running' : vm.power_state === 'SUSPENDED' ? 'paused' : 'stopped');
        // a run held for its switchover, by its phase: a push of a later phase carries no awaiting_confirmation
        // flag, so a flag merged in from the push before would still say it holds
        const crEsxiHolds = (m) => !!m && m.status === 'running' && m.phase === 'awaiting_confirmation';
        // the phases in the words of the redesign; the hold is the switchover the run waits for
        const CR_ESXI_PHASE = { planning: 'crEsxiPhPlanning', pre_sync: 'crEsxiPhPreSync', delta_sync: 'crEsxiPhDeltaSync',
                                awaiting_confirmation: 'crEsxiRunAwaiting', cutover: 'crEsxiPhCutover', verify: 'crEsxiPhVerify',
                                cleanup: 'crEsxiPhCleanup', completed: 'crTaskCompleted', failed: 'failed', cancelled: 'phaseCancelled' };
        const crEsxiPhase = (t, ph) => (CR_ESXI_PHASE[ph] ? t(CR_ESXI_PHASE[ph]) : (ph || ''));
        // what a power action asks before it goes: the title, the text, the word of the button
        const CR_ESXI_ASK = {
            stop: ['crEsxiAskOffTitle', 'crEsxiAskOffText', 'crEsxiPowerOff'],
            reset: ['crEsxiAskResetTitle', 'crEsxiAskResetText', 'resetVm'],
            suspend: ['crEsxiAskSuspendTitle', 'crEsxiAskSuspendText', 'suspend'],
        };
        // the controllers and NICs of the host by their ESXi class (the detail sends vim.vm.device.<class>)
        const CR_ESXI_SCSI = { ParaVirtualSCSIController: 'PVSCSI', VirtualLsiLogicSASController: 'LSI Logic SAS',
                               VirtualLsiLogicController: 'LSI Logic Parallel', VirtualBusLogicController: 'BusLogic' };
        const CR_ESXI_NIC = { VirtualVmxnet3: 'VMXNET 3', VirtualVmxnet2: 'VMXNET 2', VirtualVmxnet: 'VMXNET', VirtualE1000e: 'E1000e',
                              VirtualE1000: 'E1000', VirtualPCNet32: 'PCnet32', VirtualSriovEthernetCard: 'SR-IOV' };
        const crEsxiModel = (map, v) => { const k = String(v || '').split('.').pop(); return map[k] || k; };
        const CR_ESXI_TOOLS = { toolsOk: ['success', 'vmwareToolsCurrent'], toolsOld: ['warning', 'vmwareToolsOutdated'],
                                toolsNotRunning: ['warning', 'vmwareToolsNotRunning'], toolsNotInstalled: ['warning', 'vmwareToolsNotInstalled'] };

        const crEsxiNumFmt = {};
        function crEsxiNum(v) {
            const loc = crLocale();
            if (!crEsxiNumFmt[loc]) crEsxiNumFmt[loc] = new Intl.NumberFormat(crLocale(), { maximumFractionDigits: 1 });
            return crEsxiNumFmt[loc].format(v);
        }
        // memory as the host reports it (MiB), in GiB
        function crEsxiMem(mib) {
            const n = Number(mib);
            return Number.isFinite(n) && n > 0 ? `${crEsxiNum(n / 1024)} GiB` : '';
        }
        // a time the server stored (naive ISO), with its day: 16.12., 12:45 on a German page
        function crEsxiWhen(s) {
            const d = s ? new Date(s) : null;
            return d && !isNaN(d) ? crFmtClock(d, { day: '2-digit', month: '2-digit' }) : '';
        }

        // the run of each guest that says most about it: one that still runs, else the newest one
        function crEsxiLastRuns(runs) {
            const out = {};
            (Array.isArray(runs) ? runs : []).forEach(m => {
                if (!m || m.vm_id == null) return;
                const k = String(m.vm_id);
                const was = out[k];
                const live = m.status === 'running', wasLive = !!was && was.status === 'running';
                if (!was || (live && !wasLive) || (live === wasLive && String(m.started_at || '') > String(was.started_at || ''))) out[k] = m;
            });
            return out;
        }

        // a run as a badge: the hold for the switchover and a run that left something undone have words of their own
        // (plain: the warnings have a badge of their own beside it)
        function crEsxiRunTone(t, m, plain) {
            if (crEsxiHolds(m)) return ['warning', t('crEsxiRunAwaiting')];
            if (m.status === 'running') return ['info', v2pStatusLabel(t, 'running')];
            if (m.status === 'completed') return (m.warnings || []).length && !plain ? ['warning', t('crEsxiRunDoneWarn')] : ['success', v2pStatusLabel(t, 'completed')];
            if (m.status === 'failed') return ['error', v2pStatusLabel(t, 'failed')];
            if (m.status === 'interrupted') return ['warning', v2pStatusLabel(t, 'interrupted')];
            return ['neutral', v2pStatusLabel(t, m.status) || '-'];
        }
        function CrEsxiRunBadge({ m, plain }) {
            const { t } = useTranslation();
            const [tone, label] = crEsxiRunTone(t, m, plain);
            return <span className="cr-esxi-badge" data-v2p-status={m.status}><CrBadge tone={tone}>{label}</CrBadge></span>;
        }
        // what a run did, short: how far one that runs got, where one that ended landed or where it stopped
        function crEsxiRunWhat(t, m, clusterName) {
            const pct = Number(m.progress);
            if (crEsxiHolds(m)) return Number.isFinite(pct) ? crPct(pct) : '';
            if (m.status === 'running') return [crEsxiPhase(t, m.phase), Number.isFinite(pct) ? crPct(pct) : ''].filter(Boolean).join(', ');
            if (m.status === 'completed') return crFill(t('crEsxiRunLanded'), { vmid: m.proxmox_vmid != null ? m.proxmox_vmid : '-', cluster: clusterName(m.target_cluster) || '-' });
            if (m.status === 'failed') return m.error || '';
            if (m.status === 'interrupted') return crFill(t('crEsxiRunStopped'), { phase: crEsxiPhase(t, m.phase) || '-' });
            return '';
        }

        // --- a menu behind one button --------------------------------------------------------------
        // The list goes on the page body (the scrolling table would cut it off) and opens above the button
        // where the window ends below it. A click beside it, Escape, a scroll or a resize close it; open, the
        // focus is on its first item and the arrow keys move it, Escape hands it back to the button. Clicks
        // and keys stay in it: a row that opens on a click does not see them
        function CrEsxiMenu({ label, items, hook }) {
            const [at, setAt] = useState(null);
            const btn = useRef(null);
            const box = useRef(null);
            const list = (items || []).filter(Boolean);
            useEffect(() => {
                if (!at) return undefined;
                const shut = () => setAt(null);
                window.addEventListener('scroll', shut, true);
                window.addEventListener('resize', shut);
                return () => { window.removeEventListener('scroll', shut, true); window.removeEventListener('resize', shut); };
            }, [!!at]);
            React.useLayoutEffect(() => {
                if (!at || at.up || !box.current || !btn.current) return;
                const m = box.current.getBoundingClientRect();
                const r = btn.current.getBoundingClientRect();
                if (m.bottom > window.innerHeight - 8 && r.top - m.height - 4 >= 8) setAt({ ...at, top: Math.round(r.top - m.height - 4), up: true });
            }, [at]);
            useEffect(() => {
                const first = at && box.current && box.current.querySelector('button:not(:disabled)');
                if (first) first.focus({ preventScroll: true });
            }, [!!at]);
            if (!list.length) return null;
            const close = (back) => {
                setAt(null);
                if (back && btn.current) btn.current.focus({ preventScroll: true });
            };
            const toggle = () => {
                if (at) { close(false); return; }
                const r = btn.current ? btn.current.getBoundingClientRect() : null;
                setAt(r ? { top: Math.round(r.bottom + 4), right: Math.max(8, Math.round(window.innerWidth - r.right)) } : { top: 8, right: 8 });
            };
            const onKey = (e) => {
                const els = box.current ? Array.from(box.current.querySelectorAll('button:not(:disabled)')) : [];
                const i = els.indexOf(document.activeElement);
                if (e.key === 'Escape') { e.preventDefault(); close(true); }
                else if (e.key === 'ArrowDown' && els.length) { e.preventDefault(); els[(i + 1) % els.length].focus(); }
                else if (e.key === 'ArrowUp' && els.length) { e.preventDefault(); els[(i - 1 + els.length) % els.length].focus(); }
                else if (e.key === 'Tab') close(false);
            };
            const stop = (e) => e.stopPropagation();
            return (
                <span className="cr-menu-anchor cr-esxi-menu" onClick={stop} onKeyDown={stop}>
                    <button type="button" ref={btn} className="cr-icon-btn" aria-haspopup="menu" aria-expanded={!!at} title={label} aria-label={label}
                        onClick={toggle} {...(hook || {})}>
                        <span className="cr-ico" aria-hidden="true"><Icons.MoreVertical /></span>
                    </button>
                    {at && ReactDOM.createPortal(
                        <>
                            <div className="cr-click-away" onClick={() => close(false)} />
                            <div ref={box} className="cr-menu cr-esxi-menu-list" role="menu" aria-label={label} style={{ top: at.top, right: at.right }} onKeyDown={onKey}>
                                {list.map(it => (
                                    <button key={it.k} type="button" role="menuitem" className={`cr-menu-item${it.danger ? ' cr-esxi-menu-danger' : ''}`}
                                        disabled={!!it.disabled} title={it.title} {...(it.hook || {})} onClick={() => { close(true); it.onClick(); }}>
                                        {it.icon && <span className="cr-ico" aria-hidden="true">{it.icon}</span>}
                                        <span>{it.label}</span>
                                    </button>
                                ))}
                            </div>
                        </>,
                        document.body
                    )}
                </span>
            );
        }

        // the power actions a guest offers in its state: on (stop, reset, suspend), off or suspended (start)
        function crEsxiPowerItems(t, vm, onPower) {
            const id = crEsxiId(vm);
            const state = crEsxiPower(vm);
            const go = (action) => () => onPower({ id, name: vm.name || id, action });
            if (state === 'running') {
                return [
                    { k: 'stop', label: t('crEsxiPowerOff'), icon: <Icons.Power />, onClick: go('stop'), hook: { 'data-esxi-power': 'stop' } },
                    { k: 'reset', label: t('resetVm'), icon: <Icons.RotateCw />, onClick: go('reset'), hook: { 'data-esxi-power': 'reset' } },
                    { k: 'suspend', label: t('suspend'), icon: <Icons.Pause />, onClick: go('suspend'), hook: { 'data-esxi-power': 'suspend' } },
                ];
            }
            return [{ k: 'start', label: t('crEsxiPowerOn'), icon: <Icons.Play />, onClick: go('start'), hook: { 'data-esxi-power': 'start' } }];
        }

        // --- the page --------------------------------------------------------------------------------

        function CrEsxiPage({ esxi }) {
            const { t } = useTranslation();
            const x = esxi;
            const srv = x.server;
            const host = srv.name || srv.host;
            const reads = x.reads || {};
            const vmsRead = reads.vms;
            // a power action waiting for its yes ({id, name, action}), and the question before the host goes
            const [ask, setAsk] = useState(null);
            const [removing, setRemoving] = useState(null);
            const [readAt, setReadAt] = useState(null);
            useEffect(() => { if (vmsRead && vmsRead.ok) setReadAt(Date.now()); }, [x.vms, vmsRead]);
            const tab = CR_ESXI_SOURCE.includes(x.tab) ? 'source' : x.tab === 'tasks' && x.sees.runs ? 'tasks' : 'vms';
            const onPower = (a) => (a.action === 'start' ? x.power(a.id, 'start') : setAsk(a));

            const refused = !!(x.error && x.error.code === 'UPSTREAM_AUTH');
            const [tone, word] = !vmsRead && !(x.vms || []).length ? ['neutral', t('crNcReading')]
                : refused ? ['error', t('crEsxiRefused')]
                : !x.connectionOk ? ['error', t('crEsxiUnreachable')]
                : ['success', t('crEsxiConnected')];
            const count = (kind, list) => (reads[kind] && reads[kind].ok ? (list || []).length : '-');
            const runs = Array.isArray(x.runs) ? x.runs : [];
            const live = runs.filter(m => m.status === 'running');
            const holding = live.filter(crEsxiHolds).length;
            const guests = vmsRead && vmsRead.ok ? (x.vms || []).length : null;
            const tabs = [
                { id: 'vms', hook: { 'data-esxi-tab': 'guests' },
                  label: <>{t('crEsxiTabGuests')}{guests != null && <span className="cr-esxi-tabn">{guests}</span>}</> },
                x.sees.runs && { id: 'tasks', hook: { 'data-esxi-tab': 'migrations' },
                  label: <>{t('crEsxiTabMigrations')}{live.length > 0 && (
                      <span className={`cr-esxi-tabn ${holding ? 'cr-esxi-tabn-hold' : 'cr-esxi-tabn-live'}`} data-esxi-tab-live={live.length}>
                          {holding ? crFill(t('crEsxiTabWaiting'), { n: holding }) : crFill(t('crEsxiTabRunning'), { n: live.length })}
                      </span>
                  )}</> },
                { id: 'source', hook: { 'data-esxi-tab': 'source' }, label: t('crEsxiTabSource') },
            ];
            // a panel on the right takes its width off the page, so the list stays in sight beside it
            const paneled = (tab === 'vms' && x.guest != null) || (tab === 'tasks' && x.run != null);
            return (
                <div className={`cr-esxi-page${paneled ? ' cr-esxi-with-panel' : ''}`} data-cr-esxi={srv.id}>
                    <CrObjectHeader kind="esxi" icon={<Icons.Cloud />} name={host}
                        status={<span data-esxi-state={tone}><CrBadge tone={tone}>{word}</CrBadge></span>}
                        meta={[
                            { key: 'address', label: t('crEsxiAddress'), value: `${srv.host}:${srv.port || 443}`, mono: true },
                            { key: 'hosts', label: t('hosts'), value: <span data-esxi-count="hosts">{count('hosts', x.hosts)}</span> },
                            { key: 'datastores', label: t('datastores'), value: <span data-esxi-count="datastores">{count('datastores', x.datastores)}</span> },
                            { key: 'guests', label: t('crEsxiTabGuests'), value: <span data-esxi-count="guests">{count('vms', x.vms)}</span> },
                            readAt && { key: 'read', label: t('crEsxiReadAt'), value: crFmtTime(readAt) },
                        ]}
                        actions={(
                            <>
                                {x.may.config && (
                                    <button type="button" className="cr-btn" onClick={x.edit} title={t('esxiEditServer')} data-esxi-edit="">
                                        <span className="cr-ico" aria-hidden="true"><Icons.Settings /></span>{t('crEsxiConnection')}
                                    </button>
                                )}
                                <button type="button" className="cr-icon-btn" onClick={x.reload} title={t('crEsxiReadAgain')} aria-label={t('crEsxiReadAgain')} data-esxi-reload="">
                                    <span className="cr-ico" aria-hidden="true"><Icons.RotateCw className={x.vmsLoading ? 'animate-spin' : undefined} /></span>
                                </button>
                                {x.may.config && (
                                    <CrEsxiMenu label={t('moreActions')} hook={{ 'data-esxi-host-menu': '' }} items={[
                                        { k: 'test', label: t('crEsxiConnTest'), icon: <Icons.Plug />, onClick: x.testConn, hook: { 'data-esxi-test': '' } },
                                        { k: 'remove', label: t('crEsxiRemoveHost'), icon: <Icons.Trash />, danger: true, onClick: () => setRemoving({}),
                                          hook: { 'data-esxi-remove': '', title: t('crEsxiRemoveHost') } },
                                    ]} />
                                )}
                            </>
                        )} />
                    {!x.connectionOk && (
                        <div className="cr-callout cr-callout-error" role="alert" data-esxi-error={(x.error && x.error.code) || 'connection'}>
                            <Icons.AlertCircle className="w-4 h-4" />
                            <div className="cr-esxi-callout-text">
                                <p className="cr-strong">{refused ? t('esxiCredentialsRefused') : t('esxiConnectionLost')}</p>
                                {x.error && x.error.message && <p className="cr-esxi-wrap" data-esxi-error-message="">{x.error.message}</p>}
                                <p className="cr-muted">{refused ? t('esxiCredentialsHint') : t('esxiSessionExpiredDataStale')}</p>
                            </div>
                            <div className="cr-esxi-callout-acts">
                                {refused && x.may.config && <CrButton className="cr-btn-xs" icon={<Icons.Settings />} onClick={x.edit} data-esxi-error-edit="">{t('esxiEditServer')}</CrButton>}
                                <CrButton className="cr-btn-xs" icon={<Icons.RotateCw />} onClick={x.reload} data-esxi-reconnect="">{t('esxiReconnect')}</CrButton>
                            </div>
                        </div>
                    )}
                    <CrTabs id="esxi" label={host} tabs={tabs} active={tab} onChange={(id) => x.setTab(id === 'source' ? CR_ESXI_SOURCE[0] : id)} />
                    {tab === 'vms' && <CrEsxiGuests esxi={x} onPower={onPower} />}
                    {tab === 'tasks' && x.sees.runs && <CrEsxiMigrations key={srv.id} esxi={x} />}
                    {tab === 'source' && <CrEsxiSource key={srv.id} esxi={x} />}
                    {tab === 'vms' && x.guest != null && <CrEsxiGuestPanel esxi={x} onPower={onPower} />}
                    {x.migrating != null && x.may.migrate && <CrEsxiMigrate key={`${srv.id}:${x.migrating}`} esxi={x} vmId={x.migrating} />}
                    {x.bulkGuests && x.may.migrate && <CrEsxiBulk key={srv.id} esxi={x} picked={x.bulkGuests} />}
                    {ask && (
                        <CrNcConfirm id="esxi-power" title={crFill(t(CR_ESXI_ASK[ask.action][0]), { name: ask.name })} goLabel={t(CR_ESXI_ASK[ask.action][2])}
                            onCancel={() => setAsk(null)} onConfirm={() => { x.power(ask.id, ask.action); setAsk(null); }}>
                            <p>{t(CR_ESXI_ASK[ask.action][1])}</p>
                        </CrNcConfirm>
                    )}
                    {removing && (
                        <CrNcConfirm id="esxi-remove" title={crFill(t('crEsxiRemoveTitle'), { name: host })} goLabel={t('crEsxiRemoveHost')}
                            busy={!!removing.busy} busyLabel={t('crEsxiRemoving')} onCancel={() => setRemoving(null)}
                            onConfirm={async () => {
                                setRemoving({ busy: true });
                                const r = await x.remove();
                                if (!r || !r.ok) setRemoving({ error: (r && r.error) || t('unknown') });
                            }}>
                            <p>{t('crEsxiRemoveText')}</p>
                            {removing.error && <CrNcState id="esxi-remove" kind="error">{removing.error}</CrNcState>}
                        </CrNcConfirm>
                    )}
                </div>
            );
        }

        // --- the guests ------------------------------------------------------------------------------

        function CrEsxiLast({ m, read, more, clusterName }) {
            const { t } = useTranslation();
            if (!read) return <span className="cr-muted" data-esxi-last-state="loading">{t('crNcReading')}</span>;
            if (read.error) return <span className="cr-muted" title={read.error} data-esxi-last-state="error">{t('crVmNotRead')}</span>;
            if (!m) return <span className="cr-muted" data-esxi-last-state="none">{more ? t('crEsxiLastNotRecent') : t('crEsxiLastNever')}</span>;
            const what = crEsxiRunWhat(t, m, clusterName);
            return (
                <span className="cr-esxi-last" data-esxi-last-state={m.status}>
                    <CrEsxiRunBadge m={m} />
                    {what && <span className="cr-esxi-last-text" title={what}>{what}</span>}
                </span>
            );
        }

        function CrEsxiGuests({ esxi, onPower }) {
            const { t } = useTranslation();
            const x = esxi;
            const [query, setQuery] = useState('');
            const [show, setShow] = useState('all');
            const vms = Array.isArray(x.vms) ? x.vms : [];
            const vmsRead = x.reads && x.reads.vms;
            const last = useMemo(() => crEsxiLastRuns(x.runs), [x.runs]);
            const runsOk = !!(x.runsRead && x.runsRead.ok);
            // "not migrated" needs every run of the host: with older ones left unread it is not known
            const neverKnown = runsOk && !x.runsMore;
            const lastOf = (vm) => last[String(crEsxiId(vm))] || null;
            const pick = x.may.migrate;
            const sel = Array.isArray(x.sel) ? x.sel : [];

            const test = {
                all: () => true,
                on: (vm) => vm.power_state === 'POWERED_ON',
                off: (vm) => vm.power_state !== 'POWERED_ON',
                never: (vm) => neverKnown && !lastOf(vm),
            };
            const counts = Object.keys(test).reduce((o, k) => ({ ...o, [k]: vms.filter(test[k]).length }), {});
            const q = query.trim().toLowerCase();
            const shown = vms.filter(test[show] || test.all)
                .filter(vm => !q || [vm.name, vm.guest_OS, vm.guest_os].some(v => String(v || '').toLowerCase().includes(q)));
            const shownIds = shown.map(crEsxiId);
            const allOn = shownIds.length > 0 && shownIds.every(id => sel.includes(id));
            const someOn = shownIds.some(id => sel.includes(id));
            const flipAll = (on) => x.setSel(s => (on ? [...s, ...shownIds.filter(id => !s.includes(id))] : s.filter(id => !shownIds.includes(id))));
            // a filter or a search that hides a ticked guest unticks it: the bar counts and migrates only what is in sight
            const filterWas = useRef(null);
            useEffect(() => {
                const now = `${show}\n${q}`;
                if (filterWas.current !== null && filterWas.current !== now) x.setSel(s => s.filter(id => shownIds.includes(id)));
                filterWas.current = now;
            }, [show, q]);
            // and so does a read that moves a ticked guest out of the filter (powered off under "Powered on")
            const hiddenIds = vms.map(crEsxiId).filter(id => !shownIds.includes(id));
            useEffect(() => {
                if (hiddenIds.length) x.setSel(s => (s.some(id => hiddenIds.includes(id)) ? s.filter(id => !hiddenIds.includes(id)) : s));
            }, [hiddenIds.join('\n')]);
            const flip = (id, on) => x.setSel(s => (on ? (s.includes(id) ? s : [...s, id]) : s.filter(v => v !== id)));
            const os = (vm) => vm.guest_OS || vm.guest_os || '';
            const cols = [
                pick && { key: 'sel', menuLabel: t('crEsxiSelectCol'), width: 34, sortable: false, resizable: false, text: () => '',
                  label: (
                      <input type="checkbox" checked={allOn} ref={el => { if (el) el.indeterminate = someOn && !allOn; }}
                          aria-label={t('esxiBulkSelectAll')} title={t('esxiBulkSelectAll')} onChange={e => flipAll(e.target.checked)} data-esxi-bulk-all="" />
                  ),
                  render: vm => {
                      const id = crEsxiId(vm);
                      return (
                          <input type="checkbox" checked={sel.includes(id)} aria-label={crFill(t('crEsxiSelectOne'), { name: vm.name || id })}
                              onClick={e => e.stopPropagation()} onKeyDown={e => e.stopPropagation()}
                              onChange={e => flip(id, e.target.checked)} data-esxi-bulk-pick={id} />
                      );
                  } },
                { key: 'name', label: t('name'), flex: true, min: 150, sortValue: vm => vm.name || '', text: vm => vm.name || '',
                  render: vm => <span className="cr-strong" title={vm.name}>{vm.name || crEsxiId(vm)}</span> },
                { key: 'state', label: t('crEsxiColState'), width: 104, sortValue: vm => crEsxiPower(vm), text: vm => crEsxiPower(vm),
                  render: vm => <CrStateBadge state={crEsxiPower(vm)} /> },
                { key: 'os', label: t('esxiGuestOs'), width: 290, sortValue: os, text: os, render: vm => <span title={os(vm)}>{os(vm) || <CrNcMissing />}</span> },
                { key: 'cpu', label: t('crEsxiColCpu'), width: 72, align: 'right', sortValue: vm => vm.cpu_count || vm.num_cpu || null,
                  render: vm => vm.cpu_count || vm.num_cpu || '' },
                { key: 'mem', label: t('crEsxiColRam'), width: 84, align: 'right', sortValue: vm => vm.memory_size_MiB || vm.memory_mb || null,
                  render: vm => crEsxiMem(vm.memory_size_MiB || vm.memory_mb) },
                x.sees.runs && { key: 'last', label: t('crEsxiColLast'), width: 320,
                  sortValue: vm => (lastOf(vm) ? String(lastOf(vm).started_at || '') : null),
                  text: vm => (lastOf(vm) ? crEsxiRunTone(t, lastOf(vm))[1] : ''),
                  render: vm => <span className="cr-esxi-lastcell" data-esxi-last={crEsxiId(vm)}><CrEsxiLast m={lastOf(vm)} read={x.runsRead} more={x.runsMore} clusterName={x.clusterName} /></span> },
                (x.may.migrate || x.may.power) && { key: 'act', label: '', menuLabel: t('actions'), width: 148, align: 'right', sortable: false, resizable: false, text: () => '',
                  render: vm => {
                      const id = crEsxiId(vm);
                      const busy = x.busy && x.busy[id];
                      return (
                          <span className="cr-esxi-acts" onClick={e => e.stopPropagation()} onKeyDown={e => e.stopPropagation()}>
                              {busy && <span className="cr-spinner" role="status" aria-label={t('loading')} />}
                              {x.may.migrate && (
                                  <button type="button" className="cr-btn cr-btn-ghost cr-btn-xs" onClick={() => x.migrate(id)}
                                      title={crFill(t('crEsxiMigrateNamed'), { name: vm.name || id })} data-esxi-row-migrate={id}>
                                      <span className="cr-ico" aria-hidden="true"><Icons.FolderInput /></span>{t('crEsxiMigrate')}
                                  </button>
                              )}
                              {x.may.power && <CrEsxiMenu label={crFill(t('crEsxiPowerOf'), { name: vm.name || id })} items={crEsxiPowerItems(t, vm, onPower)}
                                  hook={{ 'data-esxi-row-menu': id, disabled: !!busy }} />}
                          </span>
                      );
                  } },
            ].filter(Boolean);
            const filters = [['all', t('all')], ['on', t('crEsxiShowOn')], ['off', t('crEsxiShowOff')], x.sees.runs && neverKnown && ['never', t('crEsxiShowNever')]].filter(Boolean);
            const one = sel.length === 1 ? sel[0] : null;
            const tooMany = sel.length > 200;
            const failed = vmsRead && vmsRead.error && !vms.length;
            return (
                <div className="cr-esxi-guests">
                    {pick && sel.length > 0 && (
                        <div className="cr-esxi-selbar" role="status" data-esxi-bulk-bar="">
                            <span className="cr-ico" aria-hidden="true"><Icons.Layers /></span>
                            <span className="cr-strong" data-esxi-bulk-count={sel.length}>{sel.length === 1 ? t('crEsxiSelectedOne') : crFill(t('crEsxiSelected'), { n: sel.length })}</span>
                            <CrButton variant="primary" icon={<Icons.FolderInput />} onClick={x.bulk} disabled={tooMany} data-esxi-bulk-open="">{t('crEsxiBulkGo')}</CrButton>
                            {one != null && <CrButton onClick={() => x.migrate(one)} data-esxi-bulk-one="">{t('crEsxiMigrateOne')}</CrButton>}
                            <CrButton variant="ghost" onClick={() => x.setSel([])} data-esxi-bulk-clear="">{t('esxiBulkClear')}</CrButton>
                            <span className={`cr-esxi-push${tooMany ? ' cr-tone-text cr-tone-warning' : ' cr-muted'}`}>{tooMany ? t('esxiBulkTooMany') : t('crEsxiBulkHint')}</span>
                        </div>
                    )}
                    <CrTable id="esxi-guests" columns={cols} rows={shown} rowKey={vm => crEsxiId(vm)} ariaLabel={t('crEsxiTabGuests')}
                        onRowClick={vm => x.openGuest(crEsxiId(vm))} selectedKey={x.guest} initialSort={{ key: 'name', dir: 'asc' }}
                        loading={!vmsRead && !vms.length} error={failed ? t('crEsxiGuestsFailed') : null}
                        emptyText={vms.length ? t('crNoMatch') : t('crEsxiNoGuests')}
                        rowAttrs={vm => ({ 'data-esxi-guest': crEsxiId(vm), 'data-esxi-power-state': crEsxiPower(vm) })}
                        rowClassName={vm => (lastOf(vm) && crEsxiHolds(lastOf(vm)) ? 'cr-esxi-row-hold' : '')}
                        toolbar={(
                            <>
                                <div className="cr-search-box">
                                    <Icons.Search className="cr-search-ico" />
                                    <input type="search" className="cr-input" value={query} onChange={e => setQuery(e.target.value)}
                                        placeholder={t('crEsxiFilterGuests')} aria-label={t('crEsxiFilterGuests')} data-esxi-search="" />
                                </div>
                                <div className="cr-seg" role="group" aria-label={t('crEsxiShowLabel')}>
                                    {filters.map(([k, label]) => (
                                        <button key={k} type="button" className={show === k ? 'active' : undefined} aria-pressed={show === k}
                                            onClick={() => setShow(k)} data-esxi-filter={k}>
                                            {label}<span className="cr-seg-n">{counts[k]}</span>
                                        </button>
                                    ))}
                                </div>
                            </>
                        )} />
                    {vms.length > 0 && (
                        <p className="cr-sb-fine cr-esxi-foot"><Icons.Info className="w-3.5 h-3.5" /><span>{t('crEsxiGuestsFoot')}</span></p>
                    )}
                </div>
            );
        }

        // --- a guest on its own ----------------------------------------------------------------------

        function CrEsxiGuestPanel({ esxi, onPower }) {
            const { t } = useTranslation();
            const x = esxi;
            const id = x.guest;
            const host = x.server.name || x.server.host;
            const row = (x.vms || []).find(v => String(crEsxiId(v)) === String(id)) || null;
            // a detail that came for the guest shown before says nothing about this one
            const d = x.detail;
            const vm = d && (crEsxiId(d) == null || String(crEsxiId(d)) === String(id)) ? d : null;
            const name = (vm && vm.name) || (row && row.name) || String(id);
            const state = crEsxiPower(vm || row);
            const on = state === 'running';
            // the next row opens in the same panel: what was open for one guest closes for the next
            const [making, setMaking] = useState(false);
            const [readAt, setReadAt] = useState(null);
            useEffect(() => { setMaking(false); setReadAt(null); }, [id]);
            useEffect(() => { if (vm) setReadAt(Date.now()); }, [vm]);
            const stateWord = { running: t('running'), stopped: t('crNgStopped'), paused: t('paused') }[state] || '';
            return (
                <CrSidePanel open id="esxi-guest" focusKey={id} onClose={x.closeGuest} title={name}
                    sub={[crFill(t('crEsxiPanelSub'), { id, host }), stateWord].filter(Boolean).join(' · ')}
                    footer={<span className="cr-muted cr-esxi-small" data-esxi-panel-read="">
                        {readAt ? crFill(t('crEsxiPanelRead'), { time: crFmtTime(readAt), host }) : x.detailErr ? t('crVmNotRead') : t('crNcReading')}
                    </span>}>
                    <div className="cr-esxi-sp" data-cr-esxi-guest={id}>
                        {(x.may.migrate || x.may.power || x.may.snapshot) && (
                            <div className="cr-esxi-sp-acts">
                                {x.may.migrate && (
                                    <CrButton variant="primary" icon={<Icons.FolderInput />} onClick={() => x.migrate(id)} data-esxi-vm-migrate="">
                                        {t('crEsxiMigrate')}
                                    </CrButton>
                                )}
                                {x.may.power && (on
                                    ? <CrButton icon={<Icons.Power />} onClick={() => onPower({ id, name, action: 'stop' })} data-esxi-vm-power="stop">{t('crEsxiPowerOff')}</CrButton>
                                    : <CrButton icon={<Icons.Play />} onClick={() => onPower({ id, name, action: 'start' })} data-esxi-vm-power="start">{t('crEsxiPowerOn')}</CrButton>)}
                                {x.may.snapshot && <CrButton icon={<Icons.Camera />} onClick={() => setMaking(true)} data-esxi-snap-new="">{t('crEsxiSnapshot')}</CrButton>}
                                {x.may.power && on && (
                                    <CrEsxiMenu label={t('moreActions')} hook={{ 'data-esxi-vm-power-menu': '' }}
                                        items={crEsxiPowerItems(t, { ...(row || {}), ...(vm || {}), vm: id, name }, onPower).filter(it => it.k !== 'stop')} />
                                )}
                            </div>
                        )}
                        {x.sees.runs && <CrEsxiGuestRuns esxi={x} id={id} />}
                        <CrPanel title={t('crEsxiHwTitle')} data-esxi-hw="">
                            <CrEsxiHardware vm={vm} err={x.detailErr} onRetry={() => x.readGuest(id)} />
                        </CrPanel>
                        {x.sees.snapshots && <CrEsxiSnapshots esxi={x} id={id} name={name} making={making} setMaking={setMaking} />}
                        <CrEsxiChange esxi={x} id={id} vm={vm} name={name} on={on} />
                    </div>
                </CrSidePanel>
            );
        }

        function CrEsxiGuestRuns({ esxi, id }) {
            const { t } = useTranslation();
            const x = esxi;
            const read = x.runsRead;
            const mine = (x.runs || []).filter(m => String(m.vm_id) === String(id))
                .sort((a, b) => String(b.started_at || '').localeCompare(String(a.started_at || '')));
            let body;
            if (!read) body = <CrNcState id="esxi-runs" kind="loading" />;
            else if (read.error) body = <CrNcState id="esxi-runs" kind="error" onRetry={x.readRuns}>{crFill(t('crEsxiRunsFailed'), { why: read.error })}</CrNcState>;
            else if (!mine.length) body = <p className="cr-vc-hint" data-esxi-runs-none="">{x.runsMore ? t('crEsxiGuestNoRecentRuns') : t('crEsxiGuestNoRuns')}</p>;
            else {
                body = mine.map(m => {
                    const what = [crEsxiWhen(m.started_at),
                        m.status === 'completed' && m.proxmox_vmid != null ? crFill(t('crEsxiVmid'), { vmid: m.proxmox_vmid }) : '',
                        m.total_downtime_seconds != null ? `${t('downtime')} ${v2pDuration(t, m.total_downtime_seconds)}` : '',
                        m.status === 'running' && !crEsxiHolds(m) ? crEsxiPhase(t, m.phase) : '',
                        m.status === 'running' && Number.isFinite(Number(m.progress)) ? crPct(Number(m.progress)) : ''].filter(Boolean).join(', ');
                    return (
                        <div key={m.id} className="cr-esxi-run" data-esxi-run={m.id}>
                            <div className="cr-esxi-run-line">
                                <CrEsxiRunBadge m={m} />
                                <span className="cr-esxi-run-text" title={what}>{what}</span>
                                <button type="button" className="cr-esxi-link" onClick={() => x.openRun(m.id)} data-esxi-run-open={m.id}>{t('crEsxiOpen')}</button>
                            </div>
                            {m.status === 'failed' && m.error && <div className="cr-esxi-run-err">{m.error}</div>}
                            {(m.warnings || []).map((w, i) => (
                                <div key={i} className="cr-esxi-run-warn" data-v2p-warnings=""><Icons.AlertTriangle className="w-3 h-3" /><span>{w}</span></div>
                            ))}
                        </div>
                    );
                });
            }
            return <CrPanel title={t('crEsxiGuestMigrations')} data-v2p-guest-migrations="">{body}</CrPanel>;
        }

        function crEsxiNics(vm) {
            const raw = vm && vm.nics;
            const list = Array.isArray(raw) ? raw : raw && typeof raw === 'object' ? Object.keys(raw).map(k => ({ key: k, ...raw[k] })) : [];
            return list.filter(Boolean).map((n, i) => {
                const key = n.key != null && n.key !== '' && Number.isFinite(Number(n.key)) ? Number(n.key) : null;
                return { i, key, label: n.label || '', model: crEsxiModel(CR_ESXI_NIC, n.type), mac: n.mac_address || '',
                         network: n.network || (n.backing && (n.backing.network_name || n.backing.network)) || '' };
            });
        }

        function CrEsxiHardware({ vm, err, onRetry }) {
            const { t } = useTranslation();
            if (!vm && err) return <CrNcState id="esxi-hw" kind="error" onRetry={onRetry}>{crFill(t('crEsxiHwFailed'), { why: err })}</CrNcState>;
            if (!vm) return <CrNcState id="esxi-hw" kind="loading" />;
            const hw = vm.hardware || {};
            const cpu = vm.cpu || {};
            const n = cpu.count || vm.cpu_count || vm.num_cpu || 0;
            const shape = n && cpu.sockets && cpu.cores_per_socket ? crFill(t('crEsxiCpuShape'), { s: cpu.sockets, c: cpu.cores_per_socket })
                : n ? crFill(t('crEsxiCpuCount'), { n }) : '';
            const mem = crEsxiMem((vm.memory && vm.memory.size_MiB) || vm.memory_size_MiB || vm.memory_mb);
            const fw = hw.firmware ? [hw.firmware === 'efi' ? 'UEFI' : 'BIOS',
                hw.firmware === 'efi' ? (hw.secure_boot ? t('crEsxiSecureBootOn') : t('crEsxiSecureBootOff')) : '',
                hw.has_tpm ? t('crEsxiTpm') : t('crEsxiNoTpm')].filter(Boolean).join(', ') : '';
            const scsi = vm.controllers && Array.isArray(vm.controllers.scsi) ? vm.controllers.scsi : null;
            const ctrl = scsi && !scsi.length ? t('crEsxiNoScsi')
                : hw.scsi_controller ? crFill(t('crEsxiCtrlMap'), { esxi: crEsxiModel(CR_ESXI_SCSI, hw.scsi_controller),
                    pve: CR_CW_SCSI_NAME[hw.scsi_controller_pve] || hw.scsi_controller_pve || '-' }) : '';
            const nics = crEsxiNics(vm);
            const disks = vm.disks ? (Array.isArray(vm.disks) ? vm.disks : Object.values(vm.disks)) : [];
            const tools = (vm.guest_info && vm.guest_info.tools_status) || vm.vmware_tools_status || '';
            const tool = CR_ESXI_TOOLS[tools];
            const ip = (vm.guest_info && vm.guest_info.ip_address) || vm.ip_address || '';
            return (
                <CrNcKv id="esxi-hw" label={t('crEsxiHwTitle')} rows={[
                    { k: 'os', label: t('esxiGuestOs'), value: vm.guest_OS || vm.guest_os || '' },
                    { k: 'cpu', label: t('crEsxiCpuRam'), value: [shape, mem].filter(Boolean).join(', ') },
                    { k: 'fw', label: t('firmware'), value: fw },
                    { k: 'ctrl', label: t('crEsxiController'), value: ctrl },
                    { k: 'net', label: t('crEsxiNetwork'), value: nics.length ? (
                        <span className="cr-esxi-lines">{nics.map(nc => <span key={nc.i}>{[nc.model, nc.network ? crFill(t('crEsxiOnNet'), { net: nc.network }) : ''].filter(Boolean).join(' ')}</span>)}</span>
                    ) : '' },
                    { k: 'disks', label: t('crEsxiDisks'), value: disks.length ? (
                        <span className="cr-esxi-lines">{disks.map((dk, i) => {
                            const b = dk.backing || {};
                            const size = Number(dk.capacity) > 0 ? crBytes(Number(dk.capacity)) : (dk.capacity_gb ? `${dk.capacity_gb} GB` : '');
                            return <span key={i}>{[dk.label || `${t('hardDisk')} ${i + 1}`, size, b.thin_provisioned ? t('crEsxiThin') : '', b.datastore || ''].filter(Boolean).join(', ')}</span>;
                        })}</span>
                    ) : '' },
                    { k: 'tools', label: t('crEsxiTools'), value: tools ? <span data-esxi-tools={tools}><CrBadge tone={tool ? tool[0] : 'neutral'}>{tool ? t(tool[1]) : tools}</CrBadge></span> : '' },
                    ip && { k: 'ip', label: t('ipAddress'), value: ip, mono: true },
                    { k: 'hwv', label: t('crEsxiHwVersion'), value: hw.version || '', mono: true },
                ]} />
            );
        }

        // a name for a snapshot taken before a migration, with the date and time it is made
        function crEsxiSnapName(t) {
            const d = new Date();
            const two = (v) => String(v).padStart(2, '0');
            const stamp = `${d.getFullYear()}${two(d.getMonth() + 1)}${two(d.getDate())}-${two(d.getHours())}${two(d.getMinutes())}`;
            return crFill(t('crEsxiSnapDefault'), { stamp });
        }

        function CrEsxiSnapDialog({ guest, busy, onCancel, onCreate }) {
            const { t } = useTranslation();
            const [name, setName] = useState(() => crEsxiSnapName(t));
            const [desc, setDesc] = useState('');
            return (
                <CrUpdDialog id="esxi-snap" sticky title={crFill(t('crEsxiSnapNewTitle'), { name: guest })} sub={t('crEsxiSnapNewSub')} busy={busy} onCancel={onCancel}
                    footer={(
                        <>
                            <CrButton onClick={onCancel} disabled={busy}>{t('cancel')}</CrButton>
                            <CrButton variant="primary" icon={<Icons.Camera />} onClick={() => onCreate(name.trim(), desc.trim())} disabled={busy || !name.trim()}
                                data-esxi-snap-create="">{busy ? t('crNcSaving') : t('createSnapshot')}</CrButton>
                        </>
                    )}>
                    <div className="cr-nc-form">
                        <CrNcField id="esxi-snap-name" label={t('snapshotName')} wide>
                            <input id="cr-nc-esxi-snap-name" className="cr-input" value={name} maxLength={80} onChange={e => setName(e.target.value)} data-esxi-snap-name="" />
                        </CrNcField>
                        <CrNcField id="esxi-snap-desc" label={t('description')} wide>
                            <textarea id="cr-nc-esxi-snap-desc" className="cr-input cr-esxi-textarea" rows={3} value={desc} onChange={e => setDesc(e.target.value)} data-esxi-snap-desc="" />
                        </CrNcField>
                    </div>
                </CrUpdDialog>
            );
        }

        // the snapshots of the guest as its host lists them; read when the guest opens and after a change
        function CrEsxiSnapshots({ esxi, id, name, making, setMaking }) {
            const { t } = useTranslation();
            const x = esxi;
            const [read, setRead] = useState(null);
            const [busy, setBusy] = useState(false);
            const [asking, setAsking] = useState(null);
            const seq = useRef(0);
            const fetcher = useRef(x.snapshots);
            fetcher.current = x.snapshots;
            // the guest open now: a change that ends after another guest opened does not read the old one's list
            const idNow = useRef(id);
            idNow.current = id;
            const load = () => {
                const n = ++seq.current;
                Promise.resolve(fetcher.current(id)).then(r => { if (n === seq.current) setRead(r || { error: t('unknown') }); });
            };
            useEffect(() => { setRead(null); load(); return () => { seq.current++; }; }, [id]);
            const create = async (snap, desc) => {
                setBusy(true);
                const ok = await x.snapshot(id, 'create', { name: snap, description: desc });
                setBusy(false);
                if (idNow.current !== id) return;
                if (ok) { setMaking(false); load(); }
            };
            const remove = async () => {
                setBusy(true);
                await x.snapshot(id, 'delete', { snapshot_id: asking.snapshot });
                setBusy(false);
                setAsking(null);
                if (idNow.current === id) load();
            };
            const list = read && Array.isArray(read.list) ? read.list : [];
            return (
                <CrPanel title={t('snapshots')} data-esxi-snaps={!read ? 'loading' : read.error ? 'error' : list.length}
                    actions={x.may.snapshot && read && !read.error ? (
                        <CrButton className="cr-btn-xs" icon={<Icons.Plus />} onClick={() => setMaking(true)} data-esxi-snap-add="">{t('crEsxiSnapAdd')}</CrButton>
                    ) : null}>
                    {!read ? <CrNcState id="esxi-snaps" kind="loading" />
                        : read.error ? <CrNcState id="esxi-snaps" kind="error" onRetry={() => { setRead(null); load(); }}>{crFill(t('crEsxiSnapsFailed'), { why: read.error })}</CrNcState>
                        : !list.length ? <p className="cr-vc-hint" data-esxi-snaps-none="">{t('crEsxiNoSnaps')}</p>
                        : (
                            <ul className="cr-esxi-snaplist">
                                {list.map(s => (
                                    <li key={s.snapshot || s.name} data-esxi-snap={s.snapshot || s.name}>
                                        <Icons.Camera className="w-3.5 h-3.5" />
                                        <span className="cr-esxi-snap-main">
                                            <span className="cr-strong">{s.name}</span>
                                            {s.description && <span className="cr-muted cr-esxi-snap-desc" title={s.description}>{s.description}</span>}
                                        </span>
                                        <span className="cr-muted cr-esxi-snap-when">{crEsxiWhen(s.create_time)}</span>
                                        {x.may.snapshot && s.snapshot && (
                                            <button type="button" className="cr-icon-btn cr-icon-danger" onClick={() => setAsking(s)}
                                                title={crFill(t('crEsxiSnapDelOne'), { name: s.name })} aria-label={crFill(t('crEsxiSnapDelOne'), { name: s.name })}
                                                data-esxi-snap-del={s.snapshot}>
                                                <span className="cr-ico" aria-hidden="true"><Icons.Trash /></span>
                                            </button>
                                        )}
                                    </li>
                                ))}
                            </ul>
                        )}
                    {making && <CrEsxiSnapDialog guest={name} busy={busy} onCancel={() => setMaking(false)} onCreate={create} />}
                    {asking && (
                        <CrNcConfirm id="esxi-snap-del" title={crFill(t('crEsxiSnapDelTitle'), { name: asking.name })} goLabel={t('deleteSnapshot')}
                            busy={busy} busyLabel={t('crEsxiDeleting')} onCancel={() => setAsking(null)} onConfirm={remove}>
                            <p>{crFill(t('crEsxiSnapDelText'), { guest: name })}</p>
                        </CrNcConfirm>
                    )}
                </CrPanel>
            );
        }

        // --- what changes the guest on the ESXi host: folded ------------------------------------------

        function CrEsxiChange({ esxi, id, vm, name, on }) {
            const { t } = useTranslation();
            const x = esxi;
            const [open, setOpen] = useState(false);
            // what the account may change here; a console is no change but opens from here as well
            const parts = [x.may.manage && 'cfg', x.may.manage && 'net', x.may.manage && 'boot', (x.may.manage || x.may.migrate || on) && 'ops'].filter(Boolean);
            if (!parts.length) return null;
            return (
                <div className="cr-vc-adv cr-esxi-fold" data-esxi-change={open ? 'open' : 'closed'}>
                    <button type="button" className="cr-vc-fold cr-vc-adv-head" aria-expanded={open} onClick={() => setOpen(o => !o)} data-esxi-change-toggle="">
                        {open ? <Icons.ChevronDown className="w-3.5 h-3.5" /> : <Icons.ChevronRight className="w-3.5 h-3.5" />}
                        <span>{t('crEsxiChangeTitle')}</span>
                        <span className="cr-vc-chip">{parts.length}</span>
                    </button>
                    {!open && <p className="cr-vc-hint cr-esxi-fold-hint">{x.may.manage ? t('crEsxiChangeHint') : t('crEsxiChangeHintFew')}</p>}
                    {open && (
                        <div className="cr-vc-adv-body">
                            {x.may.manage && !vm && (x.detailErr
                                ? <CrNcState id="esxi-change" kind="error" onRetry={() => x.readGuest(id)}>{crFill(t('crEsxiHwFailed'), { why: x.detailErr })}</CrNcState>
                                : <CrNcState id="esxi-change" kind="loading" />)}
                            {x.may.manage && vm && <CrEsxiConfig esxi={x} id={id} vm={vm} on={on} />}
                            {x.may.manage && vm && <CrEsxiNets esxi={x} id={id} vm={vm} />}
                            {x.may.manage && <CrEsxiBoot esxi={x} id={id} />}
                            {parts.includes('ops') && <CrEsxiGuestOps esxi={x} id={id} name={name} on={on} />}
                        </div>
                    )}
                </div>
            );
        }

        // CPU, memory, hot-add and notes; the dashboard keeps what was typed (one guest at a time) and saves only what differs
        function CrEsxiConfig({ esxi, id, vm, on }) {
            const { t } = useTranslation();
            const x = esxi;
            const now = x.cfgNow(vm);
            const e = x.cfgEdit || {};
            const val = (k) => (e[k] !== undefined ? e[k] : now[k]);
            const set = (k, v) => x.setCfgEdit(p => ({ ...p, [k]: v }));
            const onOff = (v) => (v ? t('crEsxiOn') : t('crEsxiOff'));
            const cpu = parseInt(val('cpu'), 10), mem = parseInt(val('memory'), 10);
            const rows = [
                e.cpu !== undefined && cpu > 0 && cpu !== now.cpu && { k: 'cpu', label: t('vcpus'), from: String(now.cpu || ''), to: String(cpu) },
                e.memory !== undefined && mem > 0 && mem !== now.memory && { k: 'memory', label: t('crEsxiMemMib'), from: String(now.memory || ''), to: String(mem) },
                e.cpu_hot_add !== undefined && e.cpu_hot_add !== now.cpu_hot_add && { k: 'cpu_hot_add', label: t('cpuHotAdd'), from: onOff(now.cpu_hot_add), to: onOff(e.cpu_hot_add) },
                e.memory_hot_add !== undefined && e.memory_hot_add !== now.memory_hot_add && { k: 'memory_hot_add', label: t('memoryHotAdd'), from: onOff(now.memory_hot_add), to: onOff(e.memory_hot_add) },
                e.notes !== undefined && e.notes !== now.notes && { k: 'notes', label: t('notes'), from: now.notes, to: e.notes },
            ].filter(Boolean);
            const bad = (e.cpu !== undefined && !(cpu > 0)) || (e.memory !== undefined && !(mem > 0));
            const changed = (k) => rows.some(r => r.k === k);
            return (
                <CrNcSection id="esxi-cfg" title={t('computeResources')} desc={t('crEsxiCfgDesc')} editing={rows.length > 0}
                    foot={rows.length > 0 || x.cfgSaving ? (
                        <CrNcEditBar id="esxi-cfg" count={rows.length} saving={x.cfgSaving} canSave={rows.length > 0 && !bad}
                            onCancel={() => x.setCfgEdit({})} onSave={() => x.saveCfg(id)}>
                            <CrNcChanges id="esxi-cfg" rows={rows} />
                        </CrNcEditBar>
                    ) : null}>
                    {on && <CrNcState id="esxi-cfg-on" kind="warning">{t('vmPoweredOnConfigWarning')}</CrNcState>}
                    <div className="cr-nc-form">
                        <CrNcField id="esxi-cpu" label={t('vcpus')} changed={changed('cpu')}>
                            <input id="cr-nc-esxi-cpu" type="number" min="1" max="128" className="cr-input" value={val('cpu') || ''}
                                onChange={ev => set('cpu', ev.target.value)} data-esxi-cfg="cpu" />
                        </CrNcField>
                        <CrNcField id="esxi-mem" label={t('crEsxiMemMib')} changed={changed('memory')}>
                            <input id="cr-nc-esxi-mem" type="number" min="256" step="256" className="cr-input" value={val('memory') || ''}
                                onChange={ev => set('memory', ev.target.value)} data-esxi-cfg="memory" />
                        </CrNcField>
                    </div>
                    <div className="cr-esxi-switches">
                        <CrCwToggle field="esxi-cpu-hot-add" checked={!!val('cpu_hot_add')} onChange={v => set('cpu_hot_add', v)} label={t('cpuHotAdd')} />
                        <CrCwToggle field="esxi-mem-hot-add" checked={!!val('memory_hot_add')} onChange={v => set('memory_hot_add', v)} label={t('memoryHotAdd')} />
                    </div>
                    <CrNcField id="esxi-notes" label={t('notes')} changed={changed('notes')} wide>
                        <textarea id="cr-nc-esxi-notes" className="cr-input cr-esxi-textarea" rows={3} value={val('notes') || ''}
                            placeholder={t('vmDescriptionNotesPlaceholder')} onChange={ev => set('notes', ev.target.value)} data-esxi-cfg="notes" />
                    </CrNcField>
                </CrNcSection>
            );
        }

        // the network of each NIC; one the detail sends without its device key cannot be told apart from
        // the first, so it is shown and not offered
        function CrEsxiNets({ esxi, id, vm }) {
            const { t } = useTranslation();
            const x = esxi;
            const nics = crEsxiNics(vm);
            const [pick, setPick] = useState({});
            const [saving, setSaving] = useState(false);
            const idNow = useRef(id);
            idNow.current = id;
            useEffect(() => setPick({}), [id]);
            const names = (x.networks || []).map(n => n && n.name).filter(Boolean);
            const netsRead = x.reads && x.reads.networks;
            const changes = nics.filter(n => n.key != null && pick[n.key] && pick[n.key] !== n.network);
            const save = async () => {
                setSaving(true);
                // what the host refused stays picked for another try, what it took goes
                const refused = {};
                for (const n of changes) { if (!(await x.setNet(id, n.key, pick[n.key]))) refused[n.key] = pick[n.key]; }
                setSaving(false);
                setPick(idNow.current === id ? refused : {});
            };
            if (!nics.length) return null;
            return (
                <CrNcSection id="esxi-net" title={t('networkAdapters')} desc={t('crEsxiNetDesc')} editing={changes.length > 0}
                    foot={changes.length > 0 ? (
                        <CrNcEditBar id="esxi-net" count={changes.length} saving={saving} canSave onCancel={() => setPick({})} onSave={save}>
                            <CrNcChanges id="esxi-net" rows={changes.map(n => ({ k: String(n.key), label: n.label || crFill(t('crEsxiNicN'), { n: n.i + 1 }), from: n.network, to: pick[n.key] }))} />
                        </CrNcEditBar>
                    ) : null}>
                    {netsRead && netsRead.error && <CrNcState id="esxi-net-read" kind="warning">{crFill(t('crEsxiNetsNotRead'), { why: netsRead.error })}</CrNcState>}
                    <div className="cr-nc-form">
                        {nics.map(n => {
                            const now = n.key != null && pick[n.key] ? pick[n.key] : n.network;
                            return (
                                <CrNcField key={n.i} id={`esxi-nic-${n.i}`} label={`${n.label || crFill(t('crEsxiNicN'), { n: n.i + 1 })}${n.model ? ` (${n.model})` : ''}`}
                                    changed={n.key != null && !!pick[n.key] && pick[n.key] !== n.network}
                                    hint={n.key == null ? t('crEsxiNicNoKey') : n.mac || undefined}>
                                    <select id={`cr-nc-esxi-nic-${n.i}`} className="cr-select" value={now} disabled={n.key == null || saving}
                                        onChange={ev => setPick(p => ({ ...p, [n.key]: ev.target.value }))} data-esxi-nic={n.key != null ? n.key : ''}>
                                        {[n.network, ...names.filter(v => v !== n.network)].filter(v => v !== '').map(v => <option key={v} value={v}>{v}</option>)}
                                        {!n.network && <option value="">{t('currentNetwork')}</option>}
                                    </select>
                                </CrNcField>
                            );
                        })}
                    </div>
                </CrNcSection>
            );
        }

        // the boot order: the host does not report the one it has, Set writes the one shown
        function CrEsxiBoot({ esxi, id }) {
            const { t } = useTranslation();
            const x = esxi;
            const [order, setOrder] = useState(['disk', 'cdrom', 'net']);
            const [saving, setSaving] = useState(false);
            useEffect(() => setOrder(['disk', 'cdrom', 'net']), [id]);
            const label = { disk: t('hardDisk'), cdrom: t('cdrom'), net: t('networkPxe') };
            const move = (i, d) => setOrder(o => { const n = o.slice(); [n[i], n[i + d]] = [n[i + d], n[i]]; return n; });
            const save = async () => { setSaving(true); await x.setBoot(id, order); setSaving(false); };
            return (
                <CrNcSection id="esxi-boot" title={t('bootOrder')} desc={t('crEsxiBootDesc')}
                    actions={<CrButton onClick={save} disabled={saving} data-esxi-boot-save="">{saving ? t('crNcSaving') : t('crEsxiBootSet')}</CrButton>}>
                    <ol className="cr-esxi-boot">
                        {order.map((k, i) => (
                            <li key={k} data-esxi-boot={k}>
                                <span className="cr-esxi-boot-n">{i + 1}</span>
                                <span className="cr-esxi-boot-label">{label[k]}</span>
                                <button type="button" className="cr-icon-btn" disabled={i === 0 || saving} onClick={() => move(i, -1)}
                                    title={crFill(t('crEsxiMoveUp'), { item: label[k] })} aria-label={crFill(t('crEsxiMoveUp'), { item: label[k] })}>
                                    <span className="cr-ico" aria-hidden="true"><Icons.ChevronUp /></span>
                                </button>
                                <button type="button" className="cr-icon-btn" disabled={i === order.length - 1 || saving} onClick={() => move(i, 1)}
                                    title={crFill(t('crEsxiMoveDown'), { item: label[k] })} aria-label={crFill(t('crEsxiMoveDown'), { item: label[k] })}>
                                    <span className="cr-ico" aria-hidden="true"><Icons.ChevronDown /></span>
                                </button>
                            </li>
                        ))}
                    </ol>
                </CrNcSection>
            );
        }

        // a new name for the guest or its clone
        // fresh: the name offered is a proposal (a clone's) that may go as it is; a rename needs another one
        function CrEsxiNameDialog({ id, title, sub, initial, fresh, goLabel, onCancel, onGo }) {
            const { t } = useTranslation();
            const [name, setName] = useState(initial || '');
            const [busy, setBusy] = useState(false);
            const can = !!name.trim() && (fresh || name.trim() !== initial);
            const go = async () => {
                setBusy(true);
                const ok = await onGo(name.trim());
                if (!ok) setBusy(false);
            };
            return (
                <CrUpdDialog id={`esxi-${id}`} sticky title={title} sub={sub} busy={busy} onCancel={onCancel}
                    footer={(
                        <>
                            <CrButton onClick={onCancel} disabled={busy}>{t('cancel')}</CrButton>
                            <CrButton variant="primary" onClick={go} disabled={busy || !can} data-esxi-name-go={id}>
                                {busy ? t('crNcSaving') : goLabel}
                            </CrButton>
                        </>
                    )}>
                    <div className="cr-nc-form">
                        <CrNcField id={`esxi-${id}-name`} label={t('name')} wide>
                            <input id={`cr-nc-esxi-${id}-name`} className="cr-input" value={name} maxLength={80} onChange={e => setName(e.target.value)}
                                onKeyDown={e => { if (e.key === 'Enter' && can && !busy) go(); }} data-esxi-name={id} />
                        </CrNcField>
                    </div>
                </CrUpdDialog>
            );
        }

        function CrEsxiGuestOps({ esxi, id, name, on }) {
            const { t } = useTranslation();
            const x = esxi;
            const [dlg, setDlg] = useState(null);
            const [typed, setTyped] = useState('');
            const [busy, setBusy] = useState(false);
            useEffect(() => { setDlg(null); setBusy(false); }, [id]);
            // the console of a guest that runs; a standby that does not serve users links the active instead (#625)
            const cons = on && (x.consolesElsewhere
                ? <HaOnActiveLink className="cr-btn" iconClass="w-3.5 h-3.5" />
                : <CrButton icon={<Icons.Terminal />} onClick={() => x.console(id)} data-esxi-console="">{t('vmwareConsoleVmrc')}</CrButton>);
            const del = async () => {
                setBusy(true);
                const ok = await x.del(id);
                if (!ok) setBusy(false);
            };
            return (
                <CrNcSection id="esxi-ops" title={t('crEsxiOpsTitle')} desc={t('crEsxiOpsDesc')}>
                    {(x.may.manage || x.may.migrate || cons) && (
                        <div className="cr-esxi-ops">
                            {x.may.manage && <CrButton icon={<Icons.Edit />} onClick={() => setDlg('rename')} data-esxi-rename="">{t('rename')}</CrButton>}
                            {x.may.migrate && <CrButton icon={<Icons.Copy />} onClick={() => setDlg('clone')} data-esxi-clone="">{t('clone')}</CrButton>}
                            {cons}
                        </div>
                    )}
                    {x.may.manage && (
                        <CrNcDanger id="esxi-delete" title={t('deleteVm')} desc={on ? t('crEsxiDeleteOn') : t('crEsxiDeleteDesc')}>
                            <CrButton variant="danger" icon={<Icons.Trash />} disabled={on} onClick={() => { setTyped(''); setDlg('delete'); }} data-esxi-delete="">{t('deleteVm')}</CrButton>
                        </CrNcDanger>
                    )}
                    {dlg === 'rename' && (
                        <CrEsxiNameDialog id="rename" title={crFill(t('crEsxiRenameTitle'), { name })} sub={t('crEsxiRenameSub')} initial={name}
                            goLabel={t('rename')} onCancel={() => setDlg(null)}
                            onGo={async (v) => { const ok = await x.rename(id, v); if (ok) setDlg(null); return ok; }} />
                    )}
                    {dlg === 'clone' && (
                        <CrEsxiNameDialog id="clone" title={crFill(t('crEsxiCloneTitle'), { name })} sub={t('crEsxiCloneSub')} initial={`${name}-clone`} fresh
                            goLabel={t('clone')} onCancel={() => setDlg(null)}
                            onGo={async (v) => { const ok = await x.clone(id, v); if (ok) setDlg(null); return ok; }} />
                    )}
                    {dlg === 'delete' && (
                        <CrNcConfirm id="esxi-delete" title={crFill(t('crEsxiDeleteTitle'), { name })} goLabel={t('deleteVm')} busy={busy} busyLabel={t('crEsxiDeleting')}
                            goDisabled={typed !== name} onCancel={() => setDlg(null)} onConfirm={del}>
                            <p>{t('crEsxiDeleteText')}</p>
                            <CrNcField id="esxi-delete-name" label={crFill(t('crEsxiTypeName'), { name })} wide>
                                <input id="cr-nc-esxi-delete-name" className="cr-input" value={typed} onChange={e => setTyped(e.target.value)}
                                    autoComplete="off" spellCheck={false} data-esxi-delete-name="" />
                            </CrNcField>
                        </CrNcConfirm>
                    )}
                </CrNcSection>
            );
        }
