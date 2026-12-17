        // ═══════════════════════════════════════════════════════════
        // Corporate Redesigned: the Source tab of the ESXi page and the connection dialog - LW Dec 2026
        // The Source tab shows what the ESXi host reports, one panel each: its hosts, its datastores (a row
        // opens to the guests stored on it), its networks, its clusters where it has any, and the recent
        // ESXi events. The migration wizard reads the datastores and offers the networks for each NIC, the
        // rest is there to find one's way. A panel whose read failed says so with the server's words and
        // Retry, never as an empty list. DRS and HA of a cluster are ESXi management: folded away, like
        // what changes a guest in its panel.
        // The connection dialog is the one way to add or change an ESXi host: the + of the sidebar, the
        // Connection button of the page and the ESXi tab of Add cluster open it. What is typed into it,
        // the password too, stays in the dialog and goes with the request that needs it.
        // ═══════════════════════════════════════════════════════════

        // the state of a host as the host reports it (SOAP says NOTRESPONDING, REST NOT_RESPONDING)
        const CR_ES_HOST = { CONNECTED: ['success', 'crEsxiConnected'], DISCONNECTED: ['error', 'crEsxiSrcDisconnected'],
                             NOTRESPONDING: ['error', 'crEsxiSrcNotResponding'] };
        // the kinds of network by the class or the REST type the host sends
        const CR_ES_NET = { Network: 'crEsxiNetStandard', STANDARD_PORTGROUP: 'crEsxiNetStandard',
                            DistributedVirtualPortgroup: 'crEsxiNetDistributed', DISTRIBUTED_PORTGROUP: 'crEsxiNetDistributed',
                            OpaqueNetwork: 'crEsxiNetOpaque', OPAQUE_NETWORK: 'crEsxiNetOpaque' };
        // DRS automation: the host reports FULLYAUTOMATED (SOAP) or FULLY_AUTOMATED (REST), the route takes the latter
        const CR_ES_DRS = { FULLYAUTOMATED: ['FULLY_AUTOMATED', 'fullyAutomated'], PARTIALLYAUTOMATED: ['PARTIALLY_AUTOMATED', 'partiallyAutomated'],
                            MANUAL: ['MANUAL', 'manual'] };
        const crEsDrs = (v) => CR_ES_DRS[String(v || 'MANUAL').toUpperCase().replace(/_/g, '')] || CR_ES_DRS.MANUAL;
        // the audit actions of the ESXi area in words; one this list does not know shows as it is stored
        const CR_ES_EVENT = {
            'vmware.added': 'crEsxiEvAdded', 'vmware.updated': 'crEsxiEvUpdated', 'vmware.deleted': 'crEsxiEvDeleted',
            'vmware.vm.start': 'crEsxiEvStart', 'vmware.vm.stop': 'crEsxiEvStop', 'vmware.vm.suspend': 'crEsxiEvSuspend',
            'vmware.vm.reset': 'crEsxiEvReset', 'vmware.vm.config': 'crEsxiEvConfig', 'vmware.vm.network': 'crEsxiEvNetwork',
            'vmware.vm.cloned': 'crEsxiEvCloned', 'vmware.vm.renamed': 'crEsxiEvRenamed', 'vmware.vm.deleted': 'crEsxiEvGuestDeleted',
            'vmware.snapshot.created': 'snapshotCreated', 'vmware.snapshot.deleted': 'snapshotDeleted',
            'vmware.cluster.drs': 'crEsxiEvDrs', 'vmware.cluster.ha': 'crEsxiEvHa',
            'vmware.console.accessed': 'crEsxiEvConsole', 'vmware.console.denied': 'crEsxiEvConsoleDenied',
            'vmware.migration.started': 'crEsxiEvMigStarted', 'vmware.migration.completed': 'crEsxiEvMigDone',
            'vmware.migration.failed': 'crEsxiEvMigFailed', 'vmware.migration.cutover_confirmed': 'cutoverConfirmed',
            'vmware.migration.cutover_cancelled': 'crEsxiEvSwitchCancel', 'vmware.guest_login.failed': 'crEsxiEvLoginFailed',
            'vmware.bulk_migration.started': 'crEsxiEvBulkStarted', 'vmware.bulk_migration.finished': 'crEsxiEvBulkDone',
            'vmware.bulk_migration.cancelled': 'crEsxiEvBulkCancelled',
        };
        // the actions that say something went wrong get the colour of an error
        const CR_ES_EVENT_BAD = ['vmware.console.denied', 'vmware.migration.failed', 'vmware.guest_login.failed'];
        const crEsBytes = (v) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? crBytes(n) : ''; };

        // --- the Source tab --------------------------------------------------------------------------

        // A read of one list: still out, failed (with the server's words and Retry) or done. The hooks
        // are the ones of Modern's views (EsxiReadState in dashboard.js)
        function CrEsSrcPanel({ kind, title, count, read, onRetry, aside, children, ...rest }) {
            const { t } = useTranslation();
            const state = !read ? 'loading' : read.error ? 'error' : 'ok';
            return (
                <CrPanel className="cr-esxi-flushpanel cr-esxi-srcpanel" data-esxi-read={kind} data-esxi-read-state={state} {...rest}
                    title={<>{title}{state === 'ok' && count != null && <span className="cr-esxi-tabn">{count}</span>}</>}
                    actions={aside}>
                    {state === 'error' ? (
                        <CrNcState id={`esxi-src-${kind}`} kind="error" onRetry={onRetry}>
                            <span className="cr-strong">{t('crLoadFailed')}</span>
                            <span className="cr-esxi-wrap cr-esxi-block" data-esxi-read-message="">{read.error}</span>
                        </CrNcState>
                    ) : children}
                </CrPanel>
            );
        }

        function CrEsxiSource({ esxi }) {
            const { t } = useTranslation();
            const x = esxi;
            const reads = x.reads || {};
            const clusters = Array.isArray(x.clusters) ? x.clusters : [];
            // a host with no clusters (a single ESXi host) has no panel for them; a read that failed has one
            const showClusters = !(reads.clusters && reads.clusters.ok && !clusters.length);
            return (
                <div className="cr-esxi-source" data-esxi-source-tab="">
                    <p className="cr-sb-fine cr-esxi-foot"><Icons.Info className="w-3.5 h-3.5" /><span>{t('crEsxiSourceHint')}</span></p>
                    <CrEsSrcHosts esxi={x} />
                    <CrEsSrcDatastores esxi={x} />
                    <div className={showClusters ? 'cr-esxi-srcpair' : undefined}>
                        <CrEsSrcNetworks esxi={x} />
                        {showClusters && <CrEsSrcClusters esxi={x} />}
                    </div>
                    {x.sees.events && <CrEsxiEvents esxi={x} />}
                </div>
            );
        }

        function CrEsSrcHosts({ esxi }) {
            const { t } = useTranslation();
            const x = esxi;
            const read = x.reads && x.reads.hosts;
            const hosts = Array.isArray(x.hosts) ? x.hosts : [];
            const vmsRead = x.reads && x.reads.vms;
            // the guest list names no host: its count belongs to the one host a single ESXi host has
            const guests = (h) => (h.vm_count != null ? h.vm_count : hosts.length === 1 && vmsRead && vmsRead.ok ? (x.vms || []).length : null);
            const state = (h) => {
                if (h.maintenance || h.in_maintenance_mode) return ['warning', t('maintenance')];
                if (/STANDBY/.test(String(h.power_state || '').toUpperCase())) return ['neutral', t('crEsxiSrcStandby')];
                const s = CR_ES_HOST[String(h.connection_state || '').toUpperCase().replace(/_/g, '')];
                return s ? [s[0], t(s[1])] : ['neutral', h.connection_state || '-'];
            };
            const mem = (h) => (h.memory_bytes ? crEsBytes(h.memory_bytes) : h.memory_gb ? crEsBytes(h.memory_gb * 1024 ** 3) : '');
            const cols = [
                { key: 'state', label: t('crEsxiColState'), width: 130, sortValue: h => state(h)[1],
                  render: h => { const [tone, word] = state(h); return <span data-esxi-host-state={h.connection_state || ''}><CrBadge tone={tone}>{word}</CrBadge></span>; } },
                { key: 'name', label: t('name'), flex: true, min: 180, sortValue: h => h.name || '', render: h => <span className="cr-strong">{h.name || h.host}</span> },
                hosts.some(h => h.model) && { key: 'model', label: t('model'), width: 220, sortValue: h => h.model || '', render: h => h.model || '' },
                { key: 'cpu', label: t('cpu'), width: 110, align: 'right', sortValue: h => Number(h.cpu_cores || h.num_cpu_cores) || null,
                  render: h => { const n = h.cpu_cores || h.num_cpu_cores; return n ? `${n} ${t('cpuCoresUnit')}` : <CrNcMissing />; } },
                { key: 'mem', label: t('crEsxiColRam'), width: 110, align: 'right', sortValue: h => Number(h.memory_bytes) || Number(h.memory_gb) || null,
                  render: h => mem(h) || <CrNcMissing /> },
                hosts.some(h => guests(h) != null) && { key: 'guests', label: t('crEsxiTabGuests'), width: 90, align: 'right',
                  sortValue: h => guests(h), render: h => (guests(h) != null ? guests(h) : '') },
            ].filter(Boolean);
            return (
                <CrEsSrcPanel kind="hosts" title={t('esxiHostsTab')} count={hosts.length} read={read} onRetry={() => x.readList('hosts')}>
                    <CrTable id="esxi-src-hosts" columns={cols} rows={hosts} rowKey={h => h.host || h.host_id || h.name} ariaLabel={t('esxiHostsTab')}
                        loading={!read} emptyText={t('noHostsFound')} columnMenu={false} showCount={false} initialSort={{ key: 'name', dir: 'asc' }}
                        rowAttrs={h => ({ 'data-esxi-src-host': h.host || h.name })} />
                </CrEsSrcPanel>
            );
        }

        // a datastore opens to the guests stored on it, read when it opens (the list itself does not name them)
        function CrEsSrcDatastores({ esxi }) {
            const { t } = useTranslation();
            const x = esxi;
            const read = x.reads && x.reads.datastores;
            const list = Array.isArray(x.datastores) ? x.datastores : [];
            const [open, setOpen] = useState({});
            // per datastore: undefined while out, {data} or {error}
            const [detail, setDetail] = useState({});
            const seq = useRef({});
            const reader = useRef(x.dsDetail);
            reader.current = x.dsDetail;
            const keyOf = (ds) => ds.datastore || ds.datastore_id || ds.name;
            const load = (k) => {
                const n = (seq.current[k] || 0) + 1;
                seq.current[k] = n;
                setDetail(d => ({ ...d, [k]: undefined }));
                Promise.resolve(reader.current(k)).then(r => { if (seq.current[k] === n) setDetail(d => ({ ...d, [k]: r || { error: t('unknown') } })); });
            };
            const flip = (ds) => {
                const k = keyOf(ds);
                const on = !open[k];
                setOpen(o => ({ ...o, [k]: on }));
                if (on && !(detail[k] && detail[k].data)) load(k);
            };
            const pct = (ds) => (Number(ds.capacity) > 0 && Number.isFinite(Number(ds.free_space)) ? (1 - Number(ds.free_space) / Number(ds.capacity)) * 100 : null);
            const guestsOf = (k) => (detail[k] && detail[k].data && Array.isArray(detail[k].data.vms) ? detail[k].data.vms : null);
            const cols = [
                { key: 'name', label: t('name'), flex: true, min: 180, sortValue: ds => ds.name || '',
                  render: ds => (
                      <span className="cr-esxi-cell">
                          <span className="cr-esxi-chev" aria-hidden="true">{open[keyOf(ds)] ? <Icons.ChevronDown /> : <Icons.ChevronRight />}</span>
                          <span className="cr-strong cr-esxi-cut">{ds.name}</span>
                      </span>
                  ) },
                { key: 'type', label: t('type'), width: 100, sortValue: ds => ds.type || '', render: ds => ds.type || '' },
                { key: 'use', label: t('usedSpace'), width: 170, sortValue: pct,
                  render: ds => <CrMeter value={pct(ds)} tone={crStoreTone(pct(ds))} /> },
                { key: 'free', label: t('freeSpace'), width: 110, align: 'right', mono: true, sortValue: ds => Number(ds.free_space) || null,
                  render: ds => crEsBytes(ds.free_space) || <CrNcMissing /> },
                { key: 'cap', label: t('capacity'), width: 110, align: 'right', mono: true, sortValue: ds => Number(ds.capacity) || null,
                  render: ds => crEsBytes(ds.capacity) || <CrNcMissing /> },
                { key: 'guests', label: t('crEsxiTabGuests'), width: 90, align: 'right', sortValue: ds => (guestsOf(keyOf(ds)) || []).length,
                  render: ds => { const g = guestsOf(keyOf(ds)); return g ? g.length : <span className="cr-muted" title={t('crEsxiSrcDsAsk')}>-</span>; } },
            ];
            return (
                <CrEsSrcPanel kind="datastores" title={t('datastores')} count={list.length} read={read} onRetry={() => x.readList('datastores')}
                    aside={read && read.ok && list.length > 0 ? <span className="cr-sb-fine cr-esxi-aside">{t('crEsxiSrcDsAsk')}</span> : null}>
                    <CrTable id="esxi-src-ds" columns={cols} rows={list} rowKey={keyOf} ariaLabel={t('datastores')}
                        loading={!read} emptyText={t('noDatastores')} columnMenu={false} showCount={false} initialSort={{ key: 'name', dir: 'asc' }}
                        onRowClick={flip} expanded={open} renderExpanded={ds => <CrEsSrcDsGuests esxi={x} ds={ds} read={detail[keyOf(ds)]} onRetry={() => load(keyOf(ds))} />}
                        rowAttrs={ds => ({ 'data-esxi-src-ds': keyOf(ds), 'aria-expanded': !!open[keyOf(ds)] })} />
                </CrEsSrcPanel>
            );
        }

        function CrEsSrcDsGuests({ esxi, ds, read, onRetry }) {
            const { t } = useTranslation();
            const x = esxi;
            let body;
            if (!read) body = <CrNcState id="esxi-src-ds-guests" kind="loading" />;
            else if (read.error) body = <CrNcState id="esxi-src-ds-guests" kind="error" onRetry={onRetry}>{crFill(t('crEsxiSrcDsFailed'), { why: read.error })}</CrNcState>;
            else {
                const d = read.data || {};
                const vms = Array.isArray(d.vms) ? d.vms : [];
                const hosts = (Array.isArray(d.hosts) ? d.hosts : []).map(h => h && h.name).filter(Boolean);
                const known = (id) => (x.vms || []).find(v => String(crEsxiId(v)) === String(id)) || null;
                body = (
                    <>
                        {hosts.length > 0 && (
                            <p className="cr-sb-fine cr-esxi-dsline">
                                {crFill(t('crEsxiSrcDsHosts'), { hosts: hosts.join(', ') })}{d.multiple_host_access ? ` · ${t('shared')}` : ''}
                            </p>
                        )}
                        {!vms.length ? <p className="cr-vc-hint" data-esxi-src-ds-none="">{t('crEsxiSrcDsNone')}</p> : (
                            <ul className="cr-esxi-dsguests">
                                {vms.map(v => {
                                    const id = v.vm || v.vm_id || v.name;
                                    const row = known(id);
                                    const os = row ? (row.guest_OS || row.guest_os || '') : '';
                                    return (
                                        <li key={id} data-esxi-src-ds-guest={id}>
                                            <CrStateBadge state={crEsxiPower(row || v)} />
                                            <span className="cr-strong cr-esxi-cut">{v.name || id}</span>
                                            {os && <span className="cr-esxi-sub">{os}</span>}
                                            {row && (
                                                <button type="button" className="cr-esxi-link" onClick={() => { x.setTab('vms'); x.openGuest(crEsxiId(row)); }}
                                                    data-esxi-src-ds-open={id}>{t('crEsxiSrcShowGuest')}</button>
                                            )}
                                        </li>
                                    );
                                })}
                            </ul>
                        )}
                    </>
                );
            }
            return <div className="cr-esxi-dsbody" data-esxi-src-ds-body={ds.datastore || ds.name} onClick={e => e.stopPropagation()}>{body}</div>;
        }

        function CrEsSrcNetworks({ esxi }) {
            const { t } = useTranslation();
            const x = esxi;
            const read = x.reads && x.reads.networks;
            const nets = Array.isArray(x.networks) ? x.networks : [];
            const kind = (n) => { const k = CR_ES_NET[String(n.type || '').split('.').pop()]; return k ? t(k) : (n.type || ''); };
            const vlan = (n) => (n.vlan_id != null && n.vlan_id !== '' ? n.vlan_id : null);
            const cols = [
                { key: 'name', label: t('name'), width: 280, sortValue: n => n.name || '', render: n => <span className="cr-strong">{n.name}</span> },
                { key: 'type', label: t('type'), flex: true, min: 160, sortValue: kind, render: n => kind(n) },
                nets.some(n => vlan(n) != null) && { key: 'vlan', label: 'VLAN', width: 80, align: 'right', mono: true, sortValue: vlan,
                  render: n => (vlan(n) != null ? vlan(n) : '') },
            ].filter(Boolean);
            return (
                <CrEsSrcPanel kind="networks" title={t('esxiNetworksTab')} count={nets.length} read={read} onRetry={() => x.readList('networks')}
                    aside={read && read.ok && nets.length > 0 ? <span className="cr-sb-fine cr-esxi-aside">{t('crEsxiSrcNetHint')}</span> : null}>
                    <CrTable id="esxi-src-nets" columns={cols} rows={nets} rowKey={n => n.network || n.network_id || n.name} ariaLabel={t('esxiNetworksTab')}
                        loading={!read} emptyText={t('noNetworks')} columnMenu={false} showCount={false} initialSort={{ key: 'name', dir: 'asc' }}
                        maxHeight={320} rowAttrs={n => ({ 'data-esxi-src-net': n.name })} />
                </CrEsSrcPanel>
            );
        }

        // the clusters of a management server with DRS and HA; switching them is folded away
        function CrEsSrcClusters({ esxi }) {
            const { t } = useTranslation();
            const x = esxi;
            const read = x.reads && x.reads.clusters;
            const list = Array.isArray(x.clusters) ? x.clusters : [];
            const [fold, setFold] = useState(false);
            const drsWord = (cl) => (cl.drs_enabled ? `${t('crEsxiOn')}, ${t(crEsDrs(cl.drs_automation)[1])}` : t('crEsxiOff'));
            const cols = [
                { key: 'name', label: t('name'), flex: true, min: 140, sortValue: c => c.name || '', render: c => <span className="cr-strong">{c.name}</span> },
                { key: 'hosts', label: t('esxiHostsTab'), width: 70, align: 'right', sortValue: c => Number(c.num_hosts) || 0, render: c => c.num_hosts || 0 },
                { key: 'cpu', label: t('cpu'), width: 90, align: 'right', mono: true, sortValue: c => Number(c.total_cpu) || null,
                  render: c => (Number(c.total_cpu) > 0 ? `${crEsxiNum(Number(c.total_cpu) / 1000)} GHz` : <CrNcMissing />) },
                { key: 'mem', label: t('crEsxiColRam'), width: 90, align: 'right', mono: true, sortValue: c => Number(c.total_memory) || null,
                  render: c => crEsBytes(c.total_memory) || <CrNcMissing /> },
                { key: 'drs', label: 'DRS', width: 190, sortValue: c => (c.drs_enabled ? 1 : 0), text: drsWord,
                  render: c => (
                      <span className="cr-esxi-cell" data-esxi-src-drs={c.drs_enabled ? 'on' : 'off'}>
                          <CrBadge tone={c.drs_enabled ? 'success' : 'neutral'}>{crEsxiCap(c.drs_enabled ? t('crEsxiOn') : t('crEsxiOff'))}</CrBadge>
                          {c.drs_enabled && <span className="cr-esxi-sub">{t(crEsDrs(c.drs_automation)[1])}</span>}
                      </span>
                  ) },
                { key: 'ha', label: 'HA', width: 80, sortValue: c => (c.ha_enabled ? 1 : 0),
                  render: c => <span data-esxi-src-ha={c.ha_enabled ? 'on' : 'off'}><CrBadge tone={c.ha_enabled ? 'success' : 'neutral'}>{crEsxiCap(c.ha_enabled ? t('crEsxiOn') : t('crEsxiOff'))}</CrBadge></span> },
            ];
            return (
                <CrEsSrcPanel kind="clusters" title={t('esxiClustersTab')} count={list.length} read={read} onRetry={() => x.readList('clusters')}>
                    <CrTable id="esxi-src-clusters" columns={cols} rows={list} rowKey={c => c.cluster || c.name} ariaLabel={t('esxiClustersTab')}
                        loading={!read} emptyText={t('noComputeClusters')} columnMenu={false} showCount={false} initialSort={{ key: 'name', dir: 'asc' }}
                        rowAttrs={c => ({ 'data-esxi-src-cluster': c.cluster || c.name })} />
                    {x.may.cluster && list.length > 0 && (
                        <div className="cr-vc-adv cr-esxi-fold cr-esxi-srcfold" data-esxi-cluster-change={fold ? 'open' : 'closed'}>
                            <button type="button" className="cr-vc-fold cr-vc-adv-head" aria-expanded={fold} onClick={() => setFold(o => !o)} data-esxi-cluster-change-toggle="">
                                {fold ? <Icons.ChevronDown className="w-3.5 h-3.5" /> : <Icons.ChevronRight className="w-3.5 h-3.5" />}
                                <span>{t('crEsxiChangeTitle')}</span>
                            </button>
                            {!fold && <p className="cr-vc-hint cr-esxi-fold-hint">{t('crEsxiSrcClusterHint')}</p>}
                            {fold && (
                                <div className="cr-vc-adv-body">
                                    <ul className="cr-esxi-clsws">
                                        {list.map(cl => <CrEsSrcClusterSwitches key={cl.cluster || cl.name} esxi={x} cl={cl} />)}
                                    </ul>
                                </div>
                            )}
                        </div>
                    )}
                </CrEsSrcPanel>
            );
        }

        // one cluster in a row: DRS with its automation, HA; a switch sends at once and waits for the answer
        function CrEsSrcClusterSwitches({ esxi, cl }) {
            const { t } = useTranslation();
            const x = esxi;
            const [busy, setBusy] = useState(false);
            const id = cl.cluster || cl.name;
            const field = String(id).replace(/[^A-Za-z0-9_-]/g, '-');
            const mode = crEsDrs(cl.drs_automation)[0];
            const go = async (fn) => { setBusy(true); await fn(); setBusy(false); };
            return (
                <li className="cr-esxi-clsw" data-esxi-cluster-switches={id}>
                    <span className="cr-strong cr-esxi-cut" title={cl.name}>{cl.name}</span>
                    <span className="cr-esxi-clsw-drs">
                        <CrCwToggle field={`esxi-drs-${field}`} checked={!!cl.drs_enabled} disabled={busy} label="DRS" tip={t('drsFullName')}
                            hook={{ 'data-esxi-drs': id }} onChange={v => go(() => x.drs(id, v, v ? 'FULLY_AUTOMATED' : mode))} />
                        <select className="cr-select cr-esxi-clsw-mode" value={mode} disabled={busy || !cl.drs_enabled} aria-label={t('crEsxiSrcAutomation')}
                            title={t('crEsxiSrcAutomation')} onChange={e => go(() => x.drs(id, true, e.target.value))} data-esxi-drs-mode={id}>
                            <option value="FULLY_AUTOMATED">{t('fullyAutomated')}</option>
                            <option value="PARTIALLY_AUTOMATED">{t('partiallyAutomated')}</option>
                            <option value="MANUAL">{t('manual')}</option>
                        </select>
                    </span>
                    <CrCwToggle field={`esxi-ha-${field}`} checked={!!cl.ha_enabled} disabled={busy} label="HA" tip={t('haFullName')}
                        hook={{ 'data-esxi-ha': id }} onChange={v => go(() => x.ha(id, v))} />
                    <span className="cr-esxi-clsw-busy">{busy && <span className="cr-spinner" role="status" aria-label={t('crNcSaving')} />}</span>
                </li>
            );
        }

        // the ESXi entries of the audit log (of every host), the action in words, the stored name in its title
        function CrEsxiEvents({ esxi }) {
            const { t } = useTranslation();
            const x = esxi;
            const read = x.eventsRead;
            // the server reads only the ESXi actions (?action=)
            const list = (Array.isArray(x.events) ? x.events : []).filter(Boolean).slice(0, 50).map((e, i) => ({ ...e, _k: i }));
            const word = (e) => (CR_ES_EVENT[e.action] ? t(CR_ES_EVENT[e.action]) : (e.action || ''));
            const cols = [
                { key: 'when', label: t('crEsxiEvWhen'), width: 150, sortValue: e => crEsxiMs(e.timestamp), render: e => <span className="cr-muted">{e.timestamp ? crFmtDate(e.timestamp) : ''}</span> },
                { key: 'user', label: t('user'), width: 120, render: e => e.user || 'system' },
                { key: 'action', label: t('crEsxiEvAction'), width: 260, sortValue: word, text: word,
                  render: e => <span className={CR_ES_EVENT_BAD.includes(e.action) ? 'cr-esxi-why-bad' : undefined} title={e.action || ''} data-esxi-event={e.action || ''}>{word(e)}</span> },
                { key: 'details', label: t('details'), flex: true, min: 200, render: e => <span className="cr-muted" title={e.details || ''}>{e.details || ''}</span> },
            ];
            return (
                <CrPanel title={t('recentEsxiEvents')} className="cr-esxi-flushpanel" data-esxi-events={!read ? 'loading' : read.error ? 'error' : list.length}
                    actions={<CrButton variant="ghost" className="cr-btn-xs" icon={<Icons.RotateCw />} onClick={x.readEvents} data-esxi-events-reload="">{t('refresh')}</CrButton>}>
                    {read && read.error ? <CrNcState id="esxi-events" kind="error" onRetry={x.readEvents}>{crFill(t('crEsxiEventsFailed'), { why: read.error })}</CrNcState>
                        : <CrTable id="esxi-events" columns={cols} rows={list} rowKey={e => e._k} ariaLabel={t('recentEsxiEvents')}
                            loading={!read} emptyText={t('noEsxiEventsHint')} maxHeight={300} columnMenu={false} showCount={false}
                            initialSort={{ key: 'when', dir: 'desc' }} />}
                </CrPanel>
            );
        }

        // --- the connection dialog ---------------------------------------------------------------------

        // the sidebar of an account that may add an ESXi host and has none yet: the way to the first one
        function CrEsxiConnectEntry({ onOpen }) {
            const { t } = useTranslation();
            return (
                <button type="button" className="cr-esxi-sb-entry" onClick={onOpen} data-esxi-connect-first="">
                    <span className="cr-ico" aria-hidden="true"><Icons.Plus /></span>
                    <span className="cr-esxi-sb-name">{t('crEsxiConnAddTitle')}</span>
                </button>
            );
        }

        const crEsConnStart = (srv) => ({
            name: (srv && srv.name) || '', host: (srv && srv.host) || '', port: String((srv && srv.port) || 443),
            username: (srv && srv.username) || 'root', password: '', ssl_verify: !!(srv && srv.ssl_verify), notes: (srv && srv.notes) || '',
        });

        // server: the host to change, none to add one. prefill: an address to start from (the import storage
        // of a node offers its host). testNow: the menu of the page asked for a test, run it at once
        function CrEsxiConnect({ server, prefill, testNow, onSave, onTest, onClose }) {
            const { t } = useTranslation();
            const editing = !!server;
            const [f, setF] = useState(() => ({ ...crEsConnStart(server), ...(prefill || {}) }));
            const [tried, setTried] = useState(false);
            const [busy, setBusy] = useState(false);
            const [failed, setFailed] = useState('');
            // the last test: {busy}, {ok, info, stored} or {error}. An edit drops it, and the answer of a test
            // that was out then says nothing about the fields as they are now
            const [test, setTest] = useState(null);
            const testSeq = useRef(0);
            const set = (k, v) => { setF(p => ({ ...p, [k]: v })); setFailed(''); testSeq.current++; setTest(null); };
            const trim = (v) => String(v == null ? '' : v).trim();
            const start = crEsConnStart(server);
            // the server refuses a stored password for a new address (it would go to the new host)
            const moved = editing && (trim(f.host) !== trim(start.host) || trim(f.port) !== trim(start.port));
            // what the stored login can test: the same address, user and certificate check as stored
            const asStored = editing && !trim(f.password) && !moved && trim(f.username) === trim(start.username) && f.ssl_verify === start.ssl_verify;
            const errs = {};
            if (!trim(f.host)) errs.host = t('crEsxiConnNeedHost');
            if (!/^\d+$/.test(trim(f.port)) || Number(f.port) < 1 || Number(f.port) > 65535) errs.port = crFill(t('crEsxiConnPortBad'), { min: 1, max: 65535 });
            if (!trim(f.username)) errs.username = t('crEsxiConnNeedUser');
            if (!f.password && (!editing || moved)) errs.password = editing ? t('crEsxiConnPasswordAgain') : t('crEsxiConnNeedPw');
            const err = (k) => (tried ? errs[k] || '' : '');
            const body = () => ({ name: trim(f.name) || trim(f.host), host: trim(f.host), port: Number(trim(f.port)), username: trim(f.username),
                                  password: f.password, ssl_verify: !!f.ssl_verify, notes: f.notes });
            const runTest = async () => {
                setTried(true);
                if (!asStored && (errs.host || errs.port || errs.username || !f.password)) {
                    if (!f.password && !errs.password) setTest({ error: t('crEsxiConnTestNeedsPw') });
                    return;
                }
                const my = ++testSeq.current;
                setTest({ busy: true });
                const r = await onTest(body(), asStored ? server.id : null);
                if (my !== testSeq.current) return;
                setTest(r && r.ok ? { ok: true, info: r.info || null, stored: asStored } : { error: (r && r.error) || t('connectionFailed') });
            };
            useEffect(() => { if (testNow && editing) runTest(); }, []);
            const save = async () => {
                setTried(true);
                if (Object.keys(errs).length) return;
                setBusy(true);
                setFailed('');
                const r = await onSave(body());
                // a refusal keeps the dialog with what was typed; a save closes it from the dashboard
                if (!r || !r.ok) { setBusy(false); setFailed((r && r.error) || t('unknown')); }
            };
            const ctl = (k, base) => ({ className: `${base}${err(k) ? ' cr-vc-invalid' : ''}`, 'aria-invalid': err(k) ? 'true' : undefined,
                                        'aria-describedby': err(k) ? `cr-es-conn-${k}-err` : undefined });
            const fieldErr = (k) => (err(k) ? <p id={`cr-es-conn-${k}-err`} className="cr-vc-error" role="alert" data-esxi-conn-error={k}>{err(k)}</p> : null);
            const ver = test && test.ok && test.info && test.info.version
                ? crFill(t('crEsxiConnVersion'), { version: test.info.version, build: test.info.build || '-' }) : '';
            const name = (server && (server.name || server.host)) || '';
            return (
                <CrUpdDialog id="esxi-connect" sticky busy={busy} onCancel={onClose}
                    title={editing ? crFill(t('crEsxiConnEditTitle'), { name }) : t('crEsxiConnAddTitle')}
                    sub={editing ? `${start.host}:${start.port}` : t('crEsxiConnSub')}
                    footer={(
                        <>
                            <CrButton icon={<Icons.Plug />} onClick={runTest} disabled={busy || (test && test.busy)}
                                title={asStored ? t('crEsxiConnTestStored') : undefined} data-esxi-conn-test="">
                                {test && test.busy ? t('crEsxiConnTesting') : t('crEsxiConnTest')}
                            </CrButton>
                            <span className="cr-cw-why" />
                            <CrButton onClick={onClose} disabled={busy} data-esxi-conn-cancel="">{t('cancel')}</CrButton>
                            <CrButton variant="primary" onClick={save} disabled={busy} data-esxi-conn-save="">
                                {busy ? (editing ? t('crNcSaving') : t('connecting')) : editing ? t('save') : t('crEsxiConnGo')}
                            </CrButton>
                        </>
                    )}>
                    <div className="cr-esxi-conn" data-esxi-connect={editing ? server.id : 'new'}>
                        <CrVcSection id="esxi-conn-host" title={t('host')}>
                            <div className="cr-vc-grid cr-esxi-conn-grid">
                                <CrVcField label={t('crEsxiAddress')} htmlFor="cr-es-conn-host">
                                    <input id="cr-es-conn-host" {...ctl('host', 'cr-input cr-vc-input')} value={f.host} spellCheck={false} autoComplete="off"
                                        placeholder={t('crEsxiImportHostPlaceholder')} onChange={e => set('host', e.target.value)} data-esxi-conn="host" />
                                    {fieldErr('host')}
                                </CrVcField>
                                <CrVcField label={t('port')} htmlFor="cr-es-conn-port">
                                    <input id="cr-es-conn-port" {...ctl('port', 'cr-input cr-vc-input')} value={f.port} inputMode="numeric"
                                        onChange={e => set('port', e.target.value)} data-esxi-conn="port" />
                                    {fieldErr('port')}
                                </CrVcField>
                                <CrVcField label={t('name')} htmlFor="cr-es-conn-name" tip={<CrCwTip label={t('name')} text={t('crEsxiConnNameHint')} />}>
                                    <input id="cr-es-conn-name" className="cr-input cr-vc-input" value={f.name} maxLength={80}
                                        placeholder={trim(f.host) || t('esxiServerNameExamplePlaceholder')} onChange={e => set('name', e.target.value)} data-esxi-conn="name" />
                                </CrVcField>
                            </div>
                            <CrEwSwitch field="esxi-conn-verify" checked={!!f.ssl_verify} onChange={v => set('ssl_verify', v)} label={t('crEsxiConnVerify')}
                                hint={t('crEsxiConnVerifyHint')} hook={{ 'data-esxi-conn': 'ssl_verify' }} />
                        </CrVcSection>
                        <CrVcSection id="esxi-conn-login" title={t('crEsxiConnSecLogin')}>
                            <div className="cr-vc-grid cr-vc-grid-2">
                                <CrVcField label={t('esxiUsername')} htmlFor="cr-es-conn-user">
                                    <input id="cr-es-conn-user" {...ctl('username', 'cr-input cr-vc-input')} value={f.username} spellCheck={false} autoComplete="off"
                                        placeholder="root" onChange={e => set('username', e.target.value)} data-esxi-conn="username" />
                                    {fieldErr('username')}
                                </CrVcField>
                                <CrVcField label={t('esxiPassword')} htmlFor="cr-es-conn-password" hint={editing && !moved ? t('crEsxiConnPasswordKeep') : undefined}>
                                    <input id="cr-es-conn-password" {...ctl('password', 'cr-input cr-vc-input')} type="password" autoComplete="new-password"
                                        value={f.password} placeholder={editing && !moved ? t('passwordUnchangedPlaceholder') : ''}
                                        onChange={e => set('password', e.target.value)} data-esxi-conn="password" />
                                    {fieldErr('password')}
                                </CrVcField>
                            </div>
                            <div className="cr-callout cr-callout-info" data-esxi-conn-ssh="">
                                <Icons.Info className="w-4 h-4" />
                                <div>{t('crEsxiConnSsh')}</div>
                            </div>
                        </CrVcSection>
                        <CrVcField label={t('notes')} htmlFor="cr-es-conn-notes">
                            <textarea id="cr-es-conn-notes" className="cr-input cr-esxi-textarea" rows={2} value={f.notes}
                                onChange={e => set('notes', e.target.value)} data-esxi-conn="notes" />
                        </CrVcField>
                        {test && test.busy && <CrNcState id="esxi-conn-test" kind="loading" data-esxi-conn-result="busy">{t('crEsxiConnTesting')}</CrNcState>}
                        {test && test.ok && (
                            <div className="cr-callout cr-callout-success" role="status" data-esxi-conn-result="ok">
                                <Icons.CheckCircle className="w-4 h-4" />
                                <div>{test.stored ? t('crEsxiConnTestOkStored') : t('crEsxiConnTestOk')}{ver && <span className="cr-muted"> {ver}</span>}</div>
                            </div>
                        )}
                        {test && test.error && (
                            <CrNcState id="esxi-conn-test" kind="error" data-esxi-conn-result="error">
                                {crFill(t('crEsxiConnTestFailed'), { why: test.error })}
                            </CrNcState>
                        )}
                        {failed && (
                            <CrNcState id="esxi-conn-save" kind="error" data-esxi-conn-failed="">
                                {crFill(editing ? t('crEsxiConnNotSaved') : t('crEsxiConnFailed'), { why: failed })}
                            </CrNcState>
                        )}
                    </div>
                </CrUpdDialog>
            );
        }
