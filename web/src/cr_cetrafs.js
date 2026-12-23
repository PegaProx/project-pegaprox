        // ═══════════════════════════════════════════════════════════
        // Corporate Redesigned: CetraFS (highly experimental) - LW Dec 2026
        // Datacenter > CetraFS: the datastores PegaProx mounts with cetrafs, what each node has of
        // it, the kernels the nodes boot and the guests with a disk on a datastore. Far smaller than
        // the OCFS2 view: cetrafs has no jobs and no background look, so every read here goes out
        // when the view opens or on Read again, never on a timer. The status logs in to every online
        // node; it is the one the Storage block shows (useCetrafsStatus in datacenter.js), and so are
        // its cells and texts (cetraCells, cetraItemText, cetraMountState). The one write is the
        // restart of a mount cetrafs stopped, under the datastore mark of the cluster on the server.
        // ═══════════════════════════════════════════════════════════

        // what the guest route lists at most, and the node lines a cluster file has at most
        const CR_CETRA_GUESTS_MAX = 400;
        const CR_CETRA_ROWS_MAX = 64;
        const CR_CETRA_TABS = ['datastores', 'nodes', 'kernels', 'guests'];
        // the refusals of POST .../datastores/<id>/restart; every one of them changed nothing
        const CR_CETRA_RS_ERR = {
            cetrafs_experimental_needs_ack: 'cetraAckFirst', cetrafs_bad_request: 'cetraBadRequest',
            cetrafs_node_offline: 'cetraAddOffline', cetrafs_not_a_datastore: 'crCetraRsNotOurs',
            cetrafs_not_stopped: 'crCetraRsNotStopped', cetrafs_in_use_on_node: 'crCetraRsInUse',
            cetrafs_guests_unread: 'crCetraRsGuestsUnread', cetrafs_datastore_busy: 'cetraChangeBusy',
            cetrafs_node_unreachable: 'crCetraRsUnreachable', cetrafs_rows_unreadable: 'crCetraRsRowsUnread',
        };
        // the refusals whose own sentence names what the headline cannot: the unit that is still
        // starting, the guest config that did not come, the nodes an earlier step still runs on
        const CR_CETRA_RS_SAY = ['cetrafs_bad_request', 'cetrafs_not_a_datastore', 'cetrafs_not_stopped', 'cetrafs_node_unreachable',
                                 'cetrafs_guests_unread', 'cetrafs_rows_unreadable'];
        const CR_CETRA_RS_STEP = { stop: 'crCetraRsFailStop', start: 'crCetraRsFailStart' };
        const CR_CETRA_AIO = { io_uring: 'success', native: 'success', threads: 'error' };
        const CR_CETRA_HEADERS = { present: ['crCetraHeadersPresent', 'success'], missing: ['crCetraHeadersMissing', 'warning'] };
        // the unit states still on their way somewhere: no restart while one lasts (as restartable() on the server)
        const CR_CETRA_SETTLING = ['activating', 'deactivating', 'reloading', 'refreshing'];

        // the icon of the entry and the head; Disc takes its size from a class only, and the section
        // head of Datacenter hands it one without a size
        function CrCetraIcon() {
            return <Icons.Disc className="w-4 h-4" />;
        }

        const crCetraBase = (cid) => `${API_URL}/clusters/${encodeURIComponent(cid)}/storage/cetrafs`;
        const crCetraGuestName = (g) => `${g && g.vmid != null ? g.vmid : '?'}${g && g.name ? ` (${g.name})` : ''}`;
        const crCetraNorm = (p) => String(p || '').replace(/\/+$/, '');

        // whether Datacenter shows the CetraFS entry: the datastore rows PegaProx keeps and the
        // storages of the plugin type (GET .../cetrafs/datastores: one storage list of Proxmox VE, no
        // node login). Read when the cluster or the gate changes and again with the storage list. An
        // answer for a cluster no longer shown never lands; a read that fails keeps the last answer of
        // the same cluster. known: there is an answer (or nothing to ask) for the cluster shown
        function useCrCetraMenu(clusterId, fetcher, on) {
            const [m, setM] = useState({ cid: null, state: 'idle', data: null });
            const seq = useRef(0);
            const read = async () => {
                if (!on) return;
                const my = ++seq.current;
                const cid = clusterId;
                let data = null, ok = false;
                try {
                    const res = await fetcher(`${crCetraBase(cid)}/datastores`);
                    data = res ? await res.json().catch(() => null) : null;
                    ok = !!res && res.ok && !!data && typeof data === 'object' && Array.isArray(data.datastores);
                } catch (e) { /* a read that failed */ }
                if (my !== seq.current) return;
                setM(s => (ok ? { cid, state: 'ok', data } : { cid, state: 'error', data: s.cid === cid ? s.data : null }));
            };
            useEffect(() => {
                seq.current++;
                setM({ cid: null, state: 'idle', data: null });
                if (on) read();
            }, [clusterId, on]);
            const mine = m.cid === clusterId ? m.data : null;
            const datastores = mine ? cetraList(mine.datastores).filter(d => d && typeof d.storage === 'string') : [];
            const plugin = mine ? cetraList(mine.plugin_storages).filter(s => typeof s === 'string') : [];
            return {
                datastores, plugin, read,
                shown: !!on && (datastores.length > 0 || plugin.length > 0),
                known: !on || (m.cid === clusterId && m.state !== 'idle'),
            };
        }

        // the mounts of a node as the status lists them: [] when it has no list (a node not read, or
        // a count only). A mount names its datastore by storage or by its target /mnt/pve/<id>
        function crCetraMounts(n) {
            if (!n || !Array.isArray(n.mounts)) return [];
            return n.mounts.filter(m => m && typeof m === 'object').map(m => {
                const at = /^\/mnt\/pve\/([^/]+)$/.exec(crCetraNorm(m.target));
                return { ...m, sid: typeof m.storage === 'string' ? m.storage : at ? at[1] : '' };
            });
        }

        // the cluster rows of a node by storage in the answer without cluster.admin, whose mounts are a
        // count: a storage named there is mounted on the node
        const crCetraPublicRows = (n) => (n && n.cluster && typeof n.cluster === 'object' && !Array.isArray(n.cluster) ? n.cluster : null);

        // the mount of datastore sid on node n: { text, tone, stopped, up }. stopped: cetrafs stopped
        // it (fenced, or a stopped line other than none) or its unit failed; such a mount is mounted
        // again from here. Without a mount list (the answer without cluster.admin) the items say
        // what is wrong with it, since they name the node and the storage
        function crCetraMountOf(n, sid, data, t) {
            if (!n || !n.readable) return { text: t('cetraNotReadable'), tone: 'neutral', stopped: false };
            const m = crCetraMounts(n).find(x => x.sid === sid);
            const u = n.units && typeof n.units === 'object' ? n.units[sid] : null;
            const act = u && typeof u.active === 'string' ? u.active : null;
            if (m) {
                const off = m.hung !== true && m.fenced !== true && typeof m.stopped === 'string' && m.stopped !== 'none';
                // still mounted, but its unit failed or is not active (a stop the mount refused earlier):
                // the server mounts such one again too. Only by a state the node said, never for a hung mount
                if (!off && m.hung !== true && m.fenced !== true && act && act !== 'active' && !CR_CETRA_SETTLING.includes(act)) {
                    return { text: act === 'failed' ? t('crCetraUnitFailed') : crFill(t('crCetraUnitDown'), { state: act }), tone: 'error', stopped: true, up: false };
                }
                const [text, tone] = off ? [`${t('cetraMountStopped')} (${cetraWhy(m.stopped, t)})`, 'error'] : cetraMountState(m, t);
                return { text, tone, stopped: m.hung !== true && (m.fenced === true || off), up: !off && m.hung !== true && m.fenced === false };
            }
            const items = cetraList(data && data.items).filter(i => i && i.node === n.name && i.storage === sid);
            const has = (code) => items.find(i => i.code === code);
            const said = has('cetrafs_mount_stopped');
            if (said) return { text: `${t('cetraMountStopped')} (${cetraWhy((said.args || {}).reason, t)})`, tone: 'error', stopped: true };
            if (has('cetrafs_mount_hung')) return { text: t('cetraMountHung'), tone: 'error', stopped: false };
            const miss = has('cetrafs_mount_missing');
            const why = miss && (miss.args || {}).reason;
            if (why === 'unit_failed') return { text: t('crCetraUnitFailed'), tone: 'error', stopped: true };
            if (why === 'no_conf') return { text: t('crCetraNoConf'), tone: 'warning', stopped: false };
            // LW Dec 2026 - not mounted with its conf there: the server starts it again unless its unit is
            // on its way (the state of the unit only in the full answer)
            if (miss) return { text: t('crCetraNotMounted'), tone: 'warning', stopped: !!act && !CR_CETRA_SETTLING.includes(act) };
            if (has('cetrafs_mount_waiting')) return { text: t('crCetraWaiting'), tone: 'warning', stopped: false };
            const unread = cetraList(data && data.unknown).some(u => u && u.node === n.name && ['mounts', 'mount', 'unit', 'confs', 'node'].includes(u.what));
            if (unread) return { text: t('cetraNotReadable'), tone: 'neutral', stopped: false };
            // the full answer has the mounts: a node of the datastore without one is not mounted
            if (Array.isArray(n.mounts)) return { text: t('crCetraNotMounted'), tone: 'warning', stopped: false };
            const pub = crCetraPublicRows(n);
            if (pub && Object.prototype.hasOwnProperty.call(pub, sid)) return { text: t('cetraMountRunning'), tone: 'success', stopped: false, up: true };
            const confs = Array.isArray(n.datastores) ? n.datastores : null;
            if (confs && !confs.includes(sid)) return { text: t('crCetraNoConf'), tone: 'warning', stopped: false };
            return { text: t('crCetraNotMounted'), tone: 'warning', stopped: false };
        }

        // the nodes of a datastore: the ones its nodes option names, or every node of the status
        function crCetraNodesOf(d, data) {
            const all = cetraNodeRows(data);
            const named = Array.isArray(d && d.nodes) && d.nodes.length ? d.nodes : null;
            return named ? named.map(name => all.find(n => n.name === name) || { name, readable: false }) : all;
        }

        // the node lines of the cluster file a node read for its mount of sid: null when not read.
        // The full answer has them on the mount, the one without cluster.admin by storage
        function crCetraRowsOf(n, sid) {
            const m = crCetraMounts(n).find(x => x.sid === sid);
            const pub = crCetraPublicRows(n);
            const rows = m ? m.cluster : pub && Object.prototype.hasOwnProperty.call(pub, sid) ? pub[sid] : null;
            if (!Array.isArray(rows)) return null;
            return rows.filter(r => r && typeof r === 'object').slice(0, CR_CETRA_ROWS_MAX);
        }

        // last_seen of a node line against the clock of the node that read the file (its read_at):
        // the browser's clock and the time the answer took say nothing of the nodes' clocks. A line
        // from after that moment is no age at all
        function crCetraSeen(t, last, ref) {
            if (typeof last !== 'number' || !Number.isFinite(last) || typeof ref !== 'number' || !Number.isFinite(ref)) return '-';
            if (last > ref) return '-';
            return crPfAgo(ref - last, t) || '-';
        }

        // what a restart that did not go through said, in the shape CrDcCetraOutcome draws. An answer
        // that never came (none, or a proxy's 5xx without our code) may still be running there
        function crCetraRestartOutcome(data, res, sid, node, t) {
            const d = data && typeof data === 'object' ? data : {};
            const code = typeof d.error_code === 'string' ? d.error_code : '';
            const step = typeof d.step === 'string' ? d.step : '';
            const out = { code, step, tone: code && code !== 'cetrafs_restart_failed' ? 'warning' : 'error', head: '', lines: [], left: [] };
            const v = { id: sid, node, nodes: node };
            if (!res || (!code && res.status >= 500)) {
                out.head = t('cetraNoAnswer');
                return out;
            }
            if (code === 'cetrafs_restart_failed') {
                out.head = crFill(t(CR_CETRA_RS_STEP[step] || 'crCetraRsFailed'), v);
                // the server's sentence names the step's error and the last line of the unit's journal
                if (d.error) out.lines.push({ code: 'reason', text: String(d.error) });
                if (cetraList(d.holders).length) out.lines.push({ code: 'still-mounted', node, text: t('cetraNodeErrBusy'), holders: d.holders });
                return out;
            }
            if (CR_CETRA_RS_ERR[code]) out.head = crFill(t(CR_CETRA_RS_ERR[code]), v);
            else if (CETRA_CHANGE_ERR[code]) out.head = crFill(t(CETRA_CHANGE_ERR[code]), { ...v, nodes: cetraList(d.nodes).join(', ') || node });
            else out.head = String(d.error || t('crCetraRsFailed'));
            const late = code === 'cetrafs_datastore_busy' && cetraList(d.nodes).length > 0;
            if (d.error && (CR_CETRA_RS_SAY.includes(code) || late)) out.lines.push({ code: 'reason', text: String(d.error) });
            if (code === 'cetrafs_in_use_on_node') {
                for (const g of cetraList(d.guests)) out.lines.push({ code: 'guest', text: crCetraGuestName(g) });
            }
            return out;
        }

        // the red warning on top of the view; the texts of the Add Storage dialog
        function CrCetraBanner() {
            const { t } = useTranslation();
            return (
                <div className="cr-callout cr-callout-error" role="note" data-cr-cetra-menu-banner="">
                    <Icons.AlertTriangle className="w-4 h-4" />
                    <div>
                        <div className="cr-strong">{t('cetraBannerTitle')}</div>
                        <div>
                            {t('cetraBannerText')}{' '}
                            <span className="cr-oc-guide"><a href={CETRA_GUIDE} target="_blank" rel="noopener noreferrer" data-cr-cetra-menu-guide="">{t('cetraGuide')}</a></span>
                        </div>
                    </div>
                </div>
            );
        }

        // the status items as the Storage block lists them (cetraItemText), optionally of one storage
        function CrCetraItems({ items, id }) {
            const { t } = useTranslation();
            if (!items.length) return null;
            return (
                <ul className="cr-dc-cetra-items" data-cr-cetra-menu-items={id || ''}>
                    {items.map((it, i) => {
                        const [text, more] = cetraItemText(it, t);
                        return (
                            <li key={`${it.code}-${it.node || ''}-${it.storage || ''}-${i}`} data-cr-cetra-menu-item={it.code} data-cr-cetra-menu-sev={it.severity}>
                                <CrBadge tone={CETRA_SEV[it.severity] || 'info'}>{t(it.severity)}</CrBadge>
                                <span>{text}</span>
                                {more && <span className="cr-mono cr-muted">{more}</span>}
                            </li>
                        );
                    })}
                </ul>
            );
        }

        // --- the tabs -------------------------------------------------------------------------------

        // one datastore picked in the list: its items, its mount on each of its nodes (with Mount
        // again where cetrafs stopped it) and the node lines of its cluster file, as one node read them
        function CrCetraStore({ d, data, readAt, may, onRestart }) {
            const { t } = useTranslation();
            const sid = d.storage;
            const nodes = crCetraNodesOf(d, data);
            const readers = nodes.filter(n => crCetraRowsOf(n, sid));
            const [pick, setPick] = useState('');
            const reader = readers.find(n => n.name === pick) || readers[0] || null;
            const rows = reader ? crCetraRowsOf(reader, sid) : [];
            const items = cetraList(data.items).filter(i => i && i.storage === sid);
            const full = data.details === true;
            const mountCols = [
                { key: 'name', label: t('node'), width: 140, mono: true, sortValue: n => n.name, render: n => n.name },
                { key: 'state', label: t('status'), flex: true, min: 170, sortable: false,
                  render: n => {
                      const s = crCetraMountOf(n, sid, data, t);
                      return <span data-cr-cetra-mount-state={s.stopped ? 'stopped' : s.tone}><CrBadge tone={s.tone}>{s.text}</CrBadge></span>;
                  } },
                { key: 'unit', label: t('crCetraUnit'), width: 150, sortable: false, hidden: !full,
                  render: n => {
                      const u = n.units && typeof n.units === 'object' ? n.units[sid] : null;
                      const st = u ? [u.active, u.enabled].filter(Boolean).join(', ') : '';
                      return <span className="cr-muted cr-mono">{st || '-'}</span>;
                  } },
                { key: 'act', label: '', menuLabel: t('actions'), width: 140, sortable: false, resizable: false,
                  render: n => (crCetraMountOf(n, sid, data, t).stopped && may.settings ? (
                      <CrButton className="cr-btn-xs" icon={<Icons.RotateCw />} onClick={() => onRestart(sid, n.name, crCetraMountOf(n, sid, data, t).text)}
                          data-cr-cetra-restart={n.name}>{t('crCetraRestart')}</CrButton>
                  ) : null) },
            ];
            const rowCols = [
                { key: 'id', label: t('crCetraSlot'), width: 60, mono: true, sortValue: r => r.id, render: r => (r.id != null ? r.id : '-') },
                { key: 'label', label: t('node'), width: 200, mono: true, sortValue: r => r.label || '',
                  render: r => (
                      <span className="cr-oc-row">
                          <span>{r.label || '-'}</span>
                          {r.this === true && <span data-cr-cetra-crow-this=""><CrBadge tone="info" dot={false}>{t('crCetraThisNode')}</CrBadge></span>}
                      </span>
                  ) },
                { key: 'state', label: t('status'), width: 130, mono: true, render: r => r.state || '-' },
                { key: 'stale', label: t('crCetraStale'), width: 80, sortable: false,
                  render: r => (r.stale === true ? <CrBadge tone="warning">{t('yes')}</CrBadge> : r.stale === false ? <span className="cr-muted">{t('no')}</span> : <span className="cr-muted">-</span>) },
                { key: 'seen', label: t('crCetraLastSeen'), width: 120, sortable: false,
                  render: r => <span title={typeof r.last_seen === 'number' ? crFmtDate(r.last_seen) : undefined}>{crCetraSeen(t, r.last_seen, reader && reader.read_at)}</span> },
                { key: 'departure', label: t('crCetraDeparture'), flex: true, min: 100, mono: true, sortable: false, render: r => r.departure || '-' },
            ];
            return (
                <section className="cr-panel" data-cr-cetra-ds-detail={sid} aria-label={sid}>
                    <header className="cr-panel-header">
                        <h3 className="cr-panel-title">{sid}</h3>
                        {d.disabled && <CrBadge tone="neutral" dot={false}>{t('disabled')}</CrBadge>}
                    </header>
                    <div className="cr-dc-mp-body cr-oc-stack">
                        <CrCetraItems items={items} id={sid} />
                        <CrTable id="cetra-menu-mounts" columns={mountCols} rows={nodes} rowKey={n => n.name} rowHeight={30} columnMenu={false}
                            ariaLabel={crFill(t('crCetraMountsOf'), { id: sid })} rowAttrs={n => ({ 'data-cr-cetra-mount-node': n.name })}
                            toolbar={<span className="cr-table-title">{crFill(t('crCetraMountsOf'), { id: sid })}</span>} />
                        <div className="cr-oc-stack" data-cr-cetra-cluster={sid}>
                            <p className="cr-sb-fine">{t('crCetraClusterHint')}</p>
                            {reader ? (
                                <CrTable id="cetra-menu-crows" columns={rowCols} rows={rows} rowKey={r => `${r.id}-${r.label}`} rowHeight={28} columnMenu={false}
                                    ariaLabel={t('crCetraClusterTitle')} emptyText={t('crCetraRowsEmpty')}
                                    toolbar={<span className="cr-table-title">{t('crCetraClusterTitle')}</span>}
                                    actions={readers.length > 1 ? (
                                        <label className="cr-oc-row">
                                            <span className="cr-muted">{t('crCetraReadOn')}</span>
                                            <select className="cr-input" value={reader.name} onChange={e => setPick(e.target.value)} data-cr-cetra-reader="">
                                                {readers.map(n => <option key={n.name} value={n.name}>{n.name}</option>)}
                                            </select>
                                        </label>
                                    ) : <span className="cr-muted" data-cr-cetra-reader-one="">{crFill(t('crCetraReadOnNode'), { node: reader.name })}</span>}
                                    rowAttrs={r => ({ 'data-cr-cetra-crow': String(r.id), 'data-cr-cetra-crow-stale': r.stale === true ? 'yes' : undefined })} />
                            ) : (
                                <CrNcState id="cetra-crows" kind="info" data-cr-cetra-rows-none="">{crFill(t('crCetraRowsNone'), { id: sid })}</CrNcState>
                            )}
                        </div>
                    </div>
                </section>
            );
        }

        function CrCetraStores({ data, menu, readAt, may, onRestart }) {
            const { t } = useTranslation();
            const stores = cetraList(data.datastores).filter(d => d && d.storage);
            const [pick, setPick] = useState('');
            const picked = stores.find(d => d.storage === pick) || stores[0] || null;
            const full = data.details === true;
            // rows PegaProx keeps that Proxmox VE no longer lists as a datastore
            const unlisted = cetraList(menu && menu.datastores).filter(r => r.listed === false && !stores.some(d => d.storage === r.storage)).map(r => r.storage);
            const others = cetraStoreLines(data, t).filter(([k]) => k !== 'datastores');
            const sum = (d) => {
                const ns = crCetraNodesOf(d, data);
                const st = ns.map(n => crCetraMountOf(n, d.storage, data, t));
                const tone = st.some(s => s.tone === 'error') ? 'error' : st.some(s => !s.up) ? 'warning' : 'success';
                return { up: st.filter(s => s.up).length, total: ns.length, tone };
            };
            const columns = [
                { key: 'name', label: t('cetraColDatastore'), flex: true, min: 150, sortValue: d => d.storage, text: d => d.storage,
                  render: d => (
                      <span className="cr-dc-stor-name" data-cr-cetra-ds-row={d.storage}>
                          <span className="cr-strong">{d.storage}</span>
                          {d.disabled && <CrBadge tone="neutral" dot={false}>{t('disabled')}</CrBadge>}
                      </span>
                  ) },
                { key: 'nodes', label: t('nodes'), width: 170, sortable: false,
                  render: d => {
                      const n = cetraList(d.nodes);
                      return n.length ? <span title={n.join(', ')}>{n.join(', ')}</span> : <span className="cr-muted">{t('crDcStorAllNodes')}</span>;
                  } },
                { key: 'mounts', label: t('cetraColMounts'), width: 170, sortable: false,
                  render: d => {
                      if (d.disabled) return <span className="cr-muted">-</span>;
                      const s = sum(d);
                      return (
                          <span data-cr-cetra-ds-sum={s.tone}>
                              <CrBadge tone={s.tone}>{crFill(t('crCetraRunningOf'), { n: s.up, total: s.total })}</CrBadge>
                          </span>
                      );
                  } },
                { key: 'snap', label: t('cetraSnapshots'), width: 130, sortable: false,
                  render: d => (CR_CETRA_SNAP[d.snapshot_mode] ? t(CR_CETRA_SNAP[d.snapshot_mode]) : <span className="cr-muted">-</span>) },
                { key: 'pre', label: t('cetraPrealloc'), width: 110, mono: true, sortable: false, render: d => d.preallocation || '-' },
                { key: 'device', label: t('cetraDevice'), flex: true, min: 160, mono: true, sortable: false, hidden: !full,
                  render: d => <span className="cr-muted" title={d.device || undefined}>{d.device || '-'}</span> },
            ];
            return (
                <div className="cr-oc-stack" data-cr-cetra-stores="">
                    {stores.length ? (
                        <CrTable id="cetra-menu-stores" columns={columns} rows={stores} rowKey={d => d.storage} rowHeight={30} columnMenu={false}
                            selectedKey={picked ? picked.storage : null} onRowClick={d => setPick(d.storage)}
                            ariaLabel={t('cetraDatastoresTitle')} toolbar={<span className="cr-table-title">{t('cetraDatastoresTitle')}</span>} />
                    ) : (
                        <CrNcState id="cetra-no-stores" kind="info" data-cr-cetra-no-stores="">{t('crCetraNoStores')}</CrNcState>
                    )}
                    {unlisted.length > 0 && (
                        <CrNcState id="cetra-unlisted" kind="warning" data-cr-cetra-unlisted="">{crFill(t('crCetraUnlisted'), { ids: unlisted.join(', ') })}</CrNcState>
                    )}
                    {others.map(([k, label, text]) => (
                        <p key={k} className="cr-sb-fine" data-cr-cetra-menu-stores={k}><span className="cr-strong">{label}:</span> {text}</p>
                    ))}
                    {picked && <CrCetraStore key={picked.storage} d={picked} data={data} readAt={readAt} may={may} onRestart={onRestart} />}
                </div>
            );
        }

        // what every node has of cetrafs: the cells of the Storage block, the items, and per node its
        // confs and units, DKMS, the timers and the package versions (full answer only)
        function CrCetraNodes({ data }) {
            const { t } = useTranslation();
            const [open, setOpen] = useState({});
            const details = data.details === true;
            const rows = cetraNodeRows(data);
            const ship = data.bundle;
            const unknown = cetraList(data.unknown);
            const cell = (k) => (n) => {
                if (!n.readable) return k === 'kernel' ? <span className="cr-tone-text cr-tone-warning" title={n.error || undefined}>{t('cetraNotReadable')}</span> : <span className="cr-muted">-</span>;
                const [text, tone] = cetraCells(n, t, ship)[k];
                return tone === 'neutral' ? <span className="cr-muted" data-cr-cetra-menu-cell={k}>{text}</span>
                    : <span data-cr-cetra-menu-cell={k}><CrBadge tone={tone}>{text}</CrBadge></span>;
            };
            const opens = (n) => details && n.readable;
            const columns = [
                { key: 'name', label: t('node'), width: 120, mono: true, render: n => n.name },
                { key: 'kernel', label: t('cetraColKernel'), width: 150, mono: details, sortable: false, render: cell('kernel') },
                { key: 'next', label: t('cetraColNext'), width: 150, mono: details, sortable: false, hidden: !details, render: cell('next') },
                { key: 'module', label: t('cetraColModule'), width: 150, sortable: false, render: cell('module') },
                { key: 'scripts', label: t('cetraColScripts'), width: 170, sortable: false, render: cell('scripts') },
                { key: 'pkgs', label: t('cetraColPackages'), width: 90, sortable: false, render: cell('pkgs') },
                { key: 'mounts', label: t('cetraColMounts'), flex: true, min: 110, sortable: false, render: cell('mounts') },
                { key: 'chev', label: '', menuLabel: t('cetraColMounts'), width: 36, sortable: false, resizable: false,
                  render: n => (opens(n) ? <span className="cr-dc-mp-chev" aria-hidden="true">{open[n.name] ? <Icons.ChevronUp /> : <Icons.ChevronDown />}</span> : null) },
            ];
            const detail = (n) => {
                const dk = n.dkms || {};
                const pr = n.params || {};
                const pk = n.packages || {};
                const confs = cetraConfLine(n, t);
                const mine = cetraList(data.items).filter(i => i && i.node === n.name);
                return (
                    <div className="cr-dc-mp-detail" data-cr-cetra-menu-detail={n.name}>
                        <CrCetraItems items={mine} id={n.name} />
                        {crCetraMounts(n).map((m, i) => {
                            const [text, tone] = cetraMountState(m, t);
                            return (
                                <p key={`${m.target}-${i}`} className="cr-oc-row cr-dc-cetra-facts" data-cr-cetra-menu-mount={m.target || m.sid}>
                                    <span className="cr-mono">{m.device || '-'}</span>
                                    <span className="cr-mono cr-muted">{m.target || '-'}</span>
                                    <CrBadge tone={tone}>{text}</CrBadge>
                                    {(m.corruptions || 0) > 0 && <CrBadge tone="error">{`${t('cetraColCorrupt')}: ${m.corruptions}`}</CrBadge>}
                                </p>
                            );
                        })}
                        {confs && <p className="cr-mono cr-dc-cetra-facts" data-cr-cetra-menu-confs={n.name}>{confs}</p>}
                        <p className="cr-muted cr-dc-cetra-facts">
                            {[`${t('cetraDkmsRunning')}: ${dk.running === true ? t('yes') : dk.running === false ? t('no') : '-'}`,
                              `${t('cetraDkmsNext')}: ${dk.next === true ? t('yes') : dk.next === false ? t('no') : '-'}`,
                              pr.stale_secs != null || pr.hb_interval_secs != null ? crFill(t('cetraTimers'), { stale: pr.stale_secs ?? '-', hb: pr.hb_interval_secs ?? '-' }) : null,
                              ...CETRA_PACKAGES.map(p => `${p} ${(pk[p] || {}).version
                                  || ((pk[p] || {}).installed === false ? t('cetraPkgMissing') : t('cetraNotReadable'))}`),
                            ].filter(Boolean).join(' · ')}
                        </p>
                    </div>
                );
            };
            return (
                <div className="cr-oc-stack" data-cr-cetra-nodes="">
                    <CrCetraItems items={cetraList(data.items)} id="all" />
                    {unknown.length > 0 && (
                        <CrNcState id="cetra-menu-unknown" kind="warning" data-cr-cetra-menu-unknown="">
                            <span className="cr-strong">{t('cetraUnknownTitle')}:</span>{' '}
                            {unknown.map(u => cetraUnknownText(u, t) + (details && u.why ? ` (${u.why})` : '')).join('; ')}
                        </CrNcState>
                    )}
                    <CrTable id="cetra-menu-nodes" columns={columns} rows={rows} rowKey={n => n.name} rowHeight={30} columnMenu={false}
                        ariaLabel={t('crCetraTabNodes')} onRowClick={n => { if (opens(n)) setOpen(o => ({ ...o, [n.name]: !o[n.name] })); }}
                        expanded={open} renderExpanded={detail} rowAttrs={n => ({ 'data-cr-cetra-menu-node': n.name })} />
                    {!details && <p className="cr-sb-fine" data-cr-cetra-menu-public="">{t('cetraPublicNote')}</p>}
                </div>
            );
        }

        // the kernel each node runs and boots next, whether DKMS built cetrafs for both, the default
        // headers and what to pin. The answer without cluster.admin names no kernel: it says so
        function CrCetraKernels({ data }) {
            const { t } = useTranslation();
            const details = data.details === true;
            const rows = cetraNodeRows(data);
            const only = <span className="cr-muted" data-cr-cetra-admin-only="">{t('crCetraAdminOnly')}</span>;
            const flag = (v) => (v === true ? <CrBadge tone="success">{t('yes')}</CrBadge> : v === false ? <CrBadge tone="error">{t('no')}</CrBadge> : <span className="cr-muted">{t('cetraNotReadable')}</span>);
            const unread = (n) => (!n.readable ? <span className="cr-muted">-</span> : null);
            const nextOf = (n) => (n.next_kernel && n.next_kernel !== n.kernel ? n.next_kernel : null);
            const columns = [
                { key: 'name', label: t('node'), width: 120, mono: true, render: n => n.name },
                { key: 'kernel', label: t('crCetraRunning'), width: 170, mono: details, sortable: false,
                  render: n => unread(n) || (details
                      ? (n.kernel ? <span className={n.kernel_supported === false ? 'cr-tone-text cr-tone-error' : undefined}>{n.kernel}</span> : <span className="cr-muted">{t('cetraNotReadable')}</span>)
                      : <span data-cr-cetra-kflag="">{(() => { const [x, tone] = cetraFlag(n.kernel_supported, t, 'cetraKernelOn', 'cetraKernelOff', 'error'); return <CrBadge tone={tone}>{x}</CrBadge>; })()}</span>) },
                { key: 'next', label: t('cetraColNext'), width: 170, mono: details, sortable: false,
                  render: n => unread(n) || (!details ? only : !n.next_kernel ? <span className="cr-muted">{t('cetraNotReadable')}</span>
                      : nextOf(n) ? <span className={n.next_kernel_supported === false ? 'cr-tone-text cr-tone-warning' : undefined}>{n.next_kernel}</span>
                          : <span className="cr-muted">{t('crCetraSameKernel')}</span>) },
                { key: 'dkms', label: t('crCetraDkmsRunning'), width: 120, sortable: false,
                  render: n => unread(n) || (!details ? only : flag((n.dkms || {}).running)) },
                { key: 'dkmsNext', label: t('crCetraDkmsNext'), width: 120, sortable: false,
                  render: n => unread(n) || (!details ? only : !nextOf(n) ? <span className="cr-muted">-</span> : flag((n.dkms || {}).next)) },
                { key: 'headers', label: t('crCetraHeaders'), flex: true, min: 140, sortable: false,
                  render: n => {
                      if (!n.readable) return <span className="cr-muted">-</span>;
                      const h = CR_CETRA_HEADERS[n.default_headers];
                      if (h) return <span data-cr-cetra-headers={n.default_headers}><CrBadge tone={h[1]}>{t(h[0])}</CrBadge></span>;
                      return <span className="cr-muted" data-cr-cetra-headers="">{typeof n.default_headers === 'string' ? n.default_headers : t('cetraNotReadable')}</span>;
                  } },
            ];
            // per node what to do: the advice of its status item where there is one, the pin of the
            // running kernel (full answer only), and the default headers where cetrafs is and they are missing
            const advice = rows.filter(n => n.readable).map(n => {
                const said = cetraList(data.items).filter(i => i && i.node === n.name && i.code === 'cetrafs_next_kernel_unsupported');
                const out = said.map(i => cetraItemText(i, t)[0]);
                const nxt = nextOf(n);
                if (!said.length && details && nxt) {
                    if (n.next_kernel_supported === false) out.push(crFill(t('crCetraPinRange'), { node: n.name, kernel: nxt }));
                    else if ((n.dkms || {}).next === false) out.push(crFill(t('crCetraPinBuild'), { node: n.name, kernel: nxt }));
                }
                const pin = out.length && details && n.kernel ? `proxmox-boot-tool kernel pin ${n.kernel}` : '';
                // the install again brings the headers: no such advice for a node known to be without cetrafs.
                // A package is { installed, version } in the full answer, true, false or null without cluster.admin
                const dk = (n.packages || {})['cetrafs-dkms'];
                const dkms = dk && typeof dk === 'object' ? dk.installed : dk;
                if (n.default_headers === 'missing' && dkms !== false) out.push(crFill(t('crCetraHeadersAdvice'), { node: n.name }));
                return { node: n.name, out, pin };
            }).filter(a => a.out.length);
            return (
                <div className="cr-oc-stack" data-cr-cetra-kernels="">
                    <p className="cr-sb-fine">{t('crCetraKernelsHint')}</p>
                    <CrTable id="cetra-menu-kernels" columns={columns} rows={rows} rowKey={n => n.name} rowHeight={30} columnMenu={false}
                        ariaLabel={t('crCetraTabKernels')} rowAttrs={n => ({ 'data-cr-cetra-knode': n.name })} />
                    {advice.length > 0 && (
                        <ul className="cr-dc-cetra-items" data-cr-cetra-advice-list="">
                            {advice.map(a => (
                                <li key={a.node} data-cr-cetra-advice={a.node}>
                                    <CrBadge tone="warning">{a.node}</CrBadge>
                                    {a.out.map((x, i) => <span key={i}>{x}</span>)}
                                    {a.pin && <span className="cr-mono" data-cr-cetra-pin="">{a.pin}</span>}
                                </li>
                            ))}
                        </ul>
                    )}
                    {!details && <CrNcState id="cetra-kernels-public" kind="info" data-cr-cetra-kernels-public="">{t('crCetraKernelsPublic')}</CrNcState>}
                </div>
            );
        }

        // the guests with a disk on a datastore, per datastore, each disk with its aio; aio=threads
        // gets the warning of the guide
        function CrCetraGuests({ gs, onRead }) {
            const { t } = useTranslation();
            const data = gs.data;
            const typeWord = (g) => (g.type === 'lxc' ? t('container') : t('vm'));
            const columns = [
                { key: 'vmid', label: t('vmid'), width: 80, mono: true, sortValue: g => Number(g.vmid), render: g => g.vmid },
                { key: 'name', label: t('name'), flex: true, min: 140, sortValue: g => g.name || '', text: g => g.name || '', render: g => g.name || '-' },
                { key: 'type', label: t('type'), width: 100, render: g => typeWord(g) },
                { key: 'node', label: t('node'), width: 120, mono: true, render: g => g.node || '-' },
                { key: 'status', label: t('status'), width: 110, sortValue: g => g.status || '', render: g => <CrStateBadge state={g.status} /> },
                { key: 'disks', label: t('disks'), flex: true, min: 260, sortable: false,
                  render: g => {
                      const ds = cetraList(g.disks);
                      if (!ds.length) return <span className="cr-muted">{g.type === 'lxc' ? t('crCetraNoAio') : '-'}</span>;
                      return (
                          <span className="cr-oc-row">
                              {ds.map(x => (
                                  <span key={x.key} data-cr-cetra-disk={x.key} data-cr-cetra-aio={x.aio || 'default'}>
                                      <CrBadge tone={x.aio ? CR_CETRA_AIO[x.aio] || 'neutral' : 'success'} dot={false}>
                                          {`${x.key}: ${x.aio ? `aio=${x.aio}` : t('crCetraAioDefault')}`}
                                      </CrBadge>
                                  </span>
                              ))}
                          </span>
                      );
                  } },
                { key: 'warn', label: '', menuLabel: t('crCetraThreadsWarn'), width: 120, sortable: false, resizable: false,
                  render: g => (g.threads === true ? (
                      <span title={t('crCetraThreadsWhy')} data-cr-cetra-threads={g.vmid}><CrBadge tone="error">{t('crCetraThreadsWarn')}</CrBadge></span>
                  ) : null) },
            ];
            if (!data) {
                if (gs.state === 'loading') return <CrNcState id="cetra-guests" kind="loading">{t('crCetraGuestsReading')}</CrNcState>;
                if (gs.state === 'error') return <CrNcState id="cetra-guests" kind={gs.busy ? 'warning' : 'error'} onRetry={onRead} data-cr-cetra-guests-error={gs.code || ''}>{gs.err}</CrNcState>;
                return <CrNcState id="cetra-guests" kind="info">{t('crCetraGuestsNotRead')}</CrNcState>;
            }
            const stores = cetraList(data.datastores).filter(d => d && d.storage);
            return (
                <div className="cr-oc-stack" data-cr-cetra-guests-tab="">
                    {gs.state === 'loading' && <CrNcState id="cetra-guests" kind="loading">{t('crCetraGuestsReading')}</CrNcState>}
                    {gs.state === 'error' && <CrNcState id="cetra-guests" kind="warning" data-cr-cetra-guests-error={gs.code || ''}>{gs.err}</CrNcState>}
                    {data.truncated === true && (
                        <CrNcState id="cetra-guests-cut" kind="warning" data-cr-cetra-truncated="">{crFill(t('crCetraGuestsCut'), { n: CR_CETRA_GUESTS_MAX })}</CrNcState>
                    )}
                    {!stores.length && <CrNcState id="cetra-guests-none" kind="info">{t('crCetraNoStores')}</CrNcState>}
                    {stores.map(d => {
                        const list = cetraList(d.guests).filter(g => g && g.vmid != null);
                        const threads = list.filter(g => g.threads === true);
                        return (
                            <section key={d.storage} className="cr-oc-stack" data-cr-cetra-guests={d.storage}>
                                {d.read === false && (
                                    <CrNcState id={`cetra-guests-${d.storage}`} kind="warning" data-cr-cetra-guests-unread={d.storage}>{crFill(t('crCetraGuestsUnread'), { id: d.storage })}</CrNcState>
                                )}
                                {threads.length > 0 && (
                                    <div className="cr-callout cr-callout-error" role="alert" data-cr-cetra-threads-note={d.storage}>
                                        <Icons.AlertCircle className="w-4 h-4" />
                                        <div>
                                            <div className="cr-strong">{crFill(t('crCetraThreadsTitle'), { id: d.storage, guests: threads.map(crCetraGuestName).join(', ') })}</div>
                                            <div>
                                                {t('crCetraThreadsWhy')}{' '}
                                                <span className="cr-oc-guide"><a href={`${CETRA_GUIDE}#guest-disks-and-aio`} target="_blank" rel="noopener noreferrer">{t('cetraGuide')}</a></span>
                                            </div>
                                        </div>
                                    </div>
                                )}
                                {/* a read that is not complete lists what it found, and never says there is none */}
                                {(d.read !== false || list.length > 0) && (
                                    <CrTable id="cetra-menu-guests" columns={columns} rows={list} rowKey={g => `${g.type}-${g.vmid}`} rowHeight={30} columnMenu={false}
                                        ariaLabel={crFill(t('crCetraGuestsOf'), { id: d.storage })} emptyText={crFill(t('crCetraGuestsNone'), { id: d.storage })}
                                        rowAttrs={g => ({ 'data-cr-cetra-guest': String(g.vmid) })}
                                        toolbar={<span className="cr-table-title">{crFill(t('crCetraGuestsOf'), { id: d.storage })}</span>} />
                                )}
                            </section>
                        );
                    })}
                </div>
            );
        }

        // --- the restart of a stopped mount ---------------------------------------------------------

        // asks with the experimental acknowledgement, names the guests of that node the guest read
        // found on the datastore, and keeps what the server refused in the dialog
        function CrCetraRestartDialog({ rs, guests, onAck, onCancel, onGo }) {
            const { t } = useTranslation();
            const { sid, node } = rs;
            const ds = guests && cetraList(guests.datastores).find(d => d && d.storage === sid);
            const here = ds ? cetraList(ds.guests).filter(g => g && g.node === node) : null;
            // read false: a content list or a guest config did not come, so the list may miss a guest
            const part = !!ds && ds.read === false;
            return (
                <CrUpdDialog id="cetra-restart" title={crFill(t('crCetraRsTitle'), { id: sid, node })} busy={rs.busy} onCancel={onCancel} wide
                    footer={(
                        <>
                            <CrButton onClick={onCancel} disabled={rs.busy} data-cr-cetra-rs-cancel="">{t('cancel')}</CrButton>
                            <CrButton variant="primary" icon={<Icons.RotateCw />} onClick={onGo} disabled={rs.busy || !rs.ack} data-cr-cetra-rs-go="">
                                {rs.busy ? t('crCetraRsRunning') : t('crCetraRestart')}
                            </CrButton>
                        </>
                    )}>
                    <div className="cr-nc-confirm" data-cr-cetra-rs={`${sid}@${node}`}>
                        <p className="cr-oc-row"><CrBadge tone="warning" dot={false}>{t('cetraBadge')}</CrBadge></p>
                        <p data-cr-cetra-rs-state="">{crFill(t('crCetraRsState'), { id: sid, node, state: rs.state || '-' })}</p>
                        <p className="cr-strong" data-cr-cetra-rs-guests-first="">{crFill(t('crCetraRsGuestsFirst'), { id: sid, node })}</p>
                        <p>{crFill(t('crCetraRsText'), { id: sid, node })}</p>
                        {part && <p className="cr-tone-text cr-tone-warning" data-cr-cetra-rs-guests-part="">{crFill(t('crCetraRsGuestsPart'), { id: sid, node })}</p>}
                        {here && here.length > 0 && <p className="cr-muted">{crFill(t('crCetraRsGuestsSeen'), { id: sid, node })}</p>}
                        {here && here.length > 0 && (
                            <ul className="cr-dc-cetra-items" data-cr-cetra-rs-guests="">
                                {here.map(g => (
                                    <li key={g.vmid} data-cr-cetra-rs-guest={g.vmid}>
                                        <span className="cr-mono">{crCetraGuestName(g)}</span>
                                        <CrStateBadge state={g.status} />
                                    </li>
                                ))}
                            </ul>
                        )}
                        {here && !here.length && !part && <p className="cr-muted" data-cr-cetra-rs-no-guests="">{crFill(t('crCetraRsNoGuests'), { id: sid, node })}</p>}
                        <label className="cr-nn-ack">
                            <input type="checkbox" checked={!!rs.ack} disabled={rs.busy} onChange={e => onAck(e.target.checked)} data-cr-cetra-rs-ack="" />
                            <span>{t('cetraAck')}</span>
                        </label>
                        {rs.busy && <CrNcState id="cetra-rs-busy" kind="loading">{t('crCetraRsRunningLong')}</CrNcState>}
                        {rs.fail && !rs.busy && <CrDcCetraOutcome out={rs.fail} />}
                    </div>
                </CrUpdDialog>
            );
        }

        // --- the view -------------------------------------------------------------------------------

        // st: the cetrafs status of DatacenterTab (useCetrafsStatus), menu: useCrCetraMenu,
        // fetcher: its authFetch. onChanged runs after a mount came back
        function CrCetrafs({ clusterId, st, menu, fetcher, addToast, onChanged }) {
            const { t } = useTranslation();
            const { user, haReadOnly } = useAuth();
            const may = cetraGate(user, haReadOnly);
            const [tab, setTab] = useState('datastores');
            const [gs, setGs] = useState({ state: 'idle', data: null, err: '', code: '', busy: false });
            const [rs, setRs] = useState(null);
            const alive = useRef(true);
            const gSeq = useRef(0);
            const rsSeq = useRef(0);
            const data = st && st.cid === clusterId ? st.data : null;
            const loading = !!st && st.state === 'loading';
            // the moment the answer shown came: the last seen times are from then
            const readAt = useMemo(() => (data ? Date.now() : 0), [data]);
            const state = data && CETRA_STATE[data.state];

            const readGuests = async () => {
                const my = ++gSeq.current;
                setGs(g => ({ ...g, state: 'loading', err: '', code: '', busy: false }));
                let res = null, body = null;
                try {
                    res = await fetcher(`${crCetraBase(clusterId)}/guests`);
                    body = res ? await res.json().catch(() => null) : null;
                } catch (e) { /* said below */ }
                if (!alive.current || my !== gSeq.current) return;
                if (res && res.ok && body && Array.isArray(body.datastores)) {
                    setGs({ state: 'ok', data: body, err: '', code: '', busy: false });
                    return;
                }
                const code = body && typeof body.error_code === 'string' ? body.error_code : '';
                const busy = /_busy$/.test(code);
                const err = busy ? t('cetraReadBusy') : code === 'cetrafs_pve_unreadable' ? t('crCetraGuestsPveUnread')
                    : !res ? t('crCetraGuestsFailed') : (body && body.error) || t('crCetraGuestsFailed');
                setGs(g => ({ ...g, state: 'error', err, code, busy }));
            };
            const readStatus = () => { if (st && st.state !== 'loading') st.read(); };
            const again = () => {
                readStatus();
                if (gs.state !== 'idle' || tab === 'guests') readGuests();
            };
            const pickTab = (id) => {
                setTab(id);
                // the guest read goes out the first time its tab opens
                if (id === 'guests' && gs.state === 'idle') readGuests();
            };

            useEffect(() => {
                alive.current = true;
                readStatus();
                return () => { alive.current = false; };
            }, []);

            const openRestart = (sid, node, stateText) => {
                rsSeq.current++;
                setRs({ sid, node, state: stateText, ack: false, busy: false, fail: null });
            };
            const closeRestart = () => setRs(r => (r && r.busy ? r : null));
            const ackRestart = (on) => setRs(r => (r && !r.busy ? { ...r, ack: !!on } : r));
            const goRestart = async () => {
                if (!rs || rs.busy || !rs.ack || !may.settings) return;
                const my = ++rsSeq.current;
                const { sid, node } = rs;
                setRs(r => ({ ...r, busy: true, fail: null }));
                let res = null, body = null;
                try {
                    res = await fetcher(`${crCetraBase(clusterId)}/datastores/${encodeURIComponent(sid)}/restart`, {
                        method: 'POST', headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ node, experimental_ack: true }),
                    });
                    body = res ? await res.json().catch(() => null) : null;
                } catch (e) { /* said below */ }
                if (res && res.ok && body && body.success === true) {
                    addToast(crFill(t('crCetraRsDone'), { id: body.storage || sid, node: body.node || node }), 'success');
                    if (alive.current && my === rsSeq.current) setRs(null);
                    // both read this cluster: once another one is picked, its own reads stand
                    if (st && st.shows(clusterId)) {
                        st.read();
                        if (onChanged) onChanged();
                    }
                    return;
                }
                const fail = crCetraRestartOutcome(body, res, sid, node, t);
                if (!alive.current || my !== rsSeq.current) { addToast(fail.head, 'error'); return; }
                setRs(r => (r ? { ...r, busy: false, fail } : r));
            };

            if (!may.view) return null;
            const stores = data ? cetraList(data.datastores).filter(d => d && d.storage) : [];
            const names = stores.length ? stores.map(d => d.storage) : menu ? menu.datastores.map(d => d.storage) : [];
            const label = {
                datastores: crFill(t('crCetraTabStores'), { n: data ? stores.length : names.length }),
                nodes: t('crCetraTabNodes'), kernels: t('crCetraTabKernels'), guests: t('crCetraTabGuests'),
            };
            const icon = { datastores: Icons.HardDrive, nodes: Icons.Server, kernels: Icons.Cpu, guests: Icons.Monitor };
            const panel = (id, children) => (
                <div key={id} role="tabpanel" className="cr-oc-tabpanel" data-cr-cetra-tab={id} aria-label={label[id]} hidden={id !== tab}>{children}</div>
            );

            return (
                <div className="cr-oc" data-cr-cetra-menu="">
                    <CrObjectHeader kind="cetrafs" icon={<CrCetraIcon />} name={t('cetraStatusTitle')}
                        status={state && <span data-cr-cetra-menu-state={data.state}><CrBadge tone={state[1]}>{t(state[0])}</CrBadge></span>}
                        badges={<span data-cr-cetra-menu-badge=""><CrBadge tone="warning" dot={false}>{t('cetraBadge')}</CrBadge></span>}
                        meta={[
                            { key: 'stores', label: t('cetraDatastoresTitle'), value: names.length ? names.join(', ') : '-' },
                            { key: 'read', label: t('crCetraReadAt'), value: readAt ? crFmtTime(new Date(readAt)) : t('crCetraNotYet') },
                        ]}
                        actions={(
                            <CrButton icon={loading ? <span className="cr-spinner" /> : <Icons.RefreshCw />} onClick={again} disabled={loading}
                                data-cr-cetra-again="">{t('crCetraReadAgain')}</CrButton>
                        )} />
                    <CrCetraBanner />
                    {loading && <CrNcState id="cetra-status" kind="loading">{t('cetraReading')}</CrNcState>}
                    {!loading && st && st.state === 'error' && (
                        <CrNcState id="cetra-status" kind={st.code === 'cetrafs_read_busy' ? 'warning' : 'error'} onRetry={readStatus}
                            data-cr-cetra-status-error={st.code || ''}>
                            {data ? crFill(t('crCetraStatusOld'), { why: st.err }) : st.err}
                        </CrNcState>
                    )}
                    {!data && !loading && st && st.state === 'idle' && <CrNcState id="cetra-status" kind="info">{t('cetraNotRead')}</CrNcState>}
                    {data && (
                        <>
                            <CrTabs id="cetra" label={t('cetraStatusTitle')} active={tab} onChange={pickTab}
                                tabs={CR_CETRA_TABS.map(id => { const I = icon[id]; return { id, icon: <I />, label: label[id], hook: { 'data-cr-cetra-tab-btn': id } }; })} />
                            {panel('datastores', <CrCetraStores data={data} menu={menu} readAt={readAt} may={may} onRestart={openRestart} />)}
                            {panel('nodes', <CrCetraNodes data={data} />)}
                            {panel('kernels', <CrCetraKernels data={data} />)}
                            {panel('guests', <CrCetraGuests gs={gs} onRead={readGuests} />)}
                        </>
                    )}
                    {rs && <CrCetraRestartDialog rs={rs} guests={gs.data} onAck={ackRestart} onCancel={closeRestart} onGo={goRestart} />}
                </div>
            );
        }
