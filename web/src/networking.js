        // ═══════════════════════════════════════════════
        // PegaProx - Networking
        // Cluster-wide network overview with VM mapping
        // ═══════════════════════════════════════════════
        // NS: Mar 2026 - Corporate layout network tab
        function NetworkTab({ clusterId, addToast, initialNetwork }) {
            const { t } = useTranslation();
            const { getAuthHeaders, isAdmin } = useAuth();
            const { isCorporate } = useLayout();
            const [loading, setLoading] = useState(true);
            const [networks, setNetworks] = useState([]);
            const [selectedNetwork, setSelectedNetwork] = useState(null);
            const [searchTerm, setSearchTerm] = useState('');
            const [expandedBridges, setExpandedBridges] = useState({});

            const authFetch = async (url, opts = {}) => {
                try {
                    return await fetch(url, { ...opts, credentials: 'include', headers: { ...opts.headers, ...getAuthHeaders() } });
                } catch { return null; }
            };

            // LW Nov 2026 - only the latest load may fill the tab: an answer that comes in after
            // a cluster switch or a newer refresh is dropped
            const loadSeq = useRef(0);

            // load networks for this cluster
            const fetchNetworks = async () => {
                const seq = ++loadSeq.current;
                const stale = () => seq !== loadSeq.current;
                setLoading(true);
                try {
                    const resp = await authFetch(`${API_URL}/clusters/${clusterId}/networks`);
                    if (stale()) return;
                    if (resp && resp.ok) {
                        const data = await resp.json();
                        if (stale()) return;
                        // LW Nov 2026 - an XCP-ng pool used to answer the bare list, take either
                        const list = Array.isArray(data) ? data : (data?.networks || []);
                        setNetworks(list);
                        // auto-select from sidebar click, else keep the pick if this list has it, else the first.
                        // After a cluster switch selectedNetwork still names a network of the cluster before
                        if (list.length > 0) {
                            const has = name => name && list.some(n => n.name === name);
                            const pick = has(initialNetwork) ? initialNetwork
                                : has(selectedNetwork) ? selectedNetwork : list[0].name;
                            setSelectedNetwork(pick);
                        }
                    } else {
                        // endpoint returned error - show empty state
                        setNetworks([]);
                    }
                } catch (err) {
                    if (stale()) return;
                    console.error('fetch networks:', err);
                    setNetworks([]);
                }
                setLoading(false);
            };

            useEffect(() => {
                if (clusterId) fetchNetworks();
                return () => { setNetworks([]); setSelectedNetwork(null); };
            }, [clusterId]);

            // sidebar click → jump to that network
            useEffect(() => {
                if (initialNetwork && networks.length > 0) {
                    setSelectedNetwork(initialNetwork);
                }
            }, [initialNetwork]);

            const filteredNetworks = searchTerm
                ? networks.filter(n => n.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
                    n.comments?.toLowerCase().includes(searchTerm.toLowerCase()))
                : networks;

            const selected = networks.find(n => n.name === selectedNetwork);

            // LW: status dot for VM list
            const statusDot = (status) => {
                const color = status === 'running' ? '#60b515' : status === 'stopped' ? 'var(--corp-text-muted)' : '#efc006';
                return <span className="inline-block w-2 h-2 rounded-full mr-1.5" style={{background: color}} />;
            };

            if (loading) {
                return (
                    <div className="flex items-center justify-center py-20">
                        <Icons.RotateCw className="w-6 h-6 animate-spin" style={{color: isCorporate ? 'var(--corp-accent)' : undefined}} />
                        <span className="ml-3 text-gray-400">{t('loading')}...</span>
                    </div>
                );
            }

            if (!networks.length) {
                return (
                    <div className="flex flex-col items-center justify-center py-20 text-gray-500">
                        <Icons.Network className="w-10 h-10 mb-3 opacity-40" />
                        <span>{t('noNetworkData')}</span>
                    </div>
                );
            }

            // corporate layout - split pane
            if (isCorporate) {
                return (
                    <div className="flex h-full" style={{minHeight: '500px'}}>
                        {/* Left panel - network list */}
                        <div className="w-64 flex-shrink-0 border-r" style={{borderColor: 'var(--corp-border-medium)', background: 'var(--corp-bar-track)'}}>
                            <div className="p-2 border-b" style={{borderColor: 'var(--corp-border-medium)'}}>
                                <div className="relative">
                                    <Icons.Search className="w-3.5 h-3.5 absolute left-2 top-1/2 -translate-y-1/2" style={{color: 'var(--corp-text-muted)'}} />
                                    <input
                                        value={searchTerm} onChange={e => setSearchTerm(e.target.value)}
                                        placeholder={t('search') + '...'}
                                        className="w-full pr-2 py-1 text-[13px] bg-transparent border rounded text-white placeholder-gray-500"
                                        style={{paddingLeft: '28px', borderColor: 'var(--corp-border-medium)'}}
                                    />
                                </div>
                            </div>
                            <div className="overflow-y-auto" style={{maxHeight: 'calc(100vh - 280px)'}}>
                                {filteredNetworks.map(net => {
                                    const isActive = net.active;
                                    const vmCount = net.vms?.length || 0;
                                    const isSel = selectedNetwork === net.name;
                                    return (
                                        <div
                                            key={net.name}
                                            onClick={() => setSelectedNetwork(net.name)}
                                            className="flex items-center gap-2 px-3 py-1.5 cursor-pointer text-[13px]"
                                            style={isSel
                                                ? {background: '#324f61', color: '#e9ecef'}
                                                : {color: isActive ? 'var(--corp-text-secondary)' : 'var(--corp-text-muted)'}}
                                            onMouseEnter={e => { if (!isSel) { e.currentTarget.style.background = '#29414e'; }}}
                                            onMouseLeave={e => { if (!isSel) { e.currentTarget.style.background = ''; }}}
                                        >
                                            <Icons.Network className="w-4 h-4 flex-shrink-0" style={{color: isActive ? 'var(--corp-accent)' : 'var(--corp-text-muted)'}} />
                                            <span className="flex-1 truncate">{net.name}</span>
                                            <span className="text-[11px]" style={{color: 'var(--corp-text-muted)'}}>{vmCount}</span>
                                        </div>
                                    );
                                })}
                            </div>
                        </div>

                        {/* Right panel - detail */}
                        <div className="flex-1 overflow-y-auto">
                            {selected ? (
                                <div>
                                    {/* Header */}
                                    <div className="corp-content-header">
                                        <div className="flex items-center gap-2">
                                            <Icons.Network className="w-4 h-4" style={{color: 'var(--corp-accent)'}} />
                                            <span className="font-medium text-white">{selected.name}</span>
                                            {selected.type === 'OVSBridge' && (
                                                <span className="corp-badge-blue text-[10px] px-1.5 py-0.5 rounded">OVS</span>
                                            )}
                                        </div>
                                        <button onClick={fetchNetworks} className="p-1 rounded hover:bg-white/10" title={t('refreshData')}>
                                            <Icons.RotateCw className="w-3.5 h-3.5" style={{color: 'var(--corp-text-muted)'}} />
                                        </button>
                                    </div>

                                    {/* Properties */}
                                    <div className="p-4 space-y-4">
                                        <div className="corp-property-grid">
                                            <span style={{color: 'var(--corp-text-muted)'}}>{t('type')}</span>
                                            <span className="text-white">{selected.type}</span>

                                            {selected.address && <>
                                                <span style={{color: 'var(--corp-text-muted)'}}>IP</span>
                                                <span className="text-white">{selected.cidr || selected.address}</span>
                                            </>}

                                            {selected.gateway && <>
                                                <span style={{color: 'var(--corp-text-muted)'}}>Gateway</span>
                                                <span className="text-white">{selected.gateway}</span>
                                            </>}

                                            {selected.bridge_ports && <>
                                                <span style={{color: 'var(--corp-text-muted)'}}>{t('bridgePorts')}</span>
                                                <span className="text-white">{selected.bridge_ports}</span>
                                            </>}

                                            {selected.comments && <>
                                                <span style={{color: 'var(--corp-text-muted)'}}>{t('description')}</span>
                                                <span className="text-white">{selected.comments}</span>
                                            </>}

                                            <span style={{color: 'var(--corp-text-muted)'}}>{t('presentOnNodes')}</span>
                                            <span className="text-white">{selected.nodes?.join(', ') || '-'}</span>
                                        </div>

                                        {/* Connected VMs section */}
                                        <div>
                                            <div className="corp-section-header" style={{marginBottom: '8px'}}>
                                                {t('connectedVms')} ({selected.vms?.length || 0})
                                            </div>

                                            {selected.vms?.length > 0 ? (
                                                <div className="corp-datagrid">
                                                    <table className="w-full text-[13px]">
                                                        <thead>
                                                            <tr>
                                                                <th className="text-left py-1.5 px-3 font-medium" style={{color: 'var(--corp-text-secondary)'}}>{t('status')}</th>
                                                                <th className="text-left py-1.5 px-3 font-medium" style={{color: 'var(--corp-text-secondary)'}}>{t('name')}</th>
                                                                <th className="text-left py-1.5 px-3 font-medium" style={{color: 'var(--corp-text-secondary)'}}>VMID</th>
                                                                <th className="text-left py-1.5 px-3 font-medium" style={{color: 'var(--corp-text-secondary)'}}>{t('type')}</th>
                                                                <th className="text-left py-1.5 px-3 font-medium" style={{color: 'var(--corp-text-secondary)'}}>{t('node')}</th>
                                                                <th className="text-left py-1.5 px-3 font-medium" style={{color: 'var(--corp-text-secondary)'}}>Interface</th>
                                                            </tr>
                                                        </thead>
                                                        <tbody>
                                                            {selected.vms.map((vm, i) => (
                                                                <tr key={`${vm.vmid}-${vm.iface}-${i}`}
                                                                    className="border-t"
                                                                    style={{borderColor: 'var(--corp-divider)'}}
                                                                    onMouseEnter={e => e.currentTarget.style.background = 'var(--color-hover)'}
                                                                    onMouseLeave={e => e.currentTarget.style.background = ''}
                                                                >
                                                                    <td className="py-1.5 px-3 text-white">
                                                                        {statusDot(vm.status)}
                                                                        {vm.status}
                                                                    </td>
                                                                    <td className="py-1.5 px-3 text-white">{vm.name || '-'}</td>
                                                                    <td className="py-1.5 px-3" style={{color: 'var(--corp-text-secondary)'}}>{vm.vmid}</td>
                                                                    <td className="py-1.5 px-3" style={{color: 'var(--corp-text-secondary)'}}>
                                                                        {vm.type === 'qemu' ? 'VM' : 'CT'}
                                                                    </td>
                                                                    <td className="py-1.5 px-3" style={{color: 'var(--corp-text-secondary)'}}>{vm.node}</td>
                                                                    <td className="py-1.5 px-3" style={{color: 'var(--corp-text-muted)'}}>{vm.iface}</td>
                                                                </tr>
                                                            ))}
                                                        </tbody>
                                                    </table>
                                                </div>
                                            ) : (
                                                <div className="text-center py-6" style={{color: 'var(--corp-text-muted)'}}>
                                                    {t('noVmsOnBridge')}
                                                </div>
                                            )}
                                        </div>
                                    </div>
                                </div>
                            ) : (
                                <div className="flex items-center justify-center h-full text-gray-500">
                                    {t('networkOverview')}
                                </div>
                            )}
                        </div>
                    </div>
                );
            }

            // modern layout - simpler card-based view
            return (
                <div className="space-y-4">
                    <div className="flex items-center justify-between">
                        <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                            <Icons.Network className="w-5 h-5 text-proxmox-orange" />
                            {t('networkOverview')}
                        </h3>
                        <button onClick={fetchNetworks} className="p-2 rounded-lg bg-proxmox-dark hover:bg-proxmox-hover text-gray-400 hover:text-white transition-colors">
                            <Icons.RotateCw className="w-4 h-4" />
                        </button>
                    </div>

                    <div className="grid gap-3">
                        {filteredNetworks.map(net => {
                            const expanded = expandedBridges[net.name];
                            const vmCount = net.vms?.length || 0;
                            return (
                                <div key={net.name} className="bg-proxmox-dark rounded-lg border border-proxmox-border overflow-hidden">
                                    <div
                                        className="flex items-center justify-between p-3 cursor-pointer hover:bg-proxmox-hover transition-colors"
                                        onClick={() => setExpandedBridges(prev => ({...prev, [net.name]: !prev[net.name]}))}
                                    >
                                        <div className="flex items-center gap-3">
                                            <Icons.Network className={`w-5 h-5 ${net.active ? 'text-blue-400' : 'text-gray-600'}`} />
                                            <div>
                                                <span className="font-medium text-white">{net.name}</span>
                                                {net.cidr && <span className="ml-2 text-sm text-gray-400">{net.cidr}</span>}
                                                {net.comments && <span className="ml-2 text-sm text-gray-500">— {net.comments}</span>}
                                            </div>
                                        </div>
                                        <div className="flex items-center gap-3">
                                            <span className="text-sm text-gray-400">
                                                {vmCount} {vmCount === 1 ? 'VM' : 'VMs'}
                                            </span>
                                            <span className="text-xs text-gray-500">{net.nodes?.join(', ')}</span>
                                            <Icons.ChevronDown className={`w-4 h-4 text-gray-500 transition-transform ${expanded ? 'rotate-180' : ''}`} />
                                        </div>
                                    </div>

                                    {expanded && (
                                        <div className="border-t border-proxmox-border">
                                            {net.bridge_ports && (
                                                <div className="px-4 py-2 text-sm">
                                                    <span className="text-gray-500">{t('bridgePorts')}:</span>
                                                    <span className="ml-2 text-gray-300">{net.bridge_ports}</span>
                                                </div>
                                            )}
                                            {vmCount > 0 ? (
                                                <table className="w-full text-sm">
                                                    <thead>
                                                        <tr className="border-b border-proxmox-border">
                                                            <th className="text-left px-4 py-2 text-gray-400 font-medium">{t('name')}</th>
                                                            <th className="text-left px-4 py-2 text-gray-400 font-medium">VMID</th>
                                                            <th className="text-left px-4 py-2 text-gray-400 font-medium">{t('status')}</th>
                                                            <th className="text-left px-4 py-2 text-gray-400 font-medium">{t('node')}</th>
                                                            <th className="text-left px-4 py-2 text-gray-400 font-medium">Interface</th>
                                                        </tr>
                                                    </thead>
                                                    <tbody>
                                                        {net.vms.map((vm, i) => (
                                                            <tr key={`${vm.vmid}-${vm.iface}-${i}`} className="border-b border-proxmox-border/50 hover:bg-proxmox-hover/50">
                                                                <td className="px-4 py-1.5 text-white">{vm.name || '-'}</td>
                                                                <td className="px-4 py-1.5 text-gray-300">{vm.vmid}</td>
                                                                <td className="px-4 py-1.5">
                                                                    {statusDot(vm.status)}
                                                                    <span className="text-gray-300">{vm.status}</span>
                                                                </td>
                                                                <td className="px-4 py-1.5 text-gray-400">{vm.node}</td>
                                                                <td className="px-4 py-1.5 text-gray-500">{vm.iface}</td>
                                                            </tr>
                                                        ))}
                                                    </tbody>
                                                </table>
                                            ) : (
                                                <div className="px-4 py-3 text-gray-500 text-sm">{t('noVmsOnBridge')}</div>
                                            )}
                                        </div>
                                    )}
                                </div>
                            );
                        })}
                    </div>
                </div>
            );
        }

        // ═══════════════════════════════════════════════
        // LW Dec 2026 (#542) - Incus: the networks of the cluster
        // A managed bridge is made on every member and then finalized by the server
        // (core/incus_network.py); the host interfaces Incus lists are shown, never changed. The dialog
        // asks the addresses in Incus' words: auto (Incus picks a free subnet), none, or one typed.
        // ═══════════════════════════════════════════════

        // a network name PegaProx sends (core/incus_client.NETWORK_RE), 'none' is Incus' own word
        const INCUS_NET_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/;
        const INCUS_NET_V4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/([0-9]|[12][0-9]|3[0-2])$/;
        const INCUS_NET_V6 = /^[0-9A-Fa-f:]{2,39}\/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$/;

        // the body of POST .../incus/networks (a bridge, the only kind it makes)
        function incusNetworkBody(f) {
            const addr = (mode, typed) => (mode === 'custom' ? String(typed || '').trim() : mode);
            const config = { 'ipv4.address': addr(f.v4, f.v4Addr), 'ipv6.address': addr(f.v6, f.v6Addr) };
            if (f.v4 !== 'none') config['ipv4.nat'] = f.nat ? 'true' : 'false';
            if (f.v6 !== 'none') config['ipv6.nat'] = f.nat ? 'true' : 'false';
            const b = { name: String(f.name || '').trim(), config };
            if (String(f.description || '').trim()) b.description = String(f.description).trim();
            return b;
        }

        function incusNetworkErrs(f, t) {
            const e = {};
            const name = String(f.name || '').trim();
            if (!name) e.name = t('incusNetNameNeeded');
            else if (!INCUS_NET_NAME.test(name) || name.toLowerCase() === 'none') e.name = t('incusNetNameBad');
            if (f.v4 === 'custom' && !INCUS_NET_V4.test(String(f.v4Addr || '').trim())) e.v4 = t('incusNetV4Bad');
            if (f.v6 === 'custom' && !INCUS_NET_V6.test(String(f.v6Addr || '').trim())) e.v6 = t('incusNetV6Bad');
            return e;
        }

        // LW Dec 2026 - a new bridge on every member. Provided for the node views as well:
        // onCreated(answer) after the server took it, onClose either way
        function IncusNetworkCreateDialog({ clusterId, onClose, onCreated }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const sk = useIncusSkin();
            const cbase = `/clusters/${encodeURIComponent(clusterId)}`;
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const [f, setF] = useState({ name: '', description: '', v4: 'auto', v4Addr: '', v6: 'none', v6Addr: '', nat: true });
            const set = (k, v) => setF(o => ({ ...o, [k]: v }));
            const [members, setMembers] = useState({ state: 'loading', rows: [], why: '' });
            const [busy, setBusy] = useState(false);
            const [err, setErr] = useState('');
            const [shown, setShown] = useState(false);
            const readMembers = () => {
                incusApi(getAuthHeaders, 'GET', `${cbase}/nodes-status`).then(r => {
                    if (!alive.current) return;
                    setMembers(incusReadState(r, t, r.ok && Array.isArray(r.data) ? r.data.filter(n => n && typeof n.node === 'string') : undefined));
                });
            };
            useEffect(readMembers, [clusterId]);
            const offline = members.rows.filter(m => m.status !== 'online').map(m => m.node);
            const errs = incusNetworkErrs(f, t);
            const blocked = members.state !== 'ok' || offline.length > 0;
            const submit = async () => {
                setShown(true);
                if (busy || blocked || Object.keys(errs).length) return;
                setBusy(true);
                setErr('');
                const r = await incusApi(getAuthHeaders, 'POST', `${cbase}/incus/networks`, incusNetworkBody(f));
                if (!alive.current) return;
                setBusy(false);
                if (!r.ok) {
                    setErr(PegaProxApiErrors.coded(r.data, t, r.status ? t('incusNetCreateFailed') : t('connectionError')));
                    return;
                }
                if (onCreated) onCreated(r.data || {});
                onClose();
            };
            const show = (k) => (shown ? errs[k] : '');
            const addr = (ver) => {
                const mode = f[ver];
                const field = `${ver}Addr`;
                return (
                    <IncusField label={t(ver === 'v4' ? 'incusNetV4' : 'incusNetV6')} error={show(ver)} field={ver}
                        hint={mode === 'auto' ? t('incusNetAutoHint') : undefined} htmlFor={`incus-net-${ver}`}>
                        {(a) => (
                        <div className={sk.cr ? 'cr-cw-cols' : 'flex gap-2'}>
                            <select className={sk.select} value={mode} onChange={e => set(ver, e.target.value)} data-incus-net-field={ver} id={`incus-net-${ver}`} {...a}>
                                <option value="auto">{t('incusNetAuto')}</option>
                                <option value="none">{t('incusNetNone')}</option>
                                <option value="custom">{t('incusNetCustom')}</option>
                            </select>
                            {mode === 'custom' && (
                                <input className={sk.input} value={f[field]} onChange={e => set(field, e.target.value)} spellCheck={false} autoComplete="off"
                                    placeholder={ver === 'v4' ? '10.70.0.1/24' : 'fd42:70::1/64'} data-incus-net-field={field}
                                    aria-label={t(ver === 'v4' ? 'incusNetV4' : 'incusNetV6')} {...a} />
                            )}
                        </div>
                        )}
                    </IncusField>
                );
            };
            const footer = (
                <>
                    <button type="button" className={sk.btn} onClick={onClose} disabled={busy} data-incus-net-cancel="">{t('cancel')}</button>
                    <button type="button" className={sk.primary} onClick={submit} disabled={busy || blocked} data-incus-net-create="">
                        {busy ? t('incusNetCreating') : t('incusNetCreate')}
                    </button>
                </>
            );
            return (
                <IncusDialog id="net-create" title={t('incusNetCreateTitle')} sub={t('incusNetCreateSub')} busy={busy} onClose={onClose} footer={footer}>
                    {members.state === 'unread' || members.state === 'error' ? <IncusUnread id="net-members" read={members} onRetry={readMembers} /> : null}
                    {offline.length > 0 && (
                        <IncusNote tone="warning" hook={{ 'data-incus-net-offline': offline.join(',') }} onRetry={readMembers}>{incusT(t, 'incusNetMemberOffline', { members: offline.join(', ') })}</IncusNote>
                    )}
                    <IncusField label={t('name')} error={show('name')} field="name" hint={t('incusNetNameHint')}>
                        <input className={sk.input} value={f.name} onChange={e => set('name', e.target.value)} spellCheck={false} autoComplete="off"
                            maxLength={15} placeholder="incusbr2" data-incus-net-field="name" />
                    </IncusField>
                    {addr('v4')}
                    {addr('v6')}
                    {(f.v4 !== 'none' || f.v6 !== 'none') && (
                        <label className={sk.cr ? 'cr-vc-hint' : 'flex items-center gap-2 text-sm text-gray-300'}>
                            <input type="checkbox" checked={f.nat} onChange={e => set('nat', e.target.checked)} data-incus-net-field="nat" /> {t('incusNetNat')}
                        </label>
                    )}
                    <IncusField label={t('description')} field="description">
                        <input className={sk.input} value={f.description} onChange={e => set('description', e.target.value)} data-incus-net-field="description" />
                    </IncusField>
                    {err && <IncusNote tone="error" hook={{ 'data-incus-net-error': '' }}>{err}</IncusNote>}
                </IncusDialog>
            );
        }

        // the networks of an Incus cluster (GET .../networks), with the guests on each
        function IncusNetworksPanel({ clusterId, addToast }) {
            const { t } = useTranslation();
            const { getAuthHeaders, isAdmin, user, haReadOnly } = useAuth();
            const sk = useIncusSkin();
            const cbase = `/clusters/${encodeURIComponent(clusterId)}`;
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const [read, setRead] = useState({ state: 'loading', rows: [], why: '' });
            const [creating, setCreating] = useState(false);
            const [removing, setRemoving] = useState(null);
            const tok = useRef(0);
            const load = () => {
                const my = ++tok.current;
                setRead(r => ({ ...r, state: 'loading' }));
                incusApi(getAuthHeaders, 'GET', `${cbase}/networks`).then(r => {
                    if (!alive.current || tok.current !== my) return;
                    const list = r.ok ? (Array.isArray(r.data) ? r.data : (r.data && Array.isArray(r.data.networks) ? r.data.networks : null)) : null;
                    // an answer that is no list of networks was not read either
                    if (r.ok && !list) { setRead({ state: 'unread', rows: [], why: t('incusNotRead') }); return; }
                    setRead(incusReadState(r, t, r.ok ? list.filter(n => n && typeof n.name === 'string')
                        .sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true })) : undefined));
                });
            };
            useEffect(load, [clusterId]);
            const may = incusHolds(isAdmin, user, haReadOnly, 'node.network');
            const managed = (n) => n.managed !== false;
            const drop = async (n) => {
                const r = await incusApi(getAuthHeaders, 'DELETE', `${cbase}/incus/networks/${encodeURIComponent(n.name)}`);
                if (r.ok) {
                    if (addToast) addToast(incusT(t, 'incusNetDeleted', { name: n.name }));
                    load();
                    return '';
                }
                return PegaProxApiErrors.coded(r.data, t, r.status ? t('incusNetDeleteFailed') : t('connectionError'));
            };
            const guests = (n) => (Array.isArray(n.vms) ? n.vms.length : 0);
            const v4 = (n) => n.cidr || n.ipv4 || '-';
            const actions = (
                <>
                    <button type="button" className={sk.btn} onClick={load} data-incus-nets-refresh="">{t('refresh')}</button>
                    {may && <button type="button" className={sk.primary} onClick={() => setCreating(true)} data-incus-net-new="">{t('incusNetCreate')}</button>}
                </>
            );
            const dropBtn = (n) => (may && managed(n) && !guests(n) ? (
                <button type="button" className={sk.cr ? 'cr-btn cr-btn-xs cr-btn-danger' : 'px-2 py-1 text-xs rounded border border-red-500/40 text-red-400 hover:bg-red-500/10'}
                    onClick={() => setRemoving(n)} data-incus-net-delete={n.name}>{t('delete')}</button>
            ) : null);
            const kind = (n) => (managed(n) ? (n.type || 'bridge') : `${n.type || '-'} (${t('incusNetUnmanaged')})`);
            let list;
            if (read.state === 'unread' || read.state === 'error') list = <IncusUnread id="networks" read={read} onRetry={load} />;
            else if (sk.cr) {
                const columns = [
                    { key: 'name', label: t('name'), flex: true, min: 120, sortValue: n => n.name, render: n => <span className="cr-strong" data-incus-net={n.name}>{n.name}</span> },
                    { key: 'type', label: t('type'), width: 150, render: kind },
                    { key: 'status', label: t('status'), width: 100, render: n => (managed(n) ? <CrBadge tone={n.status === 'Created' ? 'success' : n.status === 'Errored' ? 'error' : 'warning'}>{n.status || '-'}</CrBadge> : <span className="cr-muted">-</span>) },
                    { key: 'v4', label: t('incusNetV4'), width: 140, mono: true, render: v4 },
                    { key: 'nat', label: 'NAT', width: 60, render: n => (n.nat ? t('yes') : '-') },
                    { key: 'guests', label: t('incusNetGuests'), width: 80, sortValue: guests, render: n => guests(n) },
                    { key: 'act', label: '', menuLabel: t('actions'), width: 90, sortable: false, resizable: false, render: dropBtn },
                ];
                list = <CrTable id="incus-networks" columns={columns} rows={read.rows} rowKey={n => n.name} rowHeight={30} loading={read.state === 'loading'}
                    emptyText={t('incusNetsEmpty')} columnMenu={false} toolbar={<h3 className="cr-panel-title">{t('incusNetsTitle')}</h3>} actions={actions} />;
            } else {
                list = read.state === 'loading' && !read.rows.length ? <p className="text-sm text-gray-400">{t('loading')}</p>
                    : !read.rows.length ? <p className="text-sm text-gray-400" data-incus-nets-empty="">{t('incusNetsEmpty')}</p> : (
                        <table className="w-full text-sm">
                            <thead><tr className="text-left text-gray-400 border-b border-proxmox-border">
                                <th className="py-2 pr-3">{t('name')}</th><th className="py-2 pr-3">{t('type')}</th><th className="py-2 pr-3">{t('status')}</th>
                                <th className="py-2 pr-3">{t('incusNetV4')}</th><th className="py-2 pr-3">NAT</th><th className="py-2 pr-3">{t('incusNetGuests')}</th><th className="py-2" />
                            </tr></thead>
                            <tbody>
                                {read.rows.map(n => (
                                    <tr key={n.name} className="border-b border-proxmox-border/50" data-incus-net={n.name}>
                                        <td className="py-2 pr-3 text-white font-medium">{n.name}</td>
                                        <td className="py-2 pr-3 text-gray-300">{kind(n)}</td>
                                        <td className="py-2 pr-3 text-gray-300">{managed(n) ? (n.status || '-') : '-'}</td>
                                        <td className="py-2 pr-3 font-mono text-gray-300">{v4(n)}</td>
                                        <td className="py-2 pr-3 text-gray-300">{n.nat ? t('yes') : '-'}</td>
                                        <td className="py-2 pr-3 text-gray-300">{guests(n)}</td>
                                        <td className="py-2 text-right">{dropBtn(n)}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    );
            }
            return (
                <div className={sk.cr ? 'cr-panel' : 'bg-proxmox-card border border-proxmox-border rounded-xl p-4 space-y-3'} data-incus-networks={read.state}>
                    {!sk.cr && (
                        <div className="flex items-center justify-between">
                            <h3 className="font-semibold text-white">{t('incusNetsTitle')}</h3>
                            <div className="flex items-center gap-2">{actions}</div>
                        </div>
                    )}
                    {sk.cr && (read.state === 'unread' || read.state === 'error') && <div className="cr-panel-header"><h3 className="cr-panel-title">{t('incusNetsTitle')}</h3><div className="cr-panel-actions">{actions}</div></div>}
                    {list}
                    {creating && <IncusNetworkCreateDialog clusterId={clusterId} onClose={() => setCreating(false)}
                        onCreated={() => { if (addToast) addToast(t('incusNetCreated')); load(); }} />}
                    {removing && <IncusConfirm id="net" title={incusT(t, 'incusNetDeleteTitle', { name: removing.name })} text={t('incusNetDeleteText')}
                        goLabel={t('delete')} onClose={() => setRemoving(null)} onGo={() => drop(removing)} />}
                </div>
            );
        }
