        // ═══════════════════════════════════════════════
        // PegaProx - Datacenter
        // DatacenterTab (HA, multipath, corosync, bridges)
        // ═══════════════════════════════════════════════
        // Datacenter Tab Component (embedded in main view)

        // LW Oct 2026 - the resource mappings of a cluster: directories (PVE 8.4+) to add, change
        // and remove, the PCI and USB mappings to look at. A directory mapping is what the virtiofs
        // share of a VM names, one absolute path per node; the server holds the same rules.
        const DM_ID_RE = /^[A-Za-z][A-Za-z0-9_-]{1,63}$/;
        // a guest given one of these can change the node itself
        const DM_SYSTEM_DIRS = ['/bin', '/boot', '/dev', '/etc', '/lib', '/lib64', '/proc', '/root', '/run', '/sbin', '/sys', '/usr'];

        function dmPathOk(path) {
            const p = String(path || '');
            return p.startsWith('/') && p.replace(/\/+/g, '') !== '' && p.length <= 4096
                && !/[;,=()\u0000-\u001f\u007f]/.test(p) && p === p.trimEnd() && !p.split('/').includes('..');
        }

        function dmSystemDir(path) {
            const p = String(path || '').replace(/\/+$/, '');
            return ['/var', '/var/lib'].includes(p) || DM_SYSTEM_DIRS.some(d => p === d || p.startsWith(d + '/'));
        }

        // '' when the form is fine, else the key of what is wrong with it
        function dmProblem(form, isNew) {
            if (isNew && !DM_ID_RE.test(form.id)) return 'dmBadId';
            if (!form.entries.length) return 'dmNoEntries';
            if (form.entries.some(e => !e.node)) return 'dmNoNode';
            if (new Set(form.entries.map(e => e.node)).size !== form.entries.length) return 'dmNodeTwice';
            if (form.entries.some(e => !dmPathOk(e.path))) return 'dmBadPath';
            return '';
        }

        // the nodes a PCI or USB mapping has a device on, from PVE's "node=..,path=.." entries
        const rmNodesOf = (row) => [...new Set((row.map || []).map(x => (String(x).match(/(?:^|,)node=([^,]+)/) || [])[1]).filter(Boolean))].sort();

        function DirMappingDialog({ mapping, nodes, onSave, onClose, t }) {
            const [form, setForm] = useState(() => ({
                id: mapping ? mapping.id : '',
                description: mapping ? (mapping.description || '') : '',
                entries: mapping ? mapping.entries.map(e => ({ node: e.node, path: e.path })) : [{ node: nodes[0] || '', path: '' }],
            }));
            const [busy, setBusy] = useState(false);
            const problem = dmProblem(form, !mapping);
            const setEntry = (i, key, value) => setForm(prev => ({ ...prev, entries: prev.entries.map((e, j) => j === i ? { ...e, [key]: value } : e) }));
            const addEntry = () => setForm(prev => ({
                ...prev, entries: [...prev.entries, { node: nodes.find(n => !prev.entries.some(e => e.node === n)) || '', path: prev.entries[prev.entries.length - 1]?.path || '' }],
            }));
            const save = async () => {
                if (problem || busy) return;
                setBusy(true);
                if (!(await onSave(form, mapping))) setBusy(false);
            };
            const input = 'w-full bg-proxmox-dark border border-proxmox-border rounded px-3 py-2 text-white';
            return (
                <div className="fixed inset-0 z-[60] flex items-center justify-center p-4 bg-black/60" data-dm-dialog={mapping ? 'edit' : 'add'}>
                    <div className="w-full max-w-2xl bg-proxmox-card border border-proxmox-border rounded-xl p-6 max-h-[90vh] overflow-y-auto">
                        <h3 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
                            <span className="text-proxmox-orange"><Icons.FolderOpen /></span>
                            {mapping ? t('dmEdit') : t('dmAdd')}
                        </h3>
                        <div className="space-y-4">
                            <div className="grid grid-cols-2 gap-4">
                                <div>
                                    <label className="block text-xs text-gray-400 mb-1">{t('dmId')}</label>
                                    <input value={form.id} disabled={!!mapping} maxLength={64} data-dm-id
                                        onChange={e => setForm(prev => ({ ...prev, id: e.target.value.trim() }))}
                                        className={`${input} font-mono disabled:opacity-50`} />
                                </div>
                                <div>
                                    <label className="block text-xs text-gray-400 mb-1">{t('dmDescription')}</label>
                                    <input value={form.description} maxLength={4096} data-dm-description
                                        onChange={e => setForm(prev => ({ ...prev, description: e.target.value }))} className={input} />
                                </div>
                            </div>
                            <p className="text-xs text-gray-500">{t('dmIdHint')}</p>
                            <div>
                                <label className="block text-xs text-gray-400 mb-1">{t('dmPaths')}</label>
                                <div className="space-y-2">
                                    {form.entries.map((e, i) => (
                                        <div key={i} data-dm-entry-row={i}>
                                            <div className="flex items-center gap-2">
                                                <select value={e.node} onChange={ev => setEntry(i, 'node', ev.target.value)} data-dm-node={i}
                                                    className="w-44 shrink-0 bg-proxmox-dark border border-proxmox-border rounded px-3 py-2 text-white">
                                                    <option value="">-- {t('dmNode')} --</option>
                                                    {e.node && !nodes.includes(e.node) && <option value={e.node}>{e.node}</option>}
                                                    {nodes.map(n => <option key={n} value={n}>{n}</option>)}
                                                </select>
                                                <input value={e.path} placeholder="/mnt/share" onChange={ev => setEntry(i, 'path', ev.target.value)} data-dm-path={i}
                                                    className={`${input} font-mono`} />
                                                <button type="button" onClick={() => setForm(prev => ({ ...prev, entries: prev.entries.filter((_, j) => j !== i) }))}
                                                    data-dm-remove-entry={i} title={t('remove')} className="shrink-0 text-xs px-2 py-2 text-red-400 hover:bg-red-500/20 rounded">
                                                    <Icons.Trash className="w-3.5 h-3.5" />
                                                </button>
                                            </div>
                                            {dmSystemDir(e.path) && (
                                                <p className="text-xs text-yellow-400 mt-1 flex items-start gap-1" data-dm-warning="system">
                                                    <span className="shrink-0 mt-0.5"><Icons.AlertTriangle /></span>
                                                    <span>{t('dmWarnSystem')}</span>
                                                </p>
                                            )}
                                        </div>
                                    ))}
                                </div>
                                <button type="button" onClick={addEntry} data-dm-add-entry disabled={nodes.length > 0 && form.entries.length >= nodes.length}
                                    className="mt-2 text-xs px-3 py-1.5 bg-proxmox-orange/20 text-proxmox-orange rounded hover:bg-proxmox-orange/30 flex items-center gap-1 disabled:opacity-50">
                                    <Icons.Plus className="w-3 h-3" />
                                    {t('dmAddNode')}
                                </button>
                                <p className="text-xs text-gray-500 mt-2">{t('dmPathHint')}</p>
                            </div>
                            {problem && <p className="text-xs text-red-400" data-dm-problem={problem}>{t(problem)}</p>}
                            <div className="flex gap-2 justify-end pt-4">
                                <button onClick={onClose} className="px-4 py-2 bg-proxmox-dark hover:bg-proxmox-hover rounded">{t('cancel')}</button>
                                <button onClick={save} disabled={!!problem || busy} data-dm-save
                                    className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 text-white rounded disabled:opacity-50">
                                    {busy ? t('saving') : (mapping ? t('save') : t('add'))}
                                </button>
                            </div>
                        </div>
                    </div>
                </div>
            );
        }

        function ResourceMappingsSection({ clusterId, addToast }) {
            const { t } = useTranslation();
            const { getAuthHeaders, haReadOnly } = useAuth();
            const { isCorporate } = useLayout();
            const empty = { loading: false, error: '', supported: true, mappings: [], nodes: [], digest: '' };
            const [dirs, setDirs] = useState({ ...empty, loading: true });
            const [devices, setDevices] = useState({ pci: null, usb: null });
            const [dialog, setDialog] = useState(null);   // { mapping } - null mapping for a new one
            const api = (path, opts = {}) => fetch(`${API_URL}/clusters/${clusterId}/datacenter/mapping/${path}`,
                { ...opts, credentials: 'include', headers: { ...(opts.headers || {}), ...getAuthHeaders() } });

            const loadDirs = async () => {
                setDirs(prev => ({ ...prev, loading: true, error: '' }));
                try {
                    const r = await api('dir');
                    const d = await r.json().catch(() => ({}));
                    setDirs(r.ok
                        ? { ...empty, supported: d.supported !== false, mappings: d.mappings || [], nodes: d.nodes || [], digest: d.digest || '' }
                        : { ...empty, error: d.error || t('operationFailed') });
                } catch (e) {
                    setDirs({ ...empty, error: t('connectionError') });
                }
            };
            const loadDevices = async (kind) => {
                let rows = [];
                try {
                    const r = await api(kind);
                    const d = r.ok ? await r.json() : [];
                    rows = Array.isArray(d) ? d : [];
                } catch (e) { /* the list stays empty */ }
                setDevices(prev => ({ ...prev, [kind]: rows }));
            };
            useEffect(() => {
                setDirs({ ...empty, loading: true });
                setDevices({ pci: null, usb: null });
                loadDirs();
                loadDevices('pci');
                loadDevices('usb');
            }, [clusterId]);

            const save = async (form, mapping) => {
                const body = { description: form.description, map: form.entries.map(e => ({ node: e.node, path: e.path })) };
                if (mapping) {
                    if (dirs.digest) body.digest = dirs.digest;
                } else {
                    body.id = form.id;
                }
                try {
                    const r = await api(mapping ? `dir/${encodeURIComponent(mapping.id)}` : 'dir', {
                        method: mapping ? 'PUT' : 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
                    });
                    const d = await r.json().catch(() => ({}));
                    if (r.ok) {
                        addToast(t('dmSaved'), 'success');
                        setDialog(null);
                        loadDirs();
                        return true;
                    }
                    addToast(d.error || t('dmSaveFailed'), 'error');
                } catch (e) {
                    addToast(t('connectionError'), 'error');
                }
                return false;
            };

            const remove = async (mapping) => {
                if (!confirm(t('dmDeleteConfirm').replace(/\{id\}/g, () => mapping.id))) return;
                try {
                    const r = await api(`dir/${encodeURIComponent(mapping.id)}`, { method: 'DELETE' });
                    const d = await r.json().catch(() => ({}));
                    if (r.ok) {
                        addToast(t('dmDeleted'), 'success');
                        loadDirs();
                    } else {
                        addToast(d.error || t('dmDeleteFailed'), 'error');
                    }
                } catch (e) {
                    addToast(t('connectionError'), 'error');
                }
            };

            const panel = (key, icon, title, extra, children) => isCorporate ? (
                <div style={{ background: 'var(--corp-header-bg)', border: '1px solid var(--corp-border)', borderRadius: 4 }} data-rm-panel={key}>
                    <div className="flex justify-between items-center gap-2 px-3 py-2" style={{ borderBottom: '1px solid var(--corp-border)' }}>
                        <span className="text-xs font-semibold" style={{ color: 'var(--corp-text)' }}>{title}</span>
                        {extra}
                    </div>
                    {children}
                </div>
            ) : (
                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden" data-rm-panel={key}>
                    <div className="p-4 border-b border-proxmox-border flex justify-between items-center gap-4">
                        <h3 className="font-semibold flex items-center gap-2">{icon}{title}</h3>
                        {extra}
                    </div>
                    {children}
                </div>
            );
            const pad = isCorporate ? 'px-3 py-2' : 'px-4 py-3';
            const spinner = (
                <div className="flex justify-center p-4"><div className="animate-spin rounded-full h-5 w-5 border-b-2 border-proxmox-orange"></div></div>
            );

            const dirBody = dirs.loading ? spinner
                : dirs.error ? <div className={`${pad} text-sm text-red-400`} data-dm-error>{dirs.error}</div>
                : !dirs.supported ? <div className={`${pad} text-sm text-yellow-400`} data-dm-unsupported>{t('vfsUnsupported')}</div>
                : !dirs.mappings.length ? <div className={`${pad} text-sm text-gray-500`} data-dm-none>{t('dmNone')}</div>
                : (
                    <div className="divide-y divide-proxmox-border">
                        {dirs.mappings.map(m => {
                            const missing = dirs.nodes.filter(n => !m.nodes.includes(n));
                            return (
                                <div key={m.id} className={pad} data-dm-row={m.id}>
                                    <div className="flex items-center justify-between gap-4">
                                        <div className="min-w-0 truncate">
                                            <span className="font-mono text-white">{m.id}</span>
                                            {m.description && <span className="text-sm text-gray-400 ml-2">{m.description}</span>}
                                        </div>
                                        {!haReadOnly && (
                                            <div className="flex items-center gap-1 shrink-0">
                                                <button onClick={() => setDialog({ mapping: m })} data-dm-edit={m.id} title={t('edit')}
                                                    className="text-xs px-2 py-1 text-gray-400 hover:text-white hover:bg-proxmox-hover rounded">
                                                    <Icons.Edit />
                                                </button>
                                                <button onClick={() => remove(m)} data-dm-delete={m.id} title={t('remove')}
                                                    className="text-xs px-2 py-1 text-red-400 hover:bg-red-500/20 rounded">
                                                    <Icons.Trash className="w-3.5 h-3.5" />
                                                </button>
                                            </div>
                                        )}
                                    </div>
                                    <div className="mt-1 space-y-1">
                                        {m.entries.map(e => (
                                            <div key={e.node} className="text-xs text-gray-400" data-dm-entry={e.node}>
                                                {e.node}: <span className="font-mono text-gray-300 break-all">{e.path}</span>
                                            </div>
                                        ))}
                                    </div>
                                    {missing.length > 0 && (
                                        <div className="text-xs text-yellow-400 mt-1" data-dm-missing>
                                            {t('dmMissingNodes').replace(/\{nodes\}/g, () => missing.slice(0, 10).join(', ') + (missing.length > 10 ? ` +${missing.length - 10}` : ''))}
                                        </div>
                                    )}
                                </div>
                            );
                        })}
                    </div>
                );

            const deviceBody = (kind) => {
                const rows = devices[kind];
                if (rows === null) return spinner;
                if (!rows.length) return <div className={`${pad} text-sm text-gray-500`} data-rm-none={kind}>{t(kind === 'pci' ? 'ptNoPciMappings' : 'ptNoUsbMappings')}</div>;
                return (
                    <div className="divide-y divide-proxmox-border">
                        {rows.map(row => (
                            <div key={row.id} className={`${pad} flex items-center justify-between gap-4`} data-rm-row={`${kind}:${row.id}`}>
                                <div className="min-w-0 truncate">
                                    <span className="font-mono text-white">{row.id}</span>
                                    {row.description && <span className="text-sm text-gray-400 ml-2">{row.description}</span>}
                                </div>
                                <span className="text-xs text-gray-400 shrink-0">{t('ptMappingNodes')}: {rmNodesOf(row).join(', ') || '-'}</span>
                            </div>
                        ))}
                    </div>
                );
            };

            const addButton = !haReadOnly && dirs.supported && !dirs.error && !dirs.loading && (
                <button onClick={() => setDialog({ mapping: null })} data-dm-add
                    className={isCorporate ? 'corp-action-btn' : 'text-xs px-3 py-1.5 bg-proxmox-orange/20 text-proxmox-orange rounded hover:bg-proxmox-orange/30 flex items-center gap-1'}>
                    <Icons.Plus className="w-3 h-3" />
                    {!isCorporate && t('dmAdd')}
                </button>
            );

            return (
                <div className={isCorporate ? 'space-y-2' : 'space-y-4'} data-rm-section>
                    <p className="text-sm text-gray-400">{t('rmIntro')}</p>
                    {panel('dir', <Icons.FolderOpen />, t('dmTitle'), addButton, (
                        <>
                            <p className={`${pad} text-xs text-gray-500 border-b border-proxmox-border`}>{t('dmIntro')}</p>
                            {dirBody}
                        </>
                    ))}
                    {panel('pci', <Icons.Cpu />, t('rmPci'), null, deviceBody('pci'))}
                    {panel('usb', <Icons.Plug />, t('rmUsb'), null, deviceBody('usb'))}
                    <p className="text-xs text-gray-500">{t('rmDevicesHint')}</p>
                    {dialog && !haReadOnly && (
                        <DirMappingDialog mapping={dialog.mapping} nodes={dirs.nodes} onSave={save} onClose={() => setDialog(null)} t={t} />
                    )}
                </div>
            );
        }

        // LW Nov 2026 - Proxmox VE 9.3 keeps a stored firewall rule it no longer accepts (a list or a
        // leading zero as ICMP type, a group name over 18 characters) and skips it: the rule list
        // carries what is wrong per field as 'errors'. Such a rule is not applied, whatever its switch says.
        const fwRuleProblems = (rule) => {
            const errs = rule && rule.errors;
            if (!errs || typeof errs !== 'object') return [];
            return Object.entries(errs).map(([field, msg]) => `${field}: ${String(msg).trim()}`);
        };

        // with an ICMP protocol, Dest. Port holds one ICMP type: a name of the protocol's family
        // (pve-firewall's $icmp_type_names and $icmpv6_type_names) or a number up to 255
        const FW_ICMP_TYPES = ['any', 'echo-reply', 'destination-unreachable', 'network-unreachable', 'host-unreachable',
            'protocol-unreachable', 'port-unreachable', 'fragmentation-needed', 'source-route-failed', 'network-unknown',
            'host-unknown', 'network-prohibited', 'host-prohibited', 'TOS-network-unreachable', 'TOS-host-unreachable',
            'communication-prohibited', 'host-precedence-violation', 'precedence-cutoff', 'source-quench', 'redirect',
            'network-redirect', 'host-redirect', 'TOS-network-redirect', 'TOS-host-redirect', 'echo-request',
            'router-advertisement', 'router-solicitation', 'time-exceeded', 'ttl-zero-during-transit',
            'ttl-zero-during-reassembly', 'parameter-problem', 'ip-header-bad', 'required-option-missing',
            'timestamp-request', 'timestamp-reply', 'address-mask-request', 'address-mask-reply'];
        const FW_ICMPV6_TYPES = ['destination-unreachable', 'no-route', 'communication-prohibited', 'beyond-scope',
            'address-unreachable', 'port-unreachable', 'failed-policy', 'reject-route', 'packet-too-big', 'time-exceeded',
            'ttl-zero-during-transit', 'ttl-zero-during-reassembly', 'parameter-problem', 'bad-header',
            'unknown-header-type', 'unknown-option', 'echo-request', 'echo-reply', 'router-solicitation',
            'router-advertisement', 'neighbor-solicitation', 'neighbour-solicitation', 'neighbor-advertisement',
            'neighbour-advertisement', 'redirect'];

        // the protocol as pve-firewall compares it, case and all: 'ICMP' is no ICMP protocol to it
        function fwIcmpTypes(proto) {
            const p = String(proto || '').trim();
            if (p === 'icmp') return FW_ICMP_TYPES;
            return p === 'icmpv6' || p === 'ipv6-icmp' ? FW_ICMPV6_TYPES : null;
        }

        // a type name goes out as 'icmp-type', as the rule editor of Proxmox VE sends it (pve-firewall
        // has it since 4.1-3, so every version we support); a number stays in dport, 'icmp-type' takes names only
        function fwIcmpTypeInBody(body) {
            const v = body.dport;
            if (!fwIcmpTypes(body.proto) || !v || /^\d+$/.test(v)) return body;
            const { dport, ...rest } = body;
            return { ...rest, 'icmp-type': v };
        }

        // '' when dport is fine for the protocol, else the key of what PVE 9.3 refuses about it;
        // older versions took the rest and then skipped the rule or matched another type
        function fwIcmpTypeProblem(proto, dport) {
            const types = fwIcmpTypes(proto);
            const v = String(dport || '');
            if (!types || !v.trim()) return '';
            if (/^\d+$/.test(v)) {
                if (parseInt(v, 10) > 255) return 'fwIcmpTypeNumber';
                return /^0\d/.test(v) ? 'fwIcmpTypeLeadingZero' : '';
            }
            return types.includes(v) ? '' : 'fwIcmpTypeOne';
        }

        // what goes under Dest. Port while the protocol is an ICMP one, and the names to pick from
        function FwIcmpTypeHint({ proto, dport, listId }) {
            const { t } = useTranslation();
            const types = fwIcmpTypes(proto);
            if (!types) return null;
            const problem = fwIcmpTypeProblem(proto, dport);
            return (
                <>
                    <datalist id={listId}>{types.map(n => <option key={n} value={n} />)}</datalist>
                    <p className={`text-xs mt-1 ${problem ? 'text-red-400' : 'text-gray-500'}`} data-fw-icmp-hint={problem || 'ok'}>
                        {t(problem || 'fwIcmpTypeHint')}
                    </p>
                </>
            );
        }

        // the badge of a rule PVE skips, the reasons and the way out on hover. PVE's update_rule checks
        // the rule it would store, so switching it off fails too; deleting it does not check it
        function FwRuleInvalidBadge({ problems }) {
            const { t } = useTranslation();
            return (
                <span className="px-2 py-0.5 rounded text-xs font-medium bg-red-500/20 text-red-400 whitespace-nowrap"
                    title={[...problems, t('fwRuleInvalidFix')].join('\n')} data-fw-invalid="">
                    {t('fwRuleInvalid')}
                </span>
            );
        }

        // LW Dec 2026 - cetrafs, a shared-disk filesystem that PegaProx mounts on the nodes itself,
        // with Proxmox VE seeing a directory storage; highly experimental in PegaProx (docs/cetrafs.md).
        // The form checks are the server's (core/cetrafs.py check_device, check_storeid, add_params)
        const CETRA_GUIDE = 'https://github.com/PegaProx/project-pegaprox/blob/main/docs/cetrafs.md';
        const CETRA_DEV_BYID = /^\/dev\/disk\/by-id\/(?:wwn-|scsi-|dm-uuid-mpath-|dm-name-)[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}$/;
        const CETRA_DEV_MAPPER = /^\/dev\/mapper\/[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
        const CETRA_STOREID = /^[a-z][a-z0-9_.-]{0,62}[a-z0-9]$/;
        // what the install puts on a node; the upstream plugin is only read, never installed
        const CETRA_PACKAGES = ['cetrafs-dkms', 'cetrafs-tools'];
        const CETRA_PLUGIN_PACKAGE = 'pve-storage-cetrafs';
        const CETRA_SNAPSHOT = [['qcow2', 'cetraSnapQcow2', 'cetraSnapQcow2Hint'], ['volume-chain', 'cetraSnapChain', 'cetraSnapChainHint']];
        const CETRA_PREALLOC = [['metadata', 'cetraPreMetadata', 'cetraPreMetadataHint'], ['off', 'cetraPreOff', 'cetraPreOffHint'],
                                ['falloc', 'cetraPreFalloc', 'cetraPreFallocHint'], ['full', 'cetraPreFull', 'cetraPreFullHint']];
        // PVE makes each overlay of a volume chain with the storage's preallocation: these two would
        // reserve the whole disk again for every snapshot
        const CETRA_PREALLOC_NOT_CHAIN = ['falloc', 'full'];

        function cetraDeviceOk(v) {
            return typeof v === 'string' && v.length <= 256 && !v.includes('..') && v !== '/dev/mapper/control'
                && (CETRA_DEV_BYID.test(v) || CETRA_DEV_MAPPER.test(v));
        }
        // a datastore id is a unit instance and a file name as well; bundle.conf is the stamp
        const cetraIdOk = (v) => typeof v === 'string' && CETRA_STOREID.test(v) && v !== 'bundle';
        const cetraNodeList = (v) => String(v || '').split(',').map(x => x.trim()).filter(Boolean);

        // the key of what keeps the form from going out, '' when nothing does
        function cetraFormProblem(s, storages) {
            if (s.experimental_ack !== true) return 'cetraAckFirst';
            if (!cetraIdOk(s.storage)) return 'cetraIdBad';
            if ((storages || []).some(x => x.storage === s.storage)) return 'cetraIdTaken';
            if (!s.device) return 'cetraDeviceNeeded';
            if (!cetraDeviceOk(s.device)) return 'cetraDeviceBad';
            if (s.snapshot_mode === 'volume-chain' && CETRA_PREALLOC_NOT_CHAIN.includes(s.preallocation)) return 'cetraPreChainNo';
            return '';
        }

        // the body of POST .../storage/cetrafs/datastores. No node ticked leaves nodes out: the
        // server takes every online node that has the module then
        function cetraBody(s) {
            const out = { experimental_ack: s.experimental_ack === true, storage: s.storage, device: s.device,
                          snapshot_mode: s.snapshot_mode === 'volume-chain' ? 'volume-chain' : 'qcow2',
                          preallocation: CETRA_PREALLOC.some(p => p[0] === s.preallocation) ? s.preallocation : 'metadata' };
            const nodes = cetraNodeList(s.nodes);
            if (nodes.length) out.nodes = nodes;
            // LW Dec 2026 - the volume the guided add listed or formatted: the server refuses another one at the path
            if (typeof s.volume === 'string' && CETRA_UUID.test(s.volume)) out.uuid = s.volume;
            return out;
        }

        // LW Dec 2026 - the guided add of a datastore, in this order; the format only for an empty LUN
        const CETRA_WIZ_STEPS = ['nodes', 'lun', 'check', 'format', 'add'];
        // a LUN of GET .../luns that can be picked: a cetrafs volume no datastore uses yet, or an empty one
        const CETRA_LUN_PICK = ['cetrafs', 'empty'];
        const CETRA_WWID = /^[0-9A-Za-z][0-9A-Za-z._:-]{1,127}$/;
        // the labels mkfs.cetra takes, as the format route checks them
        const CETRA_LABEL = /^[A-Za-z0-9_.-]{1,32}$/;
        const CETRA_UUID = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/;

        // whether a node of the status can take a datastore now, by what the add checks there first:
        // the kernel, a module for it, both packages and the node scripts of this PegaProx. state is
        // ready, install (missing names what the install brings), kernel, unread or unknown. Without
        // cluster.admin the status has flags where the full one has facts (core/cetrafs.py public_view)
        function cetraWizNode(n, ship) {
            if (!n || typeof n !== 'object' || n.readable !== true) return { state: 'unread', missing: [] };
            const full = !!n.module && typeof n.module === 'object';
            const pk = n.packages && typeof n.packages === 'object' ? n.packages : {};
            const pkg = (p) => (full ? (pk[p] && typeof pk[p] === 'object' ? pk[p].installed : undefined) : pk[p]);
            let mod = n.module_ready;
            let scripts = n.bundle_current;
            if (full) {
                // module_ready and bundle_current of core/cetrafs.py
                const built = n.dkms && typeof n.dkms === 'object' ? n.dkms.running : undefined;
                const m = n.module;
                mod = m.loaded === true || built === true || m.file === true ? true
                    : m.loaded === false && built === false && m.file === false ? false : null;
                const b = n.bundle;
                scripts = !b || typeof b !== 'object' || !ship || typeof ship !== 'object' || ship.sha256 == null ? null
                    : !!(b.present && b.version === ship.version && b.sha256 === ship.sha256);
            }
            // the install refuses such a node: nothing it brings would help
            if (n.kernel_supported === false) return { state: 'kernel', missing: [] };
            const missing = CETRA_PACKAGES.filter(p => pkg(p) === false);
            if (mod === false && !missing.includes('cetrafs-dkms')) missing.push('module');
            if (scripts === false) missing.push('scripts');
            if (missing.length) return { state: 'install', missing };
            if (n.kernel_supported !== true || CETRA_PACKAGES.some(p => pkg(p) !== true) || mod !== true || scripts !== true) {
                return { state: 'unknown', missing: [] };
            }
            return { state: 'ready', missing: [] };
        }

        // why a LUN cannot be picked for `count` nodes, '' when it can: blocked (its reasons say why),
        // path (no stable path came with it) or writers (too small for that many nodes to write)
        function cetraWizLunWhy(l, count) {
            if (!l || !CETRA_LUN_PICK.includes(l.state)) return 'blocked';
            if (!cetraDeviceOk(l.path)) return 'path';
            if (Number.isInteger(l.max_writers) && l.max_writers < count) return 'writers';
            return '';
        }

        // the node the CAW check runs on: the first picked one that sees the LUN
        function cetraWizCawNode(lun, picked) {
            const seen = lun && Array.isArray(lun.seen_on) ? lun.seen_on : null;
            return picked.find(n => !seen || seen.includes(n)) || '';
        }

        // the step before or after this one; the format is passed by unless the LUN is an empty one
        function cetraWizMove(step, dir, empty) {
            let i = CETRA_WIZ_STEPS.indexOf(step) + dir;
            while (CETRA_WIZ_STEPS[i] === 'format' && !empty) i += dir;
            return CETRA_WIZ_STEPS[Math.min(Math.max(i, 0), CETRA_WIZ_STEPS.length - 1)];
        }

        // the body of POST .../luns/<wwid>/format, null until the WWID is typed exactly as the LUN
        // has it and the label is one mkfs.cetra takes (none is fine)
        function cetraFormatBody(wwid, nodes, typed, label) {
            if (typeof wwid !== 'string' || !CETRA_WWID.test(wwid) || typed !== wwid) return null;
            if (!Array.isArray(nodes) || !nodes.length) return null;
            if (label && !CETRA_LABEL.test(label)) return null;
            const out = { nodes: [...nodes], experimental_ack: true, confirm: wwid };
            if (label) out.label = label;
            return out;
        }

        // every PP_ERR code of the install script (core/cetrafs.py _INSTALL_ERRORS) and the ones the
        // route sets per node. A code not in here is shown as it came
        const CETRA_INSTALL_ERR = {
            'not-a-proxmox-node': 'cetraErrNotPve', 'pve-too-old': 'cetraErrPveOld', 'kernel-unsupported': 'cetraErrKernel',
            'other-source': 'cetraErrOtherSource', 'curl-missing': 'cetraErrCurl', 'gpg-missing': 'cetraErrGpg',
            'key-fetch-failed': 'cetraErrKeyFetch', 'key-unreadable': 'cetraErrKeyRead', 'key-not-single': 'cetraErrKeyCount',
            'key-fingerprint-mismatch': 'cetraErrKeyFpr', 'key-dearmor-failed': 'cetraErrKeyConvert',
            'keyring-write-failed': 'cetraErrKeyring', 'source-write-failed': 'cetraErrSourceWrite',
            'repo-unreadable': 'cetraErrRepo', 'other-origin': 'cetraErrOrigin', 'managed-source-other': 'cetraErrManagedSource',
            'headers-missing': 'cetraErrHeaders', 'headers-install-failed': 'cetraErrHeadersInstall',
            'apt-install-failed': 'cetraErrApt', 'dkms-build-failed': 'cetraErrDkms', 'no-temp-dir': 'cetraErrTemp',
            'bundle-failed': 'cetraErrBundle',
            offline: 'cetraErrOffline', no_login: 'cetraErrNoLogin', timeout: 'cetraErrTimeout', not_started: 'cetraErrNotStarted', unexpected: 'cetraErrUnfinished',
        };
        // these two carry the why (the SSH error, the exit code) in the server's text
        const CETRA_ERR_RAW = ['no_login', 'unexpected'];
        // the writer of the node scripts (core/cetrafs.py _BUNDLE_ERRORS) and what the routes set per node
        const CETRA_BUNDLE_ERR = {
            'no-manifest': 'cetraBunErrManifest', 'manifest-format': 'cetraBunErrFormat', 'manifest-cut': 'cetraBunErrCut',
            'path-refused': 'cetraBunErrPath', checksum: 'cetraBunErrChecksum', 'link-refused': 'cetraBunErrLink',
            'write-failed': 'cetraBunErrWrite', 'daemon-reload-failed': 'cetraBunErrReload', 'no-temp-dir': 'cetraErrTemp',
            offline: 'cetraErrOffline', no_login: 'cetraErrNoLogin', timeout: 'cetraBunErrTimeout', unexpected: 'cetraBunErrUnfinished',
        };
        // one step of a datastore on one node (core/cetrafs.py _NODE_ERRORS) and what the flows set
        const CETRA_NODE_ERR = {
            'no-request': 'cetraNodeErrRequest', 'bad-id': 'cetraNodeErrId', 'device-path': 'cetraNodeErrPath',
            'conf-invalid': 'cetraNodeErrConf', 'bundle-missing': 'cetraNodeErrBundle', 'conf-dir': 'cetraNodeErrConfDir',
            'write-failed': 'cetraNodeErrWrite', 'enable-failed': 'cetraNodeErrEnable', 'conf-missing': 'cetraNodeErrConfMissing',
            'start-failed': 'cetraNodeErrStart', 'still-mounted': 'cetraNodeErrBusy', mounted: 'cetraNodeErrMounted',
            'disable-failed': 'cetraNodeErrDisable',
            no_login: 'cetraErrNoLogin', timeout: 'cetraNodeErrTimeout', unexpected: 'cetraNodeErrUnfinished',
        };
        // what keeps a node from taking a datastore (core/cetrafs_flows.py precheck). The server's
        // text comes along where it names what was found (a kernel, a filesystem, a mountpoint)
        const CETRA_REFUSAL = {
            node_unreadable: 'cetraRefNodeUnread', kernel_unsupported: 'cetraRefKernel', module_missing: 'cetraRefModule',
            scripts_outdated: 'cetraRefScripts', check_failed: 'cetraRefCheck', device_missing: 'cetraRefNoDevice',
            not_cetrafs: 'cetraRefNotCetrafs', uuid_elsewhere: 'cetraRefUuidElsewhere', uuid_differs: 'cetraRefUuidDiffers',
            uuid_changed: 'cetraRefUuidChanged', device_in_use: 'cetraRefInUse', mountpoint_busy: 'cetraRefMountpoint',
            conf_exists: 'cetraRefConf',
        };
        const CETRA_REFUSAL_RAW = ['node_unreadable', 'kernel_unsupported', 'check_failed', 'not_cetrafs', 'uuid_elsewhere',
                                   'uuid_differs', 'uuid_changed', 'device_in_use', 'mountpoint_busy'];
        // what still uses a datastore that is to go (the remove asks ocfs2_flows._references)
        const CETRA_IN_USE = {
            storage_has_volumes: 'cetraRmVolumes', guest_uses_storage: 'cetraRmGuests', backup_job_uses_storage: 'cetraRmBackups',
            ha_resource_uses_storage: 'cetraRmHa', refs_unreadable: 'cetraRmUnread',
        };
        // an add or a remove that did not go, by its error_code; a step that failed has its own words
        const CETRA_CHANGE_ERR = {
            cetrafs_bad_request: 'cetraBadRequest', cetrafs_experimental_needs_ack: 'cetraAckFirst',
            cetrafs_storage_exists: 'cetraAddExists', cetrafs_node_offline: 'cetraAddOffline', cetrafs_no_node: 'cetraAddNoNode',
            cetrafs_precheck_failed: 'cetraAddRefused', cetrafs_datastore_busy: 'cetraChangeBusy',
            cetrafs_bundle_unreadable: 'cetraBundleUnread', cetrafs_pve_unreadable: 'cetraPveUnread',
            cetrafs_not_a_datastore: 'cetraRmNotOurs', cetrafs_plugin_storage: 'cetraRmPlugin',
            cetrafs_node_unreachable: 'cetraRmUnreachable', cetrafs_in_use: 'cetraRmInUse', cetrafs_busy: 'cetraRmBusy',
        };
        const CETRA_FAIL_STEP = {
            'add:mount': 'cetraAddFailMount', 'add:storage': 'cetraAddFailStorage', 'add:verify': 'cetraAddFailVerify',
            'remove:disable': 'cetraRmFailDisable', 'remove:stop': 'cetraRmFailStop', 'remove:storage': 'cetraRmFailStorage',
            'remove:drop': 'cetraRmFailDrop',
        };
        // refused before anything was changed: said as a warning, a step that failed as an error
        const CETRA_NOTHING_DONE = ['cetrafs_bad_request', 'cetrafs_experimental_needs_ack', 'cetrafs_storage_exists',
                                    'cetrafs_node_offline', 'cetrafs_no_node', 'cetrafs_precheck_failed', 'cetrafs_datastore_busy',
                                    'cetrafs_not_a_datastore', 'cetrafs_plugin_storage', 'cetrafs_node_unreachable',
                                    'cetrafs_in_use', 'cetrafs_busy'];
        const CETRA_CAW_ERR = {
            'no-device': 'cetraCawErrNoDevice', 'device-path': 'cetraCawErrPath', 'device-missing': 'cetraCawErrMissing',
            'tools-missing': 'cetraCawErrTools', 'module-missing': 'cetraCawErrModule', 'probe-timeout': 'cetraCawErrTimeout',
            unexpected: 'cetraCawErrUnfinished',
        };
        const CETRA_CAW = { yes: ['cetraCawYes', 'success'], no: ['cetraCawNo', 'warning'], unknown: ['cetraCawUnknown', 'neutral'] };
        // the stopped: line of a mount's info (the module's reasons)
        const CETRA_WHY = { lease: 'cetraWhyLease', fenced: 'cetraWhyFenced', error: 'cetraWhyError', device_gone: 'cetraWhyDeviceGone',
                            corruption: 'cetraWhyCorruption', manual: 'cetraWhyManual' };
        const CETRA_WHAT = { storages: 'cetraWhatStorages', node: 'cetraWhatNode', 'storage.cfg': 'cetraWhatCfg', confs: 'cetraWhatConfs',
                             bundle: 'cetraWhatBundle', kernel: 'cetraWhatKernel', next_kernel: 'cetraWhatNextKernel',
                             module: 'cetraWhatModule', unit: 'cetraWhatUnit',
                             mounts: 'cetraWhatMounts', mount: 'cetraWhatMount' };
        const CETRA_STATE = { ok: ['cetraStateOk', 'success'], critical: ['cetraStateCritical', 'error'], warning: ['cetraStateWarning', 'warning'],
                              unknown: ['cetraStateUnknown', 'warning'], unused: ['cetraStateUnused', 'neutral'] };
        const CETRA_SEV = { critical: 'error', warning: 'warning', info: 'info' };
        const CETRA_MOUNT_MISSING = { unit_failed: 'cetraItemMountFailed', not_mounted: 'cetraItemMountNot', no_conf: 'cetraItemMountNoConf' };
        const CETRA_MOUNT_WAITING = { registration: 'cetraItemWaitReg', starting: 'cetraItemWaitStart' };
        const CETRA_SCRIPTS_WHY = { missing: 'cetraItemScriptsMissing', version: 'cetraItemScriptsVersion', changed: 'cetraItemScriptsChanged' };
        const cetraWhy = (r, t) => t(CETRA_WHY[r] || 'cetraWhyUnknown');
        const cetraList = (v) => (Array.isArray(v) ? v : []);

        // a code of one of the maps above in words, the server's text where the code is not known
        function cetraCodeWords(map, r, t) {
            const key = map[r && r.error_code];
            if (!key) return r && r.error_code ? `${r.error_code}${r.error ? `: ${r.error}` : ''}` : String((r && r.error) || '');
            return t(key) + (CETRA_ERR_RAW.includes(r.error_code) && r.error ? ` (${r.error})` : '');
        }

        // [what to show, the server's own words when they add something] for one node of an install
        function cetraInstallLine(r, t) {
            if (r.success) {
                const done = crFill(t(r.already_installed ? 'cetraAlreadyAs' : 'cetraInstalledAs'), { version: r.version || '?', kernel: r.kernel || '?' });
                const b = r.bundle && typeof r.bundle === 'object' ? r.bundle : null;
                return [b && b.ok ? `${done}; ${crFill(t('cetraScriptsSent'), { version: b.version ?? '?' })}` : done, ''];
            }
            // the packages went in, the node scripts did not: the writer says why
            if (r.error_code === 'bundle-failed') return [`${t('cetraErrBundle')} ${cetraCodeWords(CETRA_BUNDLE_ERR, r.bundle || {}, t)}`, ''];
            const key = CETRA_INSTALL_ERR[r.error_code];
            if (!key) return [`${r.error_code || '?'}${r.error ? `: ${r.error}` : ''}`, ''];
            // LW Dec 2026 - a failed upgrade went back to the version the node had
            const back = typeof r.restored === 'string' && r.restored ? `; ${crFill(t('cetraRestored'), { version: r.restored })}` : '';
            return [t(key) + back, CETRA_ERR_RAW.includes(r.error_code) && r.error ? String(r.error) : ''];
        }

        // LW Dec 2026 - under a node that installed: what came of proxmox-default-headers and of
        // the build for its newest kernel, [code, words, warn] each
        function cetraInstallNotes(r, t) {
            const notes = [];
            const dh = r.default_headers;
            if (dh === 'missing') notes.push(['headers-missing', t('cetraHeadersMissing'), true]);
            else if (dh === 'held') notes.push(['headers-held', t('cetraHeadersHeld'), true]);
            else if (dh === 'late') notes.push(['headers-late', t('cetraHeadersLate'), true]);
            else if (dh === 'unavailable' || dh === 'failed') notes.push([`headers-${dh}`, t('cetraHeadersFailed'), true]);
            for (const k of Array.isArray(r.built_also) ? r.built_also : []) notes.push(['built', crFill(t('cetraBuiltAlso'), { kernel: k }), false]);
            for (const k of Array.isArray(r.not_built) ? r.not_built : []) notes.push(['not-built', crFill(t('cetraNotBuiltFor'), { kernel: k }), true]);
            return notes;
        }

        function cetraCawError(res, t) {
            const key = CETRA_CAW_ERR[res.error_code];
            if (key) return t(key) + (res.error_code === 'unexpected' && res.error ? ` (${res.error})` : '');
            return res.error_code ? `${res.error_code}${res.error ? `: ${res.error}` : ''}` : '';
        }

        // LW Dec 2026 - a format that did not go (POST .../luns/<wwid>/format), by its error_code; a
        // failed one by its step. Refused ones changed nothing
        const CETRA_FMT_ERR = {
            cetrafs_experimental_needs_ack: 'cetraAckFirst', cetrafs_bad_request: 'cetraBadRequest',
            cetrafs_node_offline: 'dcCetraWizFmtOffline', cetrafs_lun_not_empty: 'dcCetraWizFmtNotEmpty',
            cetrafs_lun_in_use: 'dcCetraWizFmtInUse', cetrafs_lun_unseen: 'dcCetraWizFmtUnseen',
            cetrafs_lun_changed: 'dcCetraWizFmtChanged', cetrafs_lun_unread: 'dcCetraWizFmtUnread',
            cetrafs_lun_unfit: 'dcCetraWizFmtUnfit', cetrafs_datastore_busy: 'cetraChangeBusy',
            cetrafs_rows_unreadable: 'crCetraRsRowsUnread', cetrafs_pve_unreadable: 'cetraPveUnread',
        };
        const CETRA_FMT_STEP = { check: 'dcCetraWizFmtFailCheck', dry: 'dcCetraWizFmtFailDry', mkfs: 'dcCetraWizFmtFailMkfs',
                                 read: 'dcCetraWizFmtFailRead' };
        // the LUN is not what the list showed any more: it is read again before another try
        const CETRA_FMT_REREAD = ['cetrafs_lun_not_empty', 'cetrafs_lun_in_use', 'cetrafs_lun_unseen', 'cetrafs_lun_changed',
                                  'cetrafs_lun_unread', 'cetrafs_lun_unfit'];

        // whether a failed format wrote to the LUN: no, maybe, yes
        const CETRA_FMT_WRITTEN = { no: 'dcCetraWizFmtWroteNo', maybe: 'dcCetraWizFmtWroteMaybe', yes: 'dcCetraWizFmtWroteYes' };

        // what such a format says: the headline, the server's reason and the reasons per node, the
        // lines of the node, and reread when the LUNs have to be read before the next try (the LUN
        // changed, mkfs.cetra may have written, or no answer came and it may still run)
        function cetraFormatOutcome(data, res, t) {
            const d = data && typeof data === 'object' ? data : {};
            const code = typeof d.error_code === 'string' ? d.error_code : '';
            const step = typeof d.step === 'string' ? d.step : '';
            const out = { code, step, tone: code === 'cetrafs_format_failed' ? 'error' : 'warning', head: '', lines: [], log: [], reread: false };
            // no answer, or one without a code of the route (a proxy, a timeout): it may still run. A 200
            // that is no success:true (its body cut off, say) does not tell either: the format may have run
            if (!res || (!code && (res.ok || res.status >= 500))) {
                const head = d.error ? String(d.error) : t(res && res.ok ? 'dcCetraWizFmtUnclear' : 'dcCetraWizFmtNoAnswer');
                return { ...out, tone: 'error', head, reread: true };
            }
            if (code === 'cetrafs_format_failed') {
                out.head = t(CETRA_FMT_STEP[step] || 'dcCetraWizFmtFailed');
                // formatted says whether mkfs.cetra wrote (null: it may have); without it the step does,
                // the check and the dry run write nothing
                const wrote = d.formatted === false ? 'no' : d.formatted === true ? 'yes' : d.formatted === null ? 'maybe'
                    : step === 'check' || step === 'dry' ? 'no' : step === 'read' ? 'yes' : 'maybe';
                out.lines.push({ code: 'written', node: '', text: t(CETRA_FMT_WRITTEN[wrote]) });
                out.reread = wrote !== 'no';
            } else if (CETRA_FMT_ERR[code]) {
                out.head = crFill(t(CETRA_FMT_ERR[code]), { nodes: cetraList(d.nodes).join(', ') || '-' });
                out.reread = CETRA_FMT_REREAD.includes(code);
            } else {
                out.head = String(d.error || t('dcCetraWizFmtFailed'));
            }
            if ((code === 'cetrafs_format_failed' || code === 'cetrafs_bad_request') && d.error) out.lines.unshift({ code: 'reason', node: '', text: String(d.error) });
            for (const r of cetraList(d.reasons)) {
                if (r && typeof r === 'object') out.lines.push({ code: String(r.code || ''), node: String(r.node || ''), text: String(r.text || r.code || '') });
            }
            out.log = cetraList(d.log).slice(0, 30).map(String);
            return out;
        }

        // [text, detail] of one status item in this language. node, storage, storages, nodes,
        // reason, unit, count and source come in every answer; kernels, devices, versions and the
        // bundle versions only in the one for cluster.admin. An item code this page does not know
        // keeps the server's text
        function cetraItemText(it, t) {
            const a = it && it.args && typeof it.args === 'object' ? it.args : {};
            const joined = (x) => (Array.isArray(x) && x.length ? x.join(', ') : '');
            const v = {
                node: it.node || '-',
                storage: it.storage || '-',
                storages: joined(a.storages) || it.storage || '-',
                nodes: joined(a.nodes) || '-',
                reason: cetraWhy(a.reason, t),
                count: a.count != null ? a.count : '?',
                unit: a.unit || '-',
                kernel: a.kernel || '?',
                active: a.active != null ? a.active : '?',
                total: a.total != null ? a.total : '?',
            };
            const kern = a.kernel ? crFill(t('cetraKernelIs'), { kernel: a.kernel }) : '';
            const dev = a.device || a.target ? crFill(t('cetraMountIs'), { device: a.device || '?', target: a.target || '?' }) : '';
            switch (it.code) {
                case 'cetrafs_experimental': return [t('cetraItemExperimental'), ''];
                case 'cetrafs_kernel_unsupported': return [crFill(t('cetraItemKernel'), v), kern];
                case 'cetrafs_next_kernel_unsupported':
                    // the kernel goes only to cluster.admin: without it the advice names no command
                    return [crFill(t(a.reason !== 'not_built' ? 'cetraItemNextRange'
                        : a.kernel ? 'cetraItemNextBuilt' : 'cetraItemNextBuiltAny'), v), kern];
                case 'cetrafs_module_missing': return [crFill(t('cetraItemModule'), v), kern];
                case 'cetrafs_version_mixed': {
                    const vs = a.versions && typeof a.versions === 'object' ? a.versions : {};
                    return [crFill(t('cetraItemVersions'), v), Object.keys(vs).sort().map(n => `${n} ${vs[n]}`).join(', ')];
                }
                case 'cetrafs_mount_missing': return [crFill(t(CETRA_MOUNT_MISSING[a.reason] || 'cetraItemMountNot'), v), ''];
                case 'cetrafs_mount_waiting': return [crFill(t(CETRA_MOUNT_WAITING[a.reason] || 'cetraItemWaitStart'), v), ''];
                case 'cetrafs_scripts_outdated':
                    return [crFill(t(CETRA_SCRIPTS_WHY[a.reason] || 'cetraItemScriptsChanged'), v),
                            a.want != null ? crFill(t('cetraBundleHaveWant'), { have: a.have ?? '-', want: a.want }) : ''];
                case 'cetrafs_mount_stopped': return [crFill(t('cetraItemStopped'), v), dev];
                case 'cetrafs_mount_hung': return [crFill(t('cetraItemHung'), v), dev];
                // LW Dec 2026 - the paths of the multipath map under a mount (dm status)
                case 'cetrafs_paths_down': return [crFill(t('cetraItemPathsDown'), v), dev];
                case 'cetrafs_paths_degraded': return [crFill(t('cetraItemPathsDegraded'), v), dev];
                case 'cetrafs_corruptions': return [crFill(t('cetraItemCorrupt'), v), dev];
                case 'cetrafs_plugin_storage': return [crFill(t('cetraItemPluginStorage'), v), a.source === 'storage.cfg' ? t('cetraOnlyInCfg') : ''];
                default: return [String(it.text || it.code || ''), ''];
            }
        }

        function cetraUnknownText(u, t) {
            const what = CETRA_WHAT[u.what] ? t(CETRA_WHAT[u.what]) : String(u.what || '');
            return u.node ? `${u.node}: ${what}` : what;
        }

        const cetraFlag = (v, t, on, off, offTone = 'warning') => (v === true ? [t(on), 'success']
            : v === false ? [t(off), offTone] : [t('cetraNotReadable'), 'neutral']);

        function cetraMountState(m, t) {
            // its info did not answer: the module waits for the device
            if (m.hung === true) return [t('cetraMountHung'), 'error'];
            if (m.fenced === true) return [`${t('cetraMountStopped')} (${cetraWhy(m.stopped, t)})`, 'error'];
            if (m.fenced === false) return [t('cetraMountRunning'), 'success'];
            return [t('cetraMountStateUnread'), 'neutral'];
        }

        // the node scripts of a node against the ones this PegaProx ships (ship, the answer's bundle).
        // A node without a datastore needs none, so missing ones are a warning only where it has one
        function cetraScriptsCell(n, full, ship, t) {
            const uses = full ? !!(n.confs && typeof n.confs === 'object' && Object.keys(n.confs).length)
                : Array.isArray(n.datastores) && n.datastores.length > 0;
            const off = uses ? 'warning' : 'neutral';
            if (!full) {
                return n.bundle_current === true ? [t('cetraScriptsCurrent'), 'success']
                    : n.bundle_current === false ? [t('cetraScriptsOld'), off] : [t('cetraNotReadable'), 'neutral'];
            }
            const b = n.bundle;
            if (!b || typeof b !== 'object') return [t('cetraNotReadable'), 'neutral'];
            if (!b.present) return [t('cetraScriptsNone'), off];
            const ver = crFill(t('cetraScriptsVersion'), { version: b.version ?? '?' });
            if (!ship || typeof ship !== 'object' || ship.sha256 == null) return [ver, 'neutral'];
            if (b.version === ship.version && b.sha256 === ship.sha256) return [ver, 'success'];
            return [`${ver} (${t(b.version === ship.version ? 'cetraScriptsChanged' : 'cetraScriptsOld')})`, off];
        }

        // the cells of one node of the status, [text, tone] each. The answer without details has
        // flags where the full one has kernels and versions (core/cetrafs.py public_view)
        function cetraCells(n, t, ship) {
            const full = !!n.module && typeof n.module === 'object';
            const pk = n.packages && typeof n.packages === 'object' ? n.packages : {};
            const got = (p) => (full ? (pk[p] || {}).installed : pk[p]);
            const have = CETRA_PACKAGES.filter(p => got(p) === true).length;
            const pkgs = CETRA_PACKAGES.every(p => typeof got(p) === 'boolean')
                ? [crFill(t('cetraPkgs'), { n: have }), have === CETRA_PACKAGES.length ? 'success' : have ? 'warning' : 'neutral']
                : [t('cetraNotReadable'), 'neutral'];
            const scripts = cetraScriptsCell(n, full, ship, t);
            if (!full) {
                const m = n.mounts;
                return {
                    kernel: cetraFlag(n.kernel_supported, t, 'cetraKernelOn', 'cetraKernelOff', 'error'),
                    next: ['-', 'neutral'],
                    module: cetraFlag(n.module_loaded, t, 'cetraLoaded', 'cetraNotLoaded', 'neutral'),
                    scripts, pkgs,
                    mounts: typeof m === 'number' ? [m ? crFill(t('cetraMountsN'), { n: m }) : t('cetraNoMounts'), 'neutral'] : [t('cetraNotReadable'), 'neutral'],
                };
            }
            const dk = n.dkms && typeof n.dkms === 'object' ? n.dkms : {};
            const kernel = n.kernel ? [n.kernel, n.kernel_supported === false ? 'error' : 'neutral'] : [t('cetraNotReadable'), 'neutral'];
            const next = !n.next_kernel ? ['-', 'neutral']
                : [n.next_kernel, n.next_kernel !== n.kernel && (n.next_kernel_supported === false || dk.next === false) ? 'warning' : 'neutral'];
            const module = n.module.loaded === true ? [`${t('cetraLoaded')}${n.module.version ? ` ${n.module.version}` : ''}`, 'success']
                : dk.running === true || n.module.file === true ? [t('cetraBuiltOnly'), 'neutral']
                    : n.module.loaded === false && dk.running === false ? [t('cetraNoModule'), 'warning'] : [t('cetraNotReadable'), 'neutral'];
            let mounts = [t('cetraNotReadable'), 'neutral'];
            if (Array.isArray(n.mounts)) {
                const ms = n.mounts;
                const tone = ms.some(m => m.fenced === true || (m.corruptions || 0) > 0) ? 'error'
                    : ms.some(m => m.fenced == null) ? 'warning' : ms.length ? 'success' : 'neutral';
                mounts = [ms.length ? crFill(t('cetraMountsN'), { n: ms.length }) : t('cetraNoMounts'), tone];
            }
            return { kernel, next, module, scripts, pkgs, mounts };
        }

        const cetraNodeRows = (data) => {
            const nodes = data && data.nodes && typeof data.nodes === 'object' ? data.nodes : {};
            return Object.keys(nodes).sort().map(name => ({ ...(nodes[name] && typeof nodes[name] === 'object' ? nodes[name] : {}), name }));
        };

        // the datastore confs of one node with the state of their units (full answer only)
        function cetraConfLine(n, t) {
            const confs = n.confs && typeof n.confs === 'object' ? Object.keys(n.confs).sort() : [];
            if (!confs.length) return '';
            const units = n.units && typeof n.units === 'object' ? n.units : {};
            return `${t('cetraConfsTitle')}: ${confs.map(c => {
                const u = units[c] || {};
                const st = [u.active, u.enabled].filter(Boolean).join(', ');
                return st ? `${c} (${st})` : c;
            }).join(', ')}`;
        }

        // what this account may do with cetrafs here: the status wants storage.view; the install,
        // the CAW check and the node scripts admin.settings (they run as root on the nodes), the add
        // storage.create and the remove storage.delete on top. Nothing that writes on a read-only standby
        function cetraGate(user, haReadOnly) {
            const perms = Array.isArray(user && user.permissions) ? user.permissions : [];
            const has = (p) => (!!user && user.role === 'admin') || perms.includes(p);
            const settings = has('admin.settings') && !haReadOnly;
            // LW Dec 2026 - the LUN list of the guided add logs in to the nodes as GET .../ocfs2/luns does
            return { view: has('storage.view'), settings, add: settings && has('storage.create'), remove: settings && has('storage.delete'),
                     luns: has('cluster.admin') };
        }

        // the cetrafs status of the cluster shown, read when asked: the read logs in to every node.
        // An answer for a cluster no longer shown, or older than the last one asked for, never lands;
        // a read that fails keeps the one before on screen and says so
        function useCetrafsStatus(clusterId, fetcher, t) {
            const [st, setSt] = useState({ cid: clusterId, state: 'idle', data: null, err: '', asked: false });
            const seq = useRef(0);
            // the cluster shown now, and whether this hook is still mounted (the dashboard keys its cluster
            // view by cluster, so a pick of another one mounts the tab anew). A read asked from the closure
            // of an earlier render, say a restart that answered after another cluster was picked, is not sent
            const shown = useRef(clusterId);
            shown.current = clusterId;
            const live = useRef(true);
            useEffect(() => { live.current = true; return () => { live.current = false; }; }, []);
            useEffect(() => {
                seq.current++;
                setSt({ cid: clusterId, state: 'idle', data: null, err: '', asked: false });
            }, [clusterId]);
            const read = async () => {
                const cid = clusterId;
                if (!live.current || cid !== shown.current) return;
                const my = ++seq.current;
                setSt(s => (s.cid === cid ? { ...s, state: 'loading', err: '', asked: true } : s));
                let next;
                try {
                    const res = await fetcher(`${API_URL}/clusters/${cid}/storage/cetrafs/status`);
                    const data = res ? await res.json().catch(() => null) : null;
                    if (res && res.ok && data && typeof data === 'object') next = { state: 'ok', data, err: '', code: '' };
                    else if (data && data.error_code === 'cetrafs_read_busy') next = { state: 'error', err: t('cetraReadBusy'), code: 'cetrafs_read_busy' };
                    else next = { state: 'error', err: (data && data.error) || t('cetraReadFailed'), code: (data && data.error_code) || '' };
                } catch (e) {
                    next = { state: 'error', err: t('cetraReadFailed'), code: '' };
                }
                if (my !== seq.current) return;
                setSt(s => (s.cid === cid ? { ...s, ...next, data: next.data || s.data } : s));
            };
            const want = () => setSt(s => ({ ...s, asked: true }));
            // whether cid is still the cluster shown, for an answer that comes back late
            const shows = (cid) => live.current && shown.current === cid;
            return { ...st, read, want, shows };
        }

        // the ids of the PegaProx datastores of the last status read of this cluster; [] before one
        const cetraDatastoreIds = (st, clusterId) => (st && st.cid === clusterId && st.data
            ? cetraList(st.data.datastores).map(d => d && d.storage).filter(Boolean) : []);

        // A directory storage at /mnt/pve/<id> that Proxmox VE keeps off while nothing is mounted
        // there: what a cetrafs datastore looks like before the status was read (an OCFS2 one too,
        // and a mount made by hand). Only enough to show the CetraFS block, never to treat it as one
        function cetraMountShaped(s) {
            if (!s || s.type !== 'dir' || !s.storage) return false;
            const on = (v) => ['1', 'yes', 'true', 'on'].includes(String(v ?? '').trim().toLowerCase());
            return String(s.path || '').replace(/\/+$/, '') === `/mnt/pve/${s.storage}` && on(s.shared)
                && (on(s.is_mountpoint) || String(s.is_mountpoint || '').replace(/\/+$/, '') === `/mnt/pve/${s.storage}`);
        }

        // what an add or a remove that did not succeed says, in this language: the headline, a line
        // per refusal or failed node (with the unit's journal or what holds the mount), and what the
        // rollback could not take back. An answer that never came (res null, or a proxy's 5xx
        // without our error_code) may still be running on the server: it says so and is not retried
        function cetraOutcome(op, data, res, t) {
            const d = data && typeof data === 'object' ? data : {};
            const code = typeof d.error_code === 'string' ? d.error_code : '';
            const id = String(d.storage || '');
            const out = { code, step: typeof d.step === 'string' ? d.step : '', tone: CETRA_NOTHING_DONE.includes(code) ? 'warning' : 'error',
                          head: '', lines: [], left: [] };
            if (!res || (!code && res.status >= 500)) {
                out.head = t('cetraNoAnswer');
                return out;
            }
            const failed = (code === 'cetrafs_add_failed' || code === 'cetrafs_remove_failed') && CETRA_FAIL_STEP[`${op}:${out.step}`];
            if (failed) out.head = crFill(t(failed), { id });
            else if (CETRA_CHANGE_ERR[code]) out.head = crFill(t(CETRA_CHANGE_ERR[code]), { id, nodes: cetraList(d.nodes).join(', ') || '-' });
            else out.head = String(d.error || t(op === 'add' ? 'cetraAddFailed' : 'cetraRmFailed'));
            if (code === 'cetrafs_bad_request' && d.error) out.lines.push({ code, text: String(d.error) });
            // LW Dec 2026 - no conf named it, but a node that was not read may hold one: the server
            // keeps its row until those nodes answer
            if (code === 'cetrafs_not_a_datastore' && cetraList(d.unread).length) {
                out.lines.push({ code: 'unread', text: crFill(t('dcCetraRmUnread'), { nodes: d.unread.join(', ') }) });
            }
            if (code === 'cetrafs_precheck_failed') {
                for (const r of cetraList(d.refusals)) {
                    const key = CETRA_REFUSAL[r && r.code];
                    out.lines.push({ node: r.node || '', code: r.code || '', named: !!key,
                                     text: key ? crFill(t(key), { node: r.node || '-', id }) : String(r.text || r.code || ''),
                                     detail: key && CETRA_REFUSAL_RAW.includes(r.code) ? String(r.text || '') : '' });
                }
            }
            if (code === 'cetrafs_in_use') {
                // one line per kind, its ids from found; a check that could not run keeps its own words
                const f = d.found && typeof d.found === 'object' ? d.found : {};
                const vals = { n: cetraList(f.volumes).length, first: cetraList(f.volumes)[0] || '-', vmids: cetraList(f.guests).join(', '),
                               ids: cetraList(f.backups).join(', '), ha: cetraList(f.ha).join(', ') };
                const has = { storage_has_volumes: vals.n > 0, guest_uses_storage: !!vals.vmids, backup_job_uses_storage: !!vals.ids,
                              ha_resource_uses_storage: !!vals.ha };
                const said = new Set();
                for (const r of cetraList(d.refusals)) {
                    const key = CETRA_IN_USE[r && r.code];
                    if (key && has[r.code]) {
                        if (said.has(r.code)) continue;
                        said.add(r.code);
                        out.lines.push({ code: r.code, text: crFill(t(key), r.code === 'ha_resource_uses_storage' ? { ...vals, vmids: vals.ha } : vals) });
                    } else {
                        out.lines.push({ code: r.code || '', text: key ? t(key) : String(r.text || r.code || ''), detail: key ? String(r.text || '') : '' });
                    }
                }
            }
            for (const s of cetraList(d.skipped)) {
                if (s && s.node) out.lines.push({ node: s.node, code: 'skipped', text: t('cetraSkipped'), detail: String(s.why || '') });
            }
            for (const r of cetraList(d.results)) {
                if (!r || r.ok !== false) continue;
                out.lines.push({ node: r.node || '', code: r.error_code || '', text: cetraCodeWords(CETRA_NODE_ERR, r, t),
                                 log: cetraList(r.log), holders: cetraList(r.holders) });
            }
            for (const r of cetraList(d.rollback)) {
                if (!r || r.ok !== false) continue;
                out.left.push({ node: r.node || t('cetraPveStorage'), pve: !r.node, code: r.error_code || '',
                                text: r.node ? cetraCodeWords(CETRA_NODE_ERR, r, t) : String(r.error || ''), holders: cetraList(r.holders) });
            }
            // LW Dec 2026 - the headline of a failed step says the change was taken back: only when it
            // was. A write Proxmox VE never confirmed is said as unconfirmed, and the server's reason
            // comes along under the headline
            if (failed) {
                if (d.unconfirmed === true) out.head = crFill(t('cetraFailUnconfirmed'), { id });
                else if (out.left.length) out.head = crFill(t('cetraFailLeft'), { id });
                if (d.error) out.lines.unshift({ code: 'reason', text: String(d.error) });
            }
            return out;
        }

        // The remove of a PegaProx cetrafs datastore, or of confs a node kept without their storage
        // (orphan): asked with the id typed, refused in words; the dialog stays open until it went
        // or was closed. onDone runs after a remove that went
        function useCetraRemove(clusterId, fetcher, t, addToast, onDone) {
            const [rm, setRm] = useState(null);
            const seq = useRef(0);
            useEffect(() => { seq.current++; setRm(null); }, [clusterId]);
            const open = (sid, extra) => { seq.current++; setRm({ sid, typed: '', busy: false, fail: null, orphan: false, nodes: [], ...(extra || {}) }); };
            const close = () => setRm(r => (r && r.busy ? r : null));
            const type = (v) => setRm(r => (r && !r.busy ? { ...r, typed: v } : r));
            const go = async () => {
                if (!rm || rm.busy || rm.typed !== rm.sid) return;
                const my = ++seq.current;
                const sid = rm.sid;
                setRm(r => ({ ...r, busy: true, fail: null }));
                let res = null, data = null;
                try {
                    res = await fetcher(`${API_URL}/clusters/${clusterId}/storage/cetrafs/datastores/${encodeURIComponent(sid)}`, { method: 'DELETE' });
                    data = res ? await res.json().catch(() => null) : null;
                } catch (e) { /* said below */ }
                if (res && res.ok && data && data.success) {
                    addToast(crFill(t('cetraRemoved'), { id: sid }), 'success');
                    // removed, but its note stayed: the generic delete keeps refusing the id
                    if (cetraList(data.warnings).length) addToast(crFill(t('cetraRowNotDropped'), { id: sid }), 'warning');
                    if (data.content_checked === false) addToast(t('cetraRemovedUnlisted'), 'info');
                    if (cetraList(data.unchecked).length) addToast(crFill(t('cetraRemovedUnchecked'), { nodes: data.unchecked.join(', ') }), 'warning');
                    if (my !== seq.current) return;
                    setRm(null);
                    if (onDone) onDone();
                    return;
                }
                const fail = cetraOutcome('remove', data, res, t);
                if (my !== seq.current) { addToast(fail.head, 'error'); return; }
                setRm(r => (r ? { ...r, busy: false, fail } : r));
            };
            return { ...(rm || {}), shown: !!rm, open, close, type, go };
        }

        // The update of the node scripts (POST .../storage/cetrafs/scripts): asked with the
        // acknowledgement for every online node or the nodes given, the answer of each node kept to
        // be shown. onDone runs after an answer, the status says what the nodes have now
        function useCetraScripts(clusterId, fetcher, t, addToast, onDone) {
            // ask: null, or { nodes } the update goes to (nodes null: every online node)
            const [sc, setSc] = useState({ ask: null, ack: false, busy: false, result: null });
            const seq = useRef(0);
            useEffect(() => { seq.current++; setSc({ ask: null, ack: false, busy: false, result: null }); }, [clusterId]);
            const open = (nodes) => setSc(s => (s.busy ? s : { ...s, ask: { nodes: nodes || null }, ack: false }));
            const close = () => setSc(s => (s.busy ? s : { ...s, ask: null }));
            const setAck = (on) => setSc(s => ({ ...s, ack: !!on }));
            const send = async () => {
                if (!sc.ask || !sc.ack || sc.busy) return;
                const my = ++seq.current;
                const nodes = sc.ask.nodes;
                setSc(s => ({ ...s, busy: true }));
                let res = null, data = null;
                try {
                    res = await fetcher(`${API_URL}/clusters/${clusterId}/storage/cetrafs/scripts`, {
                        method: 'POST', headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify(nodes ? { experimental_ack: true, nodes } : { experimental_ack: true }),
                    });
                    data = res ? await res.json().catch(() => null) : null;
                } catch (e) { /* said below */ }
                if (my !== seq.current) return;
                if (res && res.ok && data && Array.isArray(data.results)) {
                    setSc({ ask: null, ack: false, busy: false, result: data });
                    addToast(crFill(t('cetraScriptsDone'), { done: data.updated, total: data.total }), data.success ? 'success' : 'error');
                    if (onDone) onDone();
                    return;
                }
                setSc(s => ({ ...s, busy: false }));
                const code = data && data.error_code;
                addToast(code === 'cetrafs_scripts_busy' ? t('cetraScriptsBusy') : code === 'cetrafs_bundle_unreadable' ? t('cetraBundleUnread')
                    : code === 'cetrafs_experimental_needs_ack' ? t('cetraAckFirst') : (data && data.error) || t('cetraScriptsFailed'), 'error');
            };
            return { ...sc, open, close, setAck, send };
        }

        // the small badge every cetrafs storage gets in the lists of the modern layout; ds: a
        // datastore of PegaProx, which Proxmox VE lists as a directory storage
        function CetraBadge({ ds }) {
            const { t } = useTranslation();
            return (
                <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 whitespace-nowrap"
                    data-cetra-badge={ds ? 'ds' : ''}>{t(ds ? 'cetraDsBadge' : 'cetraBadge')}</span>
            );
        }

        const CETRA_TONE_TW = { success: 'text-green-400', warning: 'text-yellow-400', error: 'text-red-400', info: 'text-blue-300', neutral: 'text-gray-400' };
        const CETRA_SEV_TW = { error: 'bg-red-500/20 text-red-300', warning: 'bg-yellow-500/20 text-yellow-300', info: 'bg-blue-500/20 text-blue-300' };

        // the datastores, the storages of the plugin type and the confs left over, one line each
        function cetraStoreLines(data, t) {
            const ds = cetraList(data && data.datastores), plug = cetraList(data && data.plugin_storages), orph = cetraList(data && data.orphans);
            const nodesOf = (x) => (Array.isArray(x) && x.length ? ` (${x.join(', ')})` : '');
            return [
                ds.length ? ['datastores', t('cetraDatastoresTitle'), ds.map(d => `${d.storage}${d.disabled ? ` (${t('disabled')})` : ''}`).join(', ')] : null,
                plug.length ? ['plugin', t('cetraPluginStoragesTitle'), plug.map(s => `${s.storage}${s.disabled ? ` (${t('disabled')})` : ''}${s.source === 'storage.cfg' ? ` (${t('cetraOnlyInCfg')})` : ''}`).join(', ')] : null,
                orph.length ? ['orphans', t('cetraOrphansTitle'), orph.map(o => `${o.storage}${nodesOf(o.nodes)}`).join(', ')] : null,
            ].filter(Boolean);
        }

        // Datacenter > Storage in the modern layout: what the nodes have of cetrafs. The redesign
        // draws the same answer as a kit panel (CrDcCetrafs). Both remove a datastore, or the confs a
        // node kept of one, with the same permissions (gate.remove) and the same dialog state (rm)
        function CetrafsStatusPanel({ st, gate, rm }) {
            const { t } = useTranslation();
            const [open, setOpen] = useState({});
            const data = st.data;
            const removable = gate && gate.remove && rm ? [
                ...cetraList(data && data.datastores).map(d => ({ storage: d && d.storage, nodes: d && d.nodes, orphan: false })),
                ...cetraList(data && data.orphans).map(o => ({ storage: o && o.storage, nodes: o && o.nodes, orphan: true })),
            ].filter(r => r.storage) : [];
            const rows = cetraNodeRows(data);
            const state = data && CETRA_STATE[data.state];
            const details = !!(data && data.details);
            const items = data && Array.isArray(data.items) ? data.items : [];
            const unknown = data && Array.isArray(data.unknown) ? data.unknown : [];
            const ship = data && data.bundle;
            return (
                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden" data-cetra-status="">
                    <div className="p-4 border-b border-proxmox-border flex justify-between items-center gap-3 flex-wrap">
                        <h3 className="font-semibold flex items-center gap-2">
                            <Icons.Layers />
                            {t('cetraStatusTitle')}
                            <CetraBadge />
                            {state && <span className={`text-xs font-normal ${CETRA_TONE_TW[state[1]]}`} data-cetra-state={data.state}>{t(state[0])}</span>}
                        </h3>
                        <div className="flex items-center gap-3">
                            <span className="text-xs text-gray-500 hidden md:inline">{t('cetraStatusDesc')}</span>
                            <button onClick={st.read} disabled={st.state === 'loading'} data-cetra-read=""
                                className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover border border-proxmox-border rounded-lg text-sm transition-colors disabled:opacity-50">
                                {st.state === 'loading' ? <Icons.RotateCw className="w-4 h-4 animate-spin" /> : <Icons.RefreshCw />}
                                {t('cetraRead')}
                            </button>
                        </div>
                    </div>
                    <div className="p-4 space-y-3 text-sm">
                        {st.state === 'loading' && !data && <p className="text-gray-400">{t('cetraReading')}</p>}
                        {st.state === 'idle' && !data && <p className="text-gray-400" data-cetra-not-read="">{t('cetraNotRead')}</p>}
                        {st.state === 'error' && <p className="text-red-400" role="alert" data-cetra-error="">{st.err}</p>}
                        {data && (
                            <>
                                {items.length > 0 && (
                                    <ul className="space-y-1.5" data-cetra-items="">
                                        {items.map((it, i) => {
                                            const [text, more] = cetraItemText(it, t);
                                            const sev = CETRA_SEV[it.severity] || 'info';
                                            return (
                                                <li key={`${it.code}-${it.node || ''}-${it.storage || ''}-${i}`} className="flex items-start gap-2" data-cetra-item={it.code}>
                                                    <span className={`px-1.5 py-0.5 rounded text-[10px] uppercase flex-shrink-0 ${CETRA_SEV_TW[sev]}`}>{t(it.severity)}</span>
                                                    <span className="text-gray-200">{text}{more && <span className="text-gray-500 font-mono text-xs ml-2">{more}</span>}</span>
                                                </li>
                                            );
                                        })}
                                    </ul>
                                )}
                                {unknown.length > 0 && (
                                    <div className="text-xs text-yellow-300" data-cetra-unknown="">
                                        <span className="font-medium">{t('cetraUnknownTitle')}:</span>{' '}
                                        {unknown.map(u => cetraUnknownText(u, t) + (u.why && details ? ` (${u.why})` : '')).join('; ')}
                                    </div>
                                )}
                                {rows.length > 0 && (
                                    <div className="overflow-x-auto">
                                        <table className="w-full" data-cetra-nodes="">
                                            <thead className="bg-proxmox-dark">
                                                <tr>
                                                    {['node', 'cetraColKernel', 'cetraColNext', 'cetraColModule', 'cetraColScripts', 'cetraColPackages', 'cetraColMounts'].map(k => (
                                                        <th key={k} className="text-left p-2 text-xs text-gray-400">{t(k)}</th>
                                                    ))}
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {rows.map(n => {
                                                    if (!n.readable) {
                                                        return (
                                                            <tr key={n.name} className="border-t border-proxmox-border" data-cetra-node={n.name}>
                                                                <td className="p-2 font-mono text-white">{n.name}</td>
                                                                <td colSpan="6" className="p-2 text-xs text-yellow-300">{t('cetraNotReadable')}{n.error ? `: ${n.error}` : ''}</td>
                                                            </tr>
                                                        );
                                                    }
                                                    const c = cetraCells(n, t, ship);
                                                    const cell = (k, mono) => <td className={`p-2 text-xs ${CETRA_TONE_TW[c[k][1]]}${mono ? ' font-mono' : ''}`} data-cetra-cell={k}>{c[k][0]}</td>;
                                                    const more = details && ((Array.isArray(n.mounts) && n.mounts.length > 0) || !!cetraConfLine(n, t));
                                                    return (
                                                        <React.Fragment key={n.name}>
                                                            <tr className={`border-t border-proxmox-border${more ? ' cursor-pointer hover:bg-proxmox-dark/50' : ''}`} data-cetra-node={n.name}
                                                                onClick={more ? () => setOpen(o => ({ ...o, [n.name]: !o[n.name] })) : undefined}>
                                                                <td className="p-2 font-mono text-white">{n.name}</td>
                                                                {cell('kernel', true)}{cell('next', true)}{cell('module')}{cell('scripts')}{cell('pkgs')}
                                                                <td className={`p-2 text-xs ${CETRA_TONE_TW[c.mounts[1]]}`} data-cetra-cell="mounts">
                                                                    {c.mounts[0]}{more && <span className="text-gray-500 ml-1">{open[n.name] ? '▾' : '▸'}</span>}
                                                                </td>
                                                            </tr>
                                                            {more && open[n.name] && (
                                                                <tr className="bg-proxmox-dark/40" data-cetra-mounts={n.name}>
                                                                    <td colSpan="7" className="p-2">
                                                                        <CetraMountList n={n} />
                                                                    </td>
                                                                </tr>
                                                            )}
                                                        </React.Fragment>
                                                    );
                                                })}
                                            </tbody>
                                        </table>
                                    </div>
                                )}
                                {cetraStoreLines(data, t).map(([k, label, text]) => (
                                    <p key={k} className="text-xs text-gray-400" data-cetra-stores={k}>
                                        <span className="text-gray-500">{label}:</span>{' '}{text}
                                    </p>
                                ))}
                                {removable.length > 0 && (
                                    <div className="flex flex-wrap gap-2" data-cetra-removable="">
                                        {removable.map(r => (
                                            <button key={`${r.orphan ? 'o' : 'd'}:${r.storage}`} data-cetra-remove={r.storage}
                                                onClick={() => rm.open(r.storage, { orphan: r.orphan, nodes: cetraList(r.nodes) })}
                                                className="flex items-center gap-1.5 px-2 py-1 text-xs text-red-400 border border-red-500/30 hover:bg-red-500/20 rounded transition-colors">
                                                <Icons.Trash />
                                                {t('cetraRemove')} <span className="font-mono">{r.storage}</span>
                                                {r.orphan && <span className="text-gray-400">({t('cetraOrphanBadge')})</span>}
                                            </button>
                                        ))}
                                    </div>
                                )}
                                {!details && <p className="text-xs text-gray-500" data-cetra-public="">{t('cetraPublicNote')}</p>}
                            </>
                        )}
                    </div>
                </div>
            );
        }

        // the mounts of one node with their info lines, and what else the full answer knows of it
        function CetraMountList({ n }) {
            const { t } = useTranslation();
            const dk = n.dkms || {};
            const pr = n.params || {};
            const confs = cetraConfLine(n, t);
            return (
                <div className="space-y-2 text-xs">
                    {Array.isArray(n.mounts) && n.mounts.length > 0 && (
                        <table className="w-full">
                            <thead><tr className="text-gray-500">
                                <th className="text-left p-1">{t('cetraDevice')}</th><th className="text-left p-1">{t('cetraColTarget')}</th>
                                <th className="text-left p-1">{t('status')}</th><th className="text-left p-1">{t('cetraColCorrupt')}</th>
                            </tr></thead>
                            <tbody>
                                {n.mounts.map((m, i) => {
                                    const [s, tone] = cetraMountState(m, t);
                                    return (
                                        <tr key={`${m.target}-${i}`} data-cetra-mount={m.target}>
                                            <td className="p-1 font-mono text-gray-300">{m.device || '-'}</td>
                                            <td className="p-1 font-mono text-gray-300">{m.target}</td>
                                            <td className={`p-1 ${CETRA_TONE_TW[tone]}`}>{s}</td>
                                            <td className={`p-1 ${(m.corruptions || 0) > 0 ? 'text-red-400' : 'text-gray-400'}`}>{m.corruptions == null ? '-' : m.corruptions}</td>
                                        </tr>
                                    );
                                })}
                            </tbody>
                        </table>
                    )}
                    {confs && <div className="text-gray-400 font-mono" data-cetra-confs={n.name}>{confs}</div>}
                    <div className="text-gray-500 flex flex-wrap gap-x-4">
                        <span>{t('cetraDkmsRunning')}: {dk.running === true ? t('yes') : dk.running === false ? t('no') : '-'}</span>
                        <span>{t('cetraDkmsNext')}: {dk.next === true ? t('yes') : dk.next === false ? t('no') : '-'}</span>
                        {(pr.stale_secs != null || pr.hb_interval_secs != null) && (
                            <span className="font-mono">{crFill(t('cetraTimers'), { stale: pr.stale_secs ?? '-', hb: pr.hb_interval_secs ?? '-' })}</span>
                        )}
                    </div>
                </div>
            );
        }

        // what an add or a remove that did not go said (cetraOutcome), in the Add Storage dialog and
        // in the remove dialog of the modern layout
        function CetraOutcomeBox({ out }) {
            const { t } = useTranslation();
            const tone = out.tone === 'warning' ? 'border-yellow-500/50 bg-yellow-900/20 text-yellow-200' : 'border-red-500/50 bg-red-900/30 text-red-200';
            const rows = (list, attr) => (
                <ul className="mt-1 space-y-1">
                    {list.map((l, i) => (
                        <li key={i} className="text-xs" {...{ [attr]: l.code || '' }} data-cetra-outcome-node={l.node || undefined}>
                            {l.node && !l.named && <span className={`${l.pve ? '' : 'font-mono '}font-medium mr-1`}>{l.node}:</span>}
                            <span>{l.text}</span>
                            {l.detail && <span className="text-gray-400 ml-1" data-cetra-outcome-detail="">({l.detail})</span>}
                            {cetraList(l.log).length > 0 && (
                                <div className="mt-1">
                                    <div className="text-gray-400">{t('cetraUnitLog')}</div>
                                    <pre className="mt-0.5 p-1.5 bg-black/30 rounded text-[11px] text-gray-300 whitespace-pre-wrap break-all max-h-40 overflow-auto" data-cetra-outcome-log="">{l.log.join('\n')}</pre>
                                </div>
                            )}
                            {cetraList(l.holders).length > 0 && (
                                <div className="mt-1">
                                    <div className="text-gray-400">{t('cetraHolders')}</div>
                                    <pre className="mt-0.5 p-1.5 bg-black/30 rounded text-[11px] text-gray-300 whitespace-pre-wrap break-all max-h-40 overflow-auto" data-cetra-outcome-holders="">{l.holders.join('\n')}</pre>
                                </div>
                            )}
                        </li>
                    ))}
                </ul>
            );
            return (
                <div className={`p-3 rounded border text-sm ${tone}`} role="alert" data-cetra-outcome={out.code || 'none'} data-cetra-step={out.step || undefined}>
                    <div className="flex items-start gap-2 font-medium">
                        <Icons.AlertTriangle className="w-4 h-4 flex-shrink-0 mt-0.5" />
                        <span data-cetra-outcome-head="">{out.head}</span>
                    </div>
                    {out.lines.length > 0 && rows(out.lines, 'data-cetra-outcome-line')}
                    {out.left.length > 0 && (
                        <div className="mt-2" data-cetra-outcome-left="">
                            <div className="text-xs font-medium">{t('cetraNotTakenBack')}</div>
                            {rows(out.left, 'data-cetra-outcome-left-line')}
                        </div>
                    )}
                </div>
            );
        }

        // LW Dec 2026 - the remove of a cetrafs datastore (or of the confs a node kept) in the modern
        // layout. State, request and answers are the redesign's (useCetraRemove, cetraOutcome), only
        // drawn here: what it does and keeps, the id typed to arm it, a refusal stays in the dialog
        function CetraRemoveDialog({ rm }) {
            const { t } = useTranslation();
            if (!rm || !rm.shown) return null;
            const id = rm.sid;
            const title = crFill(t('cetraRmTitle'), { id });
            return (
                <div className="fixed inset-0 z-[60] flex items-center justify-center p-4 bg-black/60" data-cetra-rm={id}>
                    <div className="w-full max-w-2xl bg-proxmox-card border border-proxmox-border rounded-xl p-6 max-h-[90vh] overflow-y-auto"
                        role="dialog" aria-modal="true" aria-label={title}>
                        <h3 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
                            <span className="text-red-400"><Icons.Trash /></span>
                            {title}
                            <CetraBadge />
                        </h3>
                        <div className="space-y-3 text-sm">
                            <p className="text-gray-300">
                                {rm.orphan ? crFill(t('cetraRmOrphanText'), { id, nodes: cetraList(rm.nodes).join(', ') || '-' }) : crFill(t('cetraRmText'), { id })}
                            </p>
                            <p className="text-gray-400" data-cetra-rm-keeps="">{t('cetraRmKeeps')}</p>
                            <div>
                                <label htmlFor="cetra-rm-typed" className="block text-xs text-gray-400 mb-1">{crFill(t('cetraRmType'), { id })}</label>
                                <input id="cetra-rm-typed" value={rm.typed || ''} disabled={rm.busy} onChange={e => rm.type(e.target.value)}
                                    autoComplete="off" spellCheck={false} data-cetra-rm-typed=""
                                    className="w-full bg-proxmox-dark border border-proxmox-border rounded px-3 py-2 text-white font-mono disabled:opacity-50" />
                            </div>
                            {rm.busy && (
                                <p className="text-gray-400 flex items-center gap-2" data-cetra-rm-busy="">
                                    <span className="inline-flex animate-spin"><Icons.RotateCw /></span>
                                    {t('cetraRemovingLong')}
                                </p>
                            )}
                            {rm.fail && !rm.busy && <CetraOutcomeBox out={rm.fail} />}
                        </div>
                        <div className="flex gap-2 justify-end pt-4">
                            <button onClick={rm.close} disabled={rm.busy} data-cetra-rm-cancel=""
                                className="px-4 py-2 bg-proxmox-dark hover:bg-proxmox-hover rounded disabled:opacity-50">{t('cancel')}</button>
                            <button onClick={rm.go} disabled={rm.busy || rm.typed !== id} data-cetra-rm-go=""
                                className="flex items-center gap-2 px-4 py-2 bg-red-600 hover:bg-red-700 text-white rounded disabled:opacity-50">
                                <Icons.Trash />
                                {rm.busy ? t('cetraRemoving') : t('cetraRemove')}
                            </button>
                        </div>
                    </div>
                </div>
            );
        }

        // the cetrafs part of Add Storage (LW Dec 2026): the red warning, then a guided add whose
        // steps pick from what the nodes have and see. Its parts first, the wizard below them.
        // The install of cetrafs on the nodes (POST .../storage/cetrafs/install), asked again with the
        // acknowledgement and answered per node in words. preset: the nodes ticked when it opens; none
        // ticked sends it to every online node. onDone runs after an answer, onBusy while it runs
        function CetraInstallBox({ clusterId, fetcher, addToast, gate, online, preset, onDone, onBusy }) {
            const { t } = useTranslation();
            const [inst, setInst] = useState({ open: false, ack: false, nodes: [], force: false, busy: false, result: null });
            const tick = (list, x, on) => (on ? [...list.filter(y => y !== x), x] : list.filter(y => y !== x));
            useEffect(() => { if (onBusy) onBusy(inst.busy); }, [inst.busy]);

            const install = async () => {
                setInst(i => ({ ...i, busy: true, result: null }));
                const body = { experimental_ack: true };
                if (inst.nodes.length) body.nodes = inst.nodes;
                if (inst.force) body.force = true;
                let res = null, data = null;
                try {
                    res = await fetcher(`${API_URL}/clusters/${clusterId}/storage/cetrafs/install`, {
                        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
                    });
                    data = res ? await res.json().catch(() => null) : null;
                } catch (e) { /* said below */ }
                if (res && res.ok && data && Array.isArray(data.results)) {
                    setInst(i => ({ ...i, busy: false, open: false, ack: false, result: data }));
                    addToast(crFill(t('cetraInstallDone'), { done: data.installed, total: data.total }), data.success ? 'success' : 'error');
                    if (onDone) onDone();
                } else {
                    setInst(i => ({ ...i, busy: false }));
                    addToast(data && data.error_code === 'cetrafs_install_busy' ? t('cetraInstallBusy')
                        : data && data.error_code === 'cetrafs_experimental_needs_ack' ? t('cetraAckFirst')
                            : data && data.error_code === 'cetrafs_bundle_unreadable' ? t('cetraBundleUnread')
                                : (data && data.error) || t('cetraInstallFailed'), 'error');
                }
            };

            return (
                <div className="p-3 rounded border border-proxmox-border bg-proxmox-dark text-sm space-y-2" data-cetra-install="">
                    <p className="text-gray-300">{t('cetraInstallNote')}</p>
                    {!gate.settings ? (
                        <p className="text-xs text-gray-500" data-cetra-needs-settings="">{t('cetraNeedsSettings')}</p>
                    ) : !inst.open ? (
                        <div className="flex items-center gap-3 flex-wrap">
                            <button type="button" onClick={() => setInst(i => ({ ...i, open: true, ack: false, nodes: (preset || []).filter(n => online.includes(n)), force: false }))}
                                className="px-3 py-1.5 text-sm rounded bg-proxmox-card border border-proxmox-border hover:bg-proxmox-hover flex items-center gap-2" data-cetra-install-open="">
                                <Icons.Download className="w-4 h-4" /> {t('cetraInstall')}
                            </button>
                            <span className="text-xs text-gray-400">{t('cetraInstallHint')}</span>
                        </div>
                    ) : (
                        <div className="p-3 rounded border border-amber-500/50 bg-amber-900/30 space-y-2" data-cetra-install-confirm="">
                            <div className="font-medium text-amber-200">{t('cetraInstallTitle')}</div>
                            <p className="text-xs text-amber-100/90">{t('cetraInstallText')}</p>
                            <div className="text-xs text-gray-400">{t('cetraInstallNodes')}</div>
                            <div className="flex flex-wrap gap-x-4 gap-y-1 max-h-32 overflow-auto">
                                {online.map(n => (
                                    <label key={n} className="flex items-center gap-1.5 text-xs font-mono">
                                        <input type="checkbox" className="rounded" checked={inst.nodes.includes(n)} data-cetra-install-node={n} disabled={inst.busy}
                                            onChange={e => setInst(i => ({ ...i, nodes: tick(i.nodes, n, e.target.checked) }))} /> {n}
                                    </label>
                                ))}
                            </div>
                            <label className="flex items-center gap-2 text-xs">
                                <input type="checkbox" className="rounded" checked={inst.force} disabled={inst.busy}
                                    onChange={e => setInst(i => ({ ...i, force: e.target.checked }))} data-cetra-install-force="" />
                                {t('cetraInstallForce')}
                            </label>
                            <label className="flex items-start gap-2 text-xs text-white">
                                <input type="checkbox" className="mt-0.5 rounded" checked={inst.ack} data-cetra-install-ack="" disabled={inst.busy}
                                    onChange={e => setInst(i => ({ ...i, ack: e.target.checked }))} />
                                <span>{t('cetraAck')}</span>
                            </label>
                            <div className="flex items-center gap-2 pt-1">
                                <button type="button" onClick={install} disabled={!inst.ack || inst.busy} data-cetra-install-go=""
                                    className="px-3 py-1.5 text-sm rounded bg-red-600 hover:bg-red-700 text-white disabled:opacity-50 flex items-center gap-2">
                                    {inst.busy ? <Icons.RotateCw className="w-4 h-4 animate-spin" /> : <Icons.Download className="w-4 h-4" />}
                                    {t('cetraInstallGo')}
                                </button>
                                <button type="button" onClick={() => setInst(i => ({ ...i, open: false }))} disabled={inst.busy}
                                    className="px-3 py-1.5 text-sm rounded bg-proxmox-dark hover:bg-proxmox-hover">{t('cancel')}</button>
                                {inst.busy && <span className="text-xs text-gray-400" role="status">{t('cetraInstalling')}</span>}
                            </div>
                        </div>
                    )}
                    {inst.result && (
                        <div className="text-xs space-y-1 max-h-48 overflow-auto" data-cetra-install-result="">
                            <div className={inst.result.success ? 'text-green-400' : 'text-yellow-300'}>
                                {crFill(t('cetraInstallDone'), { done: inst.result.installed, total: inst.result.total })}
                            </div>
                            {inst.result.results.map(r => {
                                const [text, raw] = cetraInstallLine(r, t);
                                return (
                                    <div key={r.node} className="flex items-start gap-2" data-cetra-install-node-result={r.node} data-cetra-code={r.error_code || ''}>
                                        <span className={r.success ? 'text-green-400' : 'text-red-400'}>{r.success ? '✓' : '✗'}</span>
                                        <span className="font-mono">{r.node}</span>
                                        <span className="text-gray-300">{text}{raw && <span className="text-gray-500 ml-1">({raw})</span>}
                                            {r.success && cetraInstallNotes(r, t).map(([code, words, warn]) => (
                                                <div key={`${code}-${words}`} className={`mt-0.5 text-xs ${warn ? 'text-amber-300' : 'text-gray-400'}`} data-cetra-install-note={code}>{words}</div>
                                            ))}
                                            {/* LW Dec 2026 - the end of apt's log the node sent with its error */}
                                            {!r.success && Array.isArray(r.log) && r.log.length > 0 && (
                                                <pre className="mt-1 text-[11px] text-gray-500 whitespace-pre-wrap break-all" data-cetra-install-log="">{r.log.join('\n')}</pre>
                                            )}
                                        </span>
                                    </div>
                                );
                            })}
                        </div>
                    )}
                </div>
            );
        }

        // LW Dec 2026 - what the LUN list says of a LUN, [key, look] by its state; one the picked nodes
        // cannot take for another reason (no stable path, too small for them) says not possible as well
        const CETRA_LUN_STATE = { cetrafs: ['dcCetraWizLunCetrafs', 'bg-green-500/20 text-green-300'],
                                  empty: ['dcCetraWizLunEmpty', 'bg-blue-500/20 text-blue-300'],
                                  blocked: ['dcCetraWizLunBlocked', 'bg-red-500/20 text-red-300'] };
        // a list of name and value pairs, two columns (the stylesheet has no grid of that shape)
        const CETRA_PAIRS = { display: 'grid', gridTemplateColumns: 'auto 1fr', columnGap: '0.75rem', rowGap: '0.125rem' };
        const CETRA_WIZ_LABEL = { nodes: 'nodes', lun: 'dcCetraWizStepLun', check: 'dcCetraWizStepCheck', format: 'dcCetraWizStepFormat', add: 'add' };

        // one LUN of GET .../luns: size, maker, state, its WWID and the stable path PegaProx took, where
        // the picked nodes see it, and the reasons and warnings of the server in its words
        function CetraLunRow({ lun, why, picked, on, onPick, disabled }) {
            const { t } = useTranslation();
            const can = why === '';
            const [key, look] = CETRA_LUN_STATE[can ? lun.state : 'blocked'];
            const seen = cetraList(lun.seen_on).filter(n => picked.includes(n)).length;
            const reasons = cetraList(lun.reasons).filter(r => r && typeof r === 'object');
            const warnings = cetraList(lun.warnings).filter(w => w && typeof w === 'object');
            const line = (r) => <>{r.node && <span className="font-mono">{r.node}:</span>}{r.node ? ' ' : ''}{String(r.text || r.code || '')}</>;
            return (
                <label className={`block p-2 rounded border ${on ? 'border-proxmox-orange bg-proxmox-orange/10' : 'border-proxmox-border'}${can ? ' cursor-pointer hover:bg-proxmox-hover' : ''}`}
                    data-cetra-lun={lun.wwid} data-cetra-lun-state={lun.state} data-cetra-lun-why={why || undefined}>
                    <div className="flex items-start gap-2">
                        <input type="radio" name="cetra-lun" className="mt-1" checked={on} disabled={!can || disabled}
                            onChange={() => onPick(lun)} data-cetra-lun-pick={lun.wwid} />
                        <div className="flex-1 min-w-0 space-y-0.5">
                            <div className="flex flex-wrap items-center gap-2 text-sm">
                                <span className="font-medium text-gray-200" data-cetra-lun-size="">{Number.isFinite(lun.size) ? crBytes(lun.size) : '-'}</span>
                                <span className="text-gray-300">{[lun.vendor, lun.model].filter(x => typeof x === 'string' && x).join(' ') || '-'}</span>
                                <span className={`text-[11px] px-1.5 py-0.5 rounded ${look}`} data-cetra-lun-badge="">{t(key)}</span>
                            </div>
                            <div className="text-xs font-mono text-gray-400 break-all">{lun.wwid}</div>
                            {typeof lun.path === 'string' && lun.path && <div className="text-xs font-mono text-gray-500 break-all" data-cetra-lun-path="">{lun.path}</div>}
                            <div className="text-xs text-gray-400 flex flex-wrap gap-x-4">
                                <span data-cetra-lun-seen="">{crFill(t('dcCetraWizLunSeen'), { n: seen, total: picked.length })}</span>
                                <span data-cetra-lun-mp={lun.multipath ? '1' : '0'}>{t(lun.multipath ? 'dcCetraWizLunMultipath' : 'dcCetraWizLunNoMultipath')}</span>
                                {Number.isInteger(lun.max_writers) && <span data-cetra-lun-writers="">{crFill(t('dcCetraWizLunWriters'), { n: lun.max_writers })}</span>}
                                {lun.state === 'cetrafs' && typeof lun.uuid === 'string' && lun.uuid && <span className="font-mono" data-cetra-lun-uuid="">{crFill(t('dcCetraWizLunVolume'), { uuid: lun.uuid })}</span>}
                                {typeof lun.label === 'string' && lun.label && <span data-cetra-lun-label="">{crFill(t('dcCetraWizLunLabel'), { label: lun.label })}</span>}
                            </div>
                            {why === 'path' && <p className="text-xs text-red-300" data-cetra-lun-why-text="path">{t('dcCetraWizLunBadPath')}</p>}
                            {why === 'writers' && <p className="text-xs text-red-300" data-cetra-lun-why-text="writers">{crFill(t('dcCetraWizLunTooFew'), { n: lun.max_writers, total: picked.length })}</p>}
                            {reasons.length > 0 && (
                                <ul className="text-xs text-red-300 space-y-0.5" data-cetra-lun-reasons="">
                                    {reasons.map((r, i) => <li key={`r${i}`} data-cetra-lun-reason={r.code || ''}>{line(r)}</li>)}
                                </ul>
                            )}
                            {warnings.length > 0 && (
                                <ul className="text-xs text-yellow-300 space-y-0.5" data-cetra-lun-warnings="">
                                    {warnings.map((w, i) => <li key={`w${i}`} data-cetra-lun-warning={w.code || ''}>{line(w)}</li>)}
                                </ul>
                            )}
                        </div>
                    </div>
                </label>
            );
        }

        // the red warning of every cetrafs form and its acknowledgement
        function CetraBanner({ ack, onAck, busy }) {
            const { t } = useTranslation();
            return (
                <div className="p-3 rounded border border-red-500/50 bg-red-900/30 text-sm text-red-200" role="alert" data-cetra-banner="">
                    <div className="flex items-center gap-2 font-semibold text-red-300">
                        <Icons.AlertTriangle className="w-4 h-4 flex-shrink-0" />
                        <span>{t('cetraBannerTitle')}</span>
                    </div>
                    <p className="mt-1">
                        {t('cetraBannerText')}{' '}
                        <a href={CETRA_GUIDE} target="_blank" rel="noopener noreferrer" className="underline text-white hover:text-red-300" data-cetra-guide="">{t('cetraGuide')}</a>
                    </p>
                    <label className="mt-3 flex items-start gap-2 text-white cursor-pointer">
                        <input type="checkbox" className="mt-0.5 rounded" checked={ack} data-cetra-ack="" disabled={busy}
                            onChange={e => onAck(e.target.checked)} />
                        <span>{t('cetraAck')}</span>
                    </label>
                </div>
            );
        }

        // The wizard: the warning and its acknowledgement, then the nodes with the install of what they
        // miss, the LUN, the CAW check on it, the format of an empty one, and the datastore id with its
        // options. Nothing to type in the normal way but the id; a path typed by hand is there for
        // setups the list cannot show. st: the cetrafs status of the cluster; outcome: { busy, fail }
        // of the add, which onAdd sends (DatacenterTab)
        function CetrafsAddWizard({ value: s, set, storages, nodes, clusterId, fetcher, addToast, gate, st, onAdd, onCancel, outcome }) {
            const { t } = useTranslation();
            const all = (nodes || []).map(n => ({ name: n.node || n.name, online: n.online !== 0 })).filter(n => n.name);
            const online = all.filter(n => n.online).map(n => n.name);
            const [step, setStep] = useState('nodes');
            // the nodes ticked by hand; null keeps every online node
            const [chosen, setChosen] = useState(null);
            const picked = online.filter(n => !chosen || chosen.includes(n));
            const pickedKey = picked.join(',');
            const ack = s.experimental_ack === true;
            const busy = !!(outcome && outcome.busy);
            const fail = outcome && outcome.fail;
            const id = s.storage || '';
            // the edit of a storage of the plugin type opens here: PegaProx does not manage one
            const [editOf] = useState(() => ((storages || []).some(x => x.storage === id && x.type === 'cetrafs') ? id : ''));
            const alive = useRef(true);
            useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
            const [instBusy, setInstBusy] = useState(false);
            const input = 'w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm';

            // step 1 reads the status each time it opens: an install or a reboot may have changed the nodes
            const stHere = !!st && st.cid === clusterId;
            const sdata = stHere ? st.data : null;
            const snodes = sdata && sdata.nodes && typeof sdata.nodes === 'object' ? sdata.nodes : {};
            const ship = sdata ? sdata.bundle : null;
            const statusOk = stHere && st.state === 'ok' && !!sdata;
            const readyOf = (n) => cetraWizNode(snodes[n], ship);
            const readyCount = statusOk ? picked.filter(n => readyOf(n).state === 'ready').length : 0;
            const nodesOk = statusOk && picked.length > 0 && readyCount === picked.length;
            useEffect(() => { if (!editOf && gate.view && st) st.read(); }, []);

            // step 2: what the picked nodes see, read when the step opens for nodes it was not read for
            const [luns, setLuns] = useState({ state: 'idle', key: '', rows: [], nodes: {}, err: '' });
            const lunSeq = useRef(0);
            const readLuns = async () => {
                const my = ++lunSeq.current;
                const key = pickedKey;
                setLuns({ state: 'loading', key, rows: [], nodes: {}, err: '' });
                let res = null, data = null;
                try {
                    res = await fetcher(`${API_URL}/clusters/${clusterId}/storage/cetrafs/luns?nodes=${picked.map(encodeURIComponent).join(',')}`);
                    data = res ? await res.json().catch(() => null) : null;
                } catch (e) { /* said below */ }
                // only the last read counts: an older one names the LUNs of other nodes
                if (!alive.current || my !== lunSeq.current) return;
                if (res && res.ok && data && Array.isArray(data.luns)) {
                    setLuns({ state: 'ok', key, err: '', rows: data.luns.filter(l => l && typeof l === 'object' && CETRA_WWID.test(String(l.wwid || ''))),
                              nodes: data.nodes && typeof data.nodes === 'object' ? data.nodes : {}, cut: data.truncated === true });
                    return;
                }
                const code = data && data.error_code;
                setLuns({ state: code === 'cetrafs_read_busy' ? 'busy' : 'error', key, rows: [], nodes: {},
                          err: code === 'cetrafs_read_busy' ? t('cetraReadBusy') : (data && data.error) || t('dcCetraWizLunsFailed') });
            };

            // the LUN picked from the list by its WWID, or the path typed by hand (source typed)
            const [pick, setPick] = useState({ source: 'list', wwid: '', typed: '', open: !gate.luns });
            // a list read for other nodes is no list of these
            const lunState = luns.key === pickedKey ? luns.state : 'idle';
            const listed = lunState === 'ok' ? luns.rows : [];
            const lun = pick.source === 'list' ? listed.find(l => l.wwid === pick.wwid) || null : null;
            const lunWhy = lun ? cetraWizLunWhy(lun, picked.length) : 'none';
            // { wwid, uuid, node, max_writers, warnings } of the format that went: that LUN is no empty one any more
            const [formatted, setFormatted] = useState(null);
            // a fresh read that names another volume on that LUN wins over what the format made
            const made = !!lun && !!formatted && formatted.wwid === lun.wwid
                && !(lun.state === 'cetrafs' && typeof lun.uuid === 'string' && lun.uuid && lun.uuid !== formatted.uuid);
            const empty = !!lun && lunWhy === '' && lun.state === 'empty' && !made;
            const device = pick.source === 'typed' ? pick.typed : lun && lunWhy === '' ? lun.path : '';
            const lunOk = pick.source === 'typed' ? cetraDeviceOk(pick.typed) : !!lun && lunWhy === '';
            const unread = lunState === 'ok' ? picked.filter(n => !(luns.nodes[n] && luns.nodes[n].readable === true)) : [];
            // the add takes the nodes and the device of the form
            useEffect(() => { if ((s.nodes || '') !== pickedKey) set(p => ({ ...p, nodes: pickedKey })); }, [pickedKey]);
            useEffect(() => { if ((s.device || '') !== device) set(p => ({ ...p, device })); }, [device]);

            // step 3: the CAW check on one node, by itself once the step opens
            const cawNode = pick.source === 'typed' ? picked[0] || '' : cetraWizCawNode(lun, picked);
            const cawKey = `${cawNode}|${device}`;
            const [caw, setCaw] = useState({ key: '', busy: false, result: null, err: '' });
            // the LUN and the nodes cannot change while it runs: Back waits for it
            const runCaw = async () => {
                const asked = cawKey;
                setCaw({ key: asked, busy: true, result: null, err: '' });
                let res = null, data = null;
                try {
                    res = await fetcher(`${API_URL}/clusters/${clusterId}/storage/cetrafs/caw-probe`, {
                        method: 'POST', headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ node: cawNode, device, experimental_ack: true }),
                    });
                    data = res ? await res.json().catch(() => null) : null;
                } catch (e) { /* said below */ }
                if (!alive.current) return;
                if (res && res.ok && data && CETRA_CAW[data.caw]) setCaw({ key: asked, busy: false, result: data, err: '' });
                else {
                    setCaw({ key: asked, busy: false, result: null, err: data && data.error_code === 'cetrafs_caw_busy' ? t('cetraCawBusy')
                        : data && data.error_code === 'cetrafs_experimental_needs_ack' ? t('cetraAckFirst')
                            : (data && data.error) || t('cetraCawFailed') });
                }
            };
            const cawRes = caw.key === cawKey ? caw.result : null;
            const cawShown = cawRes && CETRA_CAW[cawRes.caw];
            const cawYes = !!cawRes && cawRes.caw === 'yes';
            // without COMPARE AND WRITE one node at a time mounts the LUN: enough for a datastore of
            // one node, never for more (docs/cetrafs.md, CAW check)
            const cawOne = !!cawRes && cawRes.caw === 'no' && picked.length === 1;
            const cawOk = cawYes || cawOne;
            useEffect(() => {
                if (step === 'check' && gate.settings && ack && cawNode && cetraDeviceOk(device) && caw.key !== cawKey && !caw.busy) runCaw();
            }, [step, cawKey, ack]);

            // step 4: the format of an empty LUN, with its WWID typed and the acknowledgement given again
            const fw = lun ? lun.wwid : '';
            const fmtBlank = (w) => ({ wwid: w, typed: '', label: '', ack: false, busy: false, fail: null });
            const [fmt, setFmt] = useState(fmtBlank(''));
            const fm = fmt.wwid === fw ? fmt : fmtBlank(fw);
            const setFm = (patch) => setFmt(x => ({ ...(x.wwid === fw ? x : fmtBlank(fw)), ...patch }));
            const fmtSeq = useRef(0);
            const labelBad = fm.label !== '' && !CETRA_LABEL.test(fm.label);
            const fmtBody = cetraFormatBody(fw, picked, fm.typed, fm.label);
            const fmtGo = !!fmtBody && fm.ack && ack && gate.settings && !fm.busy && !(fm.fail && fm.fail.reread);
            const runFormat = async () => {
                if (!fmtGo) return;
                const my = ++fmtSeq.current;
                const body = fmtBody;
                setFm({ busy: true, fail: null });
                let res = null, data = null;
                try {
                    res = await fetcher(`${API_URL}/clusters/${clusterId}/storage/cetrafs/luns/${encodeURIComponent(body.confirm)}/format`, {
                        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
                    });
                    data = res ? await res.json().catch(() => null) : null;
                } catch (e) { /* said below */ }
                // the dialog was closed meanwhile: the answer is said once, as a toast
                const gone = !alive.current || my !== fmtSeq.current;
                if (res && res.ok && data && data.success === true) {
                    const done = { wwid: body.confirm, uuid: typeof data.uuid === 'string' ? data.uuid : '', node: typeof data.node === 'string' ? data.node : '',
                                   max_writers: Number.isInteger(data.max_writers) ? data.max_writers : null,
                                   warnings: cetraList(data.warnings).filter(w => typeof w === 'string') };
                    addToast(crFill(t('dcCetraWizFmtDone'), { node: done.node || '-', uuid: done.uuid || '-' }), 'success');
                    if (gone) return;
                    setFormatted(done);
                    setFmt(fmtBlank(body.confirm));
                    setStep('add');
                    return;
                }
                const out = cetraFormatOutcome(data, res, t);
                if (gone) { addToast(out.head, 'error'); return; }
                setFmt(x => ({ ...x, busy: false, fail: out }));
            };
            // the LUN changed or may have: back to the list, read again before anything else
            const reread = () => { setFmt(fmtBlank(fw)); setStep('lun'); readLuns(); };

            // step 5: the id and the options of the add
            const plain = (storages || []).some(x => x.storage === id);
            const idBad = id !== '' && !cetraIdOk(id);
            const mode = s.snapshot_mode === 'volume-chain' ? 'volume-chain' : 'qcow2';
            const chain = mode === 'volume-chain';
            const pre = CETRA_PREALLOC.find(p => p[0] === s.preallocation) || CETRA_PREALLOC[0];
            const [more, setMore] = useState(false);
            const volume = made ? formatted.uuid : lun && lun.state === 'cetrafs' && typeof lun.uuid === 'string' ? lun.uuid : '';
            useEffect(() => { if ((s.volume || '') !== volume) set(p => ({ ...p, volume })); }, [volume]);
            const canAdd = ack && gate.add && !busy && cawOk && picked.length > 0 && cetraIdOk(id) && !plain && cetraDeviceOk(device)
                && !(chain && CETRA_PREALLOC_NOT_CHAIN.includes(pre[0]));

            const working = busy || instBusy || fm.busy || caw.busy;
            const canNext = ack && !working && (step === 'nodes' ? nodesOk : step === 'lun' ? lunOk : step === 'check' ? cawOk : false);
            // a step reads what it shows as it opens, in the same render: never a moment on an old answer
            const go = (dir) => {
                const to = cetraWizMove(step, dir, empty);
                setStep(to);
                if (to === 'nodes' && gate.view && st) st.read();
                if (to === 'lun' && gate.luns && lunState === 'idle') readLuns();
            };
            const tick = (name, on) => setChosen(c => {
                const base = c || online;
                return on ? [...base.filter(x => x !== name), name] : base.filter(x => x !== name);
            });

            const nodeWords = (name) => {
                const n = snodes[name] && typeof snodes[name] === 'object' ? snodes[name] : null;
                const r = cetraWizNode(n, ship);
                const kern = n && typeof n.kernel === 'string' && n.kernel ? crFill(t('cetraKernelIs'), { kernel: n.kernel }) : '';
                const what = (x) => (x === 'module' ? t('dcCetraWizWhatModule') : x === 'scripts' ? t('dcCetraWizWhatScripts') : x);
                if (r.state === 'ready') return [r.state, t('dcCetraWizNodeReady'), 'success', kern];
                if (r.state === 'install') return [r.state, crFill(t('dcCetraWizNodeMissing'), { what: r.missing.map(what).join(', ') }), 'warning', kern];
                if (r.state === 'kernel') return [r.state, t('dcCetraWizNodeKernel'), 'error', kern];
                if (r.state === 'unread') return [r.state, t('dcCetraWizNodeUnread'), 'warning', n && n.error ? String(n.error) : ''];
                return [r.state, t('dcCetraWizNodeUnknown'), 'warning', kern];
            };

            if (editOf) {
                return (
                    <div className="space-y-4" data-cetra-form="">
                        <CetraBanner ack={ack} busy={busy} onAck={on => set(p => ({ ...p, experimental_ack: on }))} />
                        <div className="p-3 rounded border border-blue-500/40 bg-blue-900/30 text-sm text-blue-200" data-cetra-plugin-edit="">
                            {crFill(t('cetraPluginEdit'), { id: editOf })}{' '}
                            <a href={`${CETRA_GUIDE}#storages-of-the-upstream-plugin`} target="_blank" rel="noopener noreferrer" className="underline text-white">{t('cetraGuide')}</a>
                        </div>
                        <div className="flex justify-end pt-3 border-t border-proxmox-border">
                            <button type="button" onClick={onCancel} data-cetra-wiz-cancel=""
                                className="px-4 py-2 bg-proxmox-dark hover:bg-proxmox-hover rounded-lg text-sm">{t('cancel')}</button>
                        </div>
                    </div>
                );
            }

            const at = CETRA_WIZ_STEPS.indexOf(step);
            const noFormat = pick.source === 'typed' || (!!lun && !empty && !made);
            const sumRow = (k, label, value, mono) => (
                <React.Fragment key={k}>
                    <dt className="text-gray-500">{label}</dt>
                    <dd className={`text-gray-200 break-all${mono ? ' font-mono' : ''}`} data-cetra-sum={k}>{value}</dd>
                </React.Fragment>
            );

            return (
                <div className="space-y-4" data-cetra-form="" data-cetra-wiz={step}>
                    <CetraBanner ack={ack} busy={busy || fm.busy} onAck={on => set(p => ({ ...p, experimental_ack: on }))} />
                    {!gate.add && <p className="text-xs text-yellow-300" data-cetra-needs-add="">{t('cetraNeedsAdd')}</p>}

                    <ol className="flex flex-wrap items-center gap-1 text-xs" data-cetra-wiz-steps="">
                        {CETRA_WIZ_STEPS.map((k, i) => {
                            const skip = k === 'format' && noFormat;
                            const state = k === step ? 'now' : skip ? 'skip' : (i < at || (k === 'format' && made)) ? 'done' : 'todo';
                            const look = state === 'now' ? 'bg-proxmox-orange text-white' : state === 'done' ? 'bg-green-600 text-white' : 'bg-proxmox-dark text-gray-500';
                            return (
                                <li key={k} className={`flex items-center gap-1 ${state === 'now' ? 'text-white font-medium' : state === 'skip' ? 'text-gray-600' : 'text-gray-400'}`}
                                    data-cetra-wiz-stepper={k} data-state={state} aria-current={state === 'now' ? 'step' : undefined}>
                                    <span className={`w-5 h-5 rounded-full flex items-center justify-center text-[11px] ${look}`}>
                                        {state === 'done' ? <Icons.Check className="w-3 h-3" /> : i + 1}
                                    </span>
                                    <span>{t(CETRA_WIZ_LABEL[k])}</span>
                                    {skip && <span className="text-gray-600">({t('dcCetraWizStepSkip')})</span>}
                                    {i < CETRA_WIZ_STEPS.length - 1 && <Icons.ChevronRight className="w-3 h-3 text-gray-600" />}
                                </li>
                            );
                        })}
                    </ol>

                    {step === 'nodes' && (
                        <div className="space-y-3" data-cetra-wiz-step="nodes">
                            <p className="text-sm text-gray-300">{t('dcCetraWizNodesText')}</p>
                            {!gate.view ? (
                                <p className="text-xs text-yellow-300" data-cetra-wiz-needs="view">{t('dcCetraWizNeedsView')}</p>
                            ) : (
                                <div className="flex items-center gap-3 flex-wrap text-xs" data-cetra-wiz-status={stHere ? st.state : 'idle'}>
                                    {stHere && st.state === 'loading' && (
                                        <span className="text-gray-400 flex items-center gap-1.5" role="status"><Icons.RotateCw className="w-3.5 h-3.5 animate-spin" /> {t('cetraReading')}</span>
                                    )}
                                    {stHere && st.state === 'error' && <span className="text-red-400" role="alert" data-cetra-wiz-status-error="">{st.err}</span>}
                                    {statusOk && (
                                        <span className={nodesOk ? 'text-green-400' : 'text-yellow-300'} data-cetra-wiz-ready="">
                                            {crFill(t('dcCetraWizNodesReady'), { n: readyCount, total: picked.length })}
                                        </span>
                                    )}
                                    <button type="button" onClick={() => st.read()} disabled={stHere && st.state === 'loading'} data-cetra-wiz-status-read=""
                                        className="px-2 py-1 rounded bg-proxmox-dark border border-proxmox-border hover:bg-proxmox-hover disabled:opacity-50 flex items-center gap-1.5">
                                        <Icons.RefreshCw className="w-3.5 h-3.5" /> {t('crCetraReadAgain')}
                                    </button>
                                </div>
                            )}
                            <ul className="max-h-64 overflow-auto rounded border border-proxmox-border divide-y divide-proxmox-border" data-cetra-wiz-nodes="">
                                {all.map(n => {
                                    const on = picked.includes(n.name);
                                    const [state, words, tone, detail] = !n.online ? ['offline', t('offline'), 'neutral', '']
                                        : !sdata ? ['unread', t('cetraNotReadable'), 'neutral', ''] : nodeWords(n.name);
                                    return (
                                        <li key={n.name} className="flex items-start gap-2 px-2 py-1.5 text-sm" data-cetra-wiz-node={n.name} data-cetra-wiz-node-state={state}>
                                            <input type="checkbox" className="rounded mt-0.5" checked={on} data-cetra-node-pick={n.name}
                                                disabled={!n.online || working} onChange={e => tick(n.name, e.target.checked)} />
                                            <span className="font-mono w-28 flex-shrink-0 truncate" title={n.name}>{n.name}</span>
                                            <span className={`text-xs ${CETRA_TONE_TW[tone]}`} data-cetra-wiz-node-words="">
                                                {words}{detail && <span className="text-gray-500 ml-1">({detail})</span>}
                                            </span>
                                        </li>
                                    );
                                })}
                            </ul>
                            {!picked.length && <p className="text-xs text-yellow-300" data-cetra-wiz-hint="none">{t('dcCetraWizNodesNone')}</p>}
                            {picked.length > 0 && statusOk && !nodesOk && <p className="text-xs text-yellow-300" data-cetra-wiz-hint="blocked">{t('dcCetraWizNodesBlock')}</p>}
                            <CetraInstallBox clusterId={clusterId} fetcher={fetcher} addToast={addToast} gate={gate} online={online}
                                preset={statusOk ? picked.filter(n => readyOf(n).state === 'install') : []} onBusy={setInstBusy} onDone={() => { if (st) st.read(); }} />
                        </div>
                    )}

                    {step === 'lun' && (
                        <div className="space-y-3" data-cetra-wiz-step="lun">
                            <p className="text-sm text-gray-300">{t('dcCetraWizLunText')}</p>
                            {!gate.luns ? (
                                <p className="text-xs text-yellow-300" data-cetra-wiz-needs="luns">{t('dcCetraWizNeedsAdmin')}</p>
                            ) : (
                                <>
                                    <div className="flex items-center gap-3 flex-wrap text-xs" data-cetra-luns={lunState}>
                                        {lunState === 'loading' && (
                                            <span className="text-gray-400 flex items-center gap-1.5" role="status"><Icons.RotateCw className="w-3.5 h-3.5 animate-spin" /> {t('dcCetraWizLunsReading')}</span>
                                        )}
                                        {(lunState === 'error' || lunState === 'busy') && <span className="text-red-400" role="alert" data-cetra-luns-error="">{luns.err}</span>}
                                        <button type="button" onClick={readLuns} disabled={lunState === 'loading'} data-cetra-luns-read=""
                                            className="px-2 py-1 rounded bg-proxmox-dark border border-proxmox-border hover:bg-proxmox-hover disabled:opacity-50 flex items-center gap-1.5">
                                            <Icons.RefreshCw className="w-3.5 h-3.5" /> {t('crCetraReadAgain')}
                                        </button>
                                    </div>
                                    {unread.length > 0 && (
                                        <p className="text-xs text-yellow-300" data-cetra-luns-unread="">
                                            {crFill(t('dcCetraWizLunsUnread'), { nodes: unread.map(n => {
                                                const e = luns.nodes[n] && luns.nodes[n].error;
                                                return e ? `${n} (${e})` : n;
                                            }).join(', ') })}
                                        </p>
                                    )}
                                    {lunState === 'ok' && luns.cut && <p className="text-xs text-yellow-300" data-cetra-luns-cut="">{t('dcCetraWizLunsCut')}</p>}
                                    {lunState === 'ok' && !listed.length && <p className="text-xs text-gray-400" data-cetra-luns-none="">{t('dcCetraWizLunsNone')}</p>}
                                    {listed.length > 0 && (
                                        <div className="max-h-96 overflow-auto space-y-2" role="radiogroup" aria-label={t('dcCetraWizStepLun')} data-cetra-lun-list="">
                                            {listed.map(l => {
                                                const why = cetraWizLunWhy(l, picked.length);
                                                return <CetraLunRow key={l.wwid} lun={l} why={why} picked={picked} disabled={working}
                                                    on={pick.source === 'list' && pick.wwid === l.wwid && why === ''}
                                                    onPick={x => setPick(p => ({ ...p, source: 'list', wwid: x.wwid }))} />;
                                            })}
                                        </div>
                                    )}
                                </>
                            )}
                            <div className="rounded border border-proxmox-border" data-cetra-typed="">
                                <button type="button" onClick={() => setPick(p => ({ ...p, open: !p.open }))} aria-expanded={pick.open} data-cetra-typed-open=""
                                    className="w-full flex items-center gap-2 p-2 text-sm text-gray-300 hover:bg-proxmox-hover">
                                    {pick.open ? <Icons.ChevronDown className="w-4 h-4" /> : <Icons.ChevronRight className="w-4 h-4" />}
                                    {t('dcCetraWizTypedOpen')}
                                </button>
                                {pick.open && (
                                    <div className="px-2 pb-2 space-y-1">
                                        <p className="text-xs text-gray-400" data-cetra-format="">
                                            {t('dcCetraWizTypedText')}{' '}
                                            <a href={CETRA_GUIDE} target="_blank" rel="noopener noreferrer" className="underline text-gray-300 hover:text-white">{t('cetraFormatLink')}</a>
                                        </p>
                                        <label className="block text-xs text-gray-400" htmlFor="cetra-device">{t('cetraDevice')}</label>
                                        <input id="cetra-device" value={pick.typed} data-cetra-device="" disabled={working} placeholder="/dev/disk/by-id/wwn-0x6001405..."
                                            onChange={e => { const v = e.target.value.trim(); setPick(p => ({ ...p, typed: v, source: 'typed', wwid: '' })); }}
                                            className={`${input} font-mono${pick.typed && !cetraDeviceOk(pick.typed) ? ' border-red-500' : ''}`} />
                                        <p className={`text-xs ${pick.typed && !cetraDeviceOk(pick.typed) ? 'text-red-400' : 'text-gray-500'}`}
                                            data-cetra-device-hint={pick.typed && !cetraDeviceOk(pick.typed) ? 'bad' : ''}>
                                            {pick.typed && !cetraDeviceOk(pick.typed) ? `${t('cetraDeviceBad')} ` : ''}{t('cetraDeviceHint')}
                                        </p>
                                    </div>
                                )}
                            </div>
                            {!lunOk && <p className="text-xs text-gray-500" data-cetra-wiz-hint="pick">{t('dcCetraWizLunPick')}</p>}
                        </div>
                    )}

                    {step === 'check' && (
                        <div className="space-y-3" data-cetra-wiz-step="check">
                            <p className="text-sm text-gray-300">{t('cetraCawHint')}</p>
                            {!gate.settings ? (
                                <p className="text-xs text-yellow-300" data-cetra-wiz-needs="settings">{t('cetraNeedsSettings')}</p>
                            ) : !ack ? (
                                <p className="text-xs text-yellow-300" data-cetra-wiz-needs="ack">{t('cetraAckFirst')}</p>
                            ) : !cawNode ? (
                                <p className="text-xs text-yellow-300" data-cetra-caw-no-node="">{t('dcCetraWizCawNoNode')}</p>
                            ) : (
                                <div className="p-3 rounded border border-proxmox-border text-sm space-y-2" data-cetra-caw="">
                                    <div className="font-medium text-gray-200">{t('cetraCawTitle')}</div>
                                    <div className="text-xs text-gray-500 font-mono break-all" data-cetra-caw-on="">{crFill(t('cetraCawOn'), { device, node: cawNode })}</div>
                                    {caw.busy && (
                                        <p className="text-gray-300 flex items-center gap-2" role="status" data-cetra-caw-busy=""><Icons.RotateCw className="w-4 h-4 animate-spin" /> {t('cetraCawRunning')}</p>
                                    )}
                                    {!caw.busy && caw.key === cawKey && caw.err && <p className="text-xs text-red-400" role="alert" data-cetra-caw-error="">{caw.err}</p>}
                                    {!caw.busy && cawShown && (
                                        <div className="text-xs space-y-1" data-cetra-caw-result={cawRes.caw}>
                                            <div className={`font-medium ${CETRA_TONE_TW[cawShown[1]]}`}>{t(cawShown[0])}</div>
                                            {cawRes.error_code && <div className="text-yellow-300" data-cetra-caw-code={cawRes.error_code}>{cetraCawError(cawRes, t)}</div>}
                                            {cawRes.caw === 'no' && (cawOne
                                                ? <div className="text-gray-300" data-cetra-caw-one="">{crFill(t('dcCetraWizCawOne'), { node: cawNode })}</div>
                                                : <div className="text-yellow-300" data-cetra-caw-stop="">{t('dcCetraWizCawStop')}</div>)}
                                            {cawRes.caw === 'unknown' && <div className="text-gray-300" data-cetra-caw-next="">{t('dcCetraWizCawUnknown')}</div>}
                                            {Array.isArray(cawRes.lines) && cawRes.lines.length > 0 && (
                                                <div>
                                                    <div className="text-gray-500">{t('cetraCawLines')}</div>
                                                    <pre className="mt-1 p-2 bg-black/40 rounded font-mono text-[11px] text-gray-300 whitespace-pre-wrap max-h-40 overflow-auto" data-cetra-caw-lines="">{cawRes.lines.join('\n')}</pre>
                                                </div>
                                            )}
                                        </div>
                                    )}
                                    {!caw.busy && caw.key === cawKey && !cawOk && (
                                        <button type="button" onClick={runCaw} data-cetra-caw-go=""
                                            className="px-3 py-1.5 text-sm rounded bg-blue-600 hover:bg-blue-700 flex items-center gap-2">
                                            <Icons.Search className="w-4 h-4" /> {t('cetraCawGo')}
                                        </button>
                                    )}
                                </div>
                            )}
                        </div>
                    )}

                    {step === 'format' && lun && (
                        <div className="space-y-3" data-cetra-wiz-step="format">
                            <p className="text-sm text-gray-300">{t('dcCetraWizFmtText')}</p>
                            <div className="p-3 rounded border border-red-500/50 bg-red-900/30 text-sm space-y-3" data-cetra-fmt="">
                                <div className="flex items-start gap-2 font-semibold text-red-300" data-cetra-fmt-lost="">
                                    <Icons.AlertTriangle className="w-4 h-4 flex-shrink-0 mt-0.5" /> <span>{t('dcCetraWizFmtLost')}</span>
                                </div>
                                <dl className="text-xs" style={CETRA_PAIRS}>
                                    <dt className="text-gray-400">{t('dcCetraWizWwid')}</dt><dd className="font-mono text-white break-all" data-cetra-fmt-show="wwid">{lun.wwid}</dd>
                                    <dt className="text-gray-400">{t('size')}</dt><dd className="text-white" data-cetra-fmt-show="size">{Number.isFinite(lun.size) ? crBytes(lun.size) : '-'}</dd>
                                    <dt className="text-gray-400">{t('path')}</dt><dd className="font-mono text-white break-all" data-cetra-fmt-show="path">{lun.path}</dd>
                                    <dt className="text-gray-400">{t('dcCetraWizWriters')}</dt>
                                    <dd className="text-white" data-cetra-fmt-show="writers">{Number.isInteger(lun.max_writers) ? crFill(t('dcCetraWizLunWriters'), { n: lun.max_writers }) : '-'}</dd>
                                </dl>
                                <div>
                                    <label className="block text-xs text-gray-300 mb-1" htmlFor="cetra-fmt-label">{t('dcCetraWizFmtLabel')}</label>
                                    <input id="cetra-fmt-label" value={fm.label} disabled={fm.busy} data-cetra-fmt-label="" autoComplete="off" spellCheck={false}
                                        onChange={e => setFm({ label: e.target.value })} className={`${input} font-mono${labelBad ? ' border-red-500' : ''}`} />
                                    <p className={`text-xs mt-1 ${labelBad ? 'text-red-400' : 'text-gray-500'}`} data-cetra-fmt-label-hint={labelBad ? 'bad' : ''}>{t('dcCetraWizFmtLabelHint')}</p>
                                </div>
                                <div>
                                    <label className="block text-xs text-gray-300 mb-1" htmlFor="cetra-fmt-wwid">{crFill(t('dcCetraWizFmtType'), { wwid: lun.wwid })}</label>
                                    <input id="cetra-fmt-wwid" value={fm.typed} disabled={fm.busy} data-cetra-fmt-wwid="" autoComplete="off" spellCheck={false}
                                        onChange={e => setFm({ typed: e.target.value })} className={`${input} font-mono`} />
                                </div>
                                <label className="flex items-start gap-2 text-xs text-white">
                                    <input type="checkbox" className="mt-0.5 rounded" checked={fm.ack} disabled={fm.busy} data-cetra-fmt-ack=""
                                        onChange={e => setFm({ ack: e.target.checked })} />
                                    <span>{t('cetraAck')}</span>
                                </label>
                                {!(fm.fail && fm.fail.reread) && (
                                    <button type="button" onClick={runFormat} disabled={!fmtGo} data-cetra-fmt-go=""
                                        className="px-3 py-1.5 text-sm rounded bg-red-600 hover:bg-red-700 text-white disabled:opacity-50 flex items-center gap-2">
                                        {fm.busy ? <Icons.RotateCw className="w-4 h-4 animate-spin" /> : <Icons.HardDrive className="w-4 h-4" />}
                                        {t('dcCetraWizFmtGo')}
                                    </button>
                                )}
                                {fm.busy && <p className="text-xs text-gray-300" role="status" data-cetra-fmt-busy="">{t('dcCetraWizFmtRunning')}</p>}
                            </div>
                            {fm.fail && !fm.busy && (
                                <div className={`p-3 rounded border text-sm ${fm.fail.tone === 'warning' ? 'border-yellow-500/50 bg-yellow-900/20 text-yellow-200' : 'border-red-500/50 bg-red-900/30 text-red-200'}`}
                                    role="alert" data-cetra-fmt-outcome={fm.fail.code || 'none'} data-cetra-fmt-step={fm.fail.step || undefined}>
                                    <div className="flex items-start gap-2 font-medium">
                                        <Icons.AlertTriangle className="w-4 h-4 flex-shrink-0 mt-0.5" />
                                        <span data-cetra-fmt-head="">{fm.fail.head}</span>
                                    </div>
                                    {fm.fail.lines.length > 0 && (
                                        <ul className="mt-1 space-y-1 text-xs">
                                            {fm.fail.lines.map((l, i) => (
                                                <li key={i} data-cetra-fmt-line={l.code}>{l.node && <span className="font-mono font-medium">{l.node}:</span>}{l.node ? ' ' : ''}{l.text}</li>
                                            ))}
                                        </ul>
                                    )}
                                    {fm.fail.log.length > 0 && (
                                        <div className="mt-2 text-xs">
                                            <div className="text-gray-400">{t('dcCetraWizFmtLog')}</div>
                                            <pre className="mt-0.5 p-1.5 bg-black/30 rounded text-[11px] text-gray-300 whitespace-pre-wrap break-all max-h-40 overflow-auto" data-cetra-fmt-log="">{fm.fail.log.join('\n')}</pre>
                                        </div>
                                    )}
                                    {fm.fail.reread && (
                                        <button type="button" onClick={reread} data-cetra-fmt-reread=""
                                            className="mt-2 px-3 py-1.5 text-sm rounded bg-proxmox-dark border border-proxmox-border hover:bg-proxmox-hover flex items-center gap-2">
                                            <Icons.RefreshCw className="w-4 h-4" /> {t('dcCetraWizReread')}
                                        </button>
                                    )}
                                </div>
                            )}
                        </div>
                    )}

                    {step === 'add' && (
                        <div className="space-y-3" data-cetra-wiz-step="add">
                            <p className="text-sm text-gray-300">{t('dcCetraWizAddText')}</p>
                            {made && (
                                <p className="text-xs text-green-400" data-cetra-fmt-done="">{crFill(t('dcCetraWizFmtDone'), { node: formatted.node || '-', uuid: formatted.uuid || '-' })}</p>
                            )}
                            {/* what the format saw on the nodes that the add will refuse */}
                            {made && formatted.warnings.map((w, i) => <p key={i} className="text-xs text-yellow-300" data-cetra-fmt-warning="">{w}</p>)}
                            <div>
                                <label className="block text-sm text-gray-400 mb-1" htmlFor="cetra-id">{t('dcCetraWizId')} *</label>
                                <input id="cetra-id" value={id} placeholder="storage-name" data-cetra-id="" disabled={busy} autoComplete="off" spellCheck={false}
                                    onChange={e => set(p => ({ ...p, storage: e.target.value }))} className={`${input}${idBad || plain ? ' border-red-500' : ''}`} />
                                <p className={`text-xs mt-1 ${idBad || plain ? 'text-red-400' : 'text-gray-400'}`} data-cetra-id-hint={idBad ? 'bad' : plain ? 'taken' : ''}>
                                    {idBad ? t('cetraIdBad') : plain ? t('cetraIdTaken') : crFill(t('cetraMountAt'), { id: id || '<id>' })}
                                </p>
                            </div>
                            <div className="p-3 rounded border border-proxmox-border" data-cetra-summary="">
                                <div className="text-xs font-medium text-gray-400 mb-1">{t('summary')}</div>
                                <dl className="text-xs" style={CETRA_PAIRS}>
                                    {sumRow('nodes', t('nodes'), picked.join(', '), true)}
                                    {sumRow('lun', t('dcCetraWizStepLun'), lun
                                        ? `${[lun.vendor, lun.model].filter(x => typeof x === 'string' && x).join(' ') || '-'}, ${Number.isFinite(lun.size) ? crBytes(lun.size) : '-'}, ${lun.wwid}`
                                        : t('dcCetraWizSumTyped'))}
                                    {sumRow('path', t('path'), device || '-', true)}
                                    {sumRow('volume', t('dcCetraWizSumVolume'), volume || '-', true)}
                                    {sumRow('caw', t('dcCetraWizSumCaw'), cawYes ? crFill(t('dcCetraWizSumCawYes'), { node: cawNode })
                                        : cawOne ? crFill(t('dcCetraWizSumCawOne'), { node: cawNode }) : '-')}
                                    {sumRow('snapshot', t('cetraSnapshots'), t(CETRA_SNAPSHOT.find(x => x[0] === mode)[1]))}
                                    {sumRow('prealloc', t('cetraPrealloc'), t(pre[1]))}
                                </dl>
                            </div>
                            <div className="rounded border border-proxmox-border">
                                <button type="button" onClick={() => setMore(o => !o)} aria-expanded={more} data-cetra-more=""
                                    className="w-full flex items-center gap-2 p-2 text-sm text-gray-300 hover:bg-proxmox-hover">
                                    {more ? <Icons.ChevronDown className="w-4 h-4" /> : <Icons.ChevronRight className="w-4 h-4" />} {t('options')}
                                </button>
                                {more && (
                                    <div className="grid grid-cols-2 gap-4 px-2 pb-2">
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('cetraSnapshots')}</label>
                                            <select value={mode} className={input} data-cetra-snapshot="" disabled={busy}
                                                onChange={e => {
                                                    const v = e.target.value;
                                                    // a preallocation the chain refuses goes back to the default
                                                    set(p => ({ ...p, snapshot_mode: v,
                                                                preallocation: v === 'volume-chain' && CETRA_PREALLOC_NOT_CHAIN.includes(p.preallocation) ? 'metadata' : p.preallocation }));
                                                }}>
                                                {CETRA_SNAPSHOT.map(([k, label]) => <option key={k} value={k}>{t(label)}</option>)}
                                            </select>
                                            <p className="text-xs text-gray-500 mt-1" data-cetra-snapshot-hint={mode}>{t(CETRA_SNAPSHOT.find(x => x[0] === mode)[2])}</p>
                                        </div>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('cetraPrealloc')}</label>
                                            <select value={pre[0]} className={`${input} font-mono`} data-cetra-prealloc="" disabled={busy}
                                                onChange={e => set(p => ({ ...p, preallocation: e.target.value }))}>
                                                {CETRA_PREALLOC.map(([k, label]) => (
                                                    <option key={k} value={k} disabled={chain && CETRA_PREALLOC_NOT_CHAIN.includes(k)}>{t(label)}</option>
                                                ))}
                                            </select>
                                            <p className="text-xs text-gray-500 mt-1" data-cetra-prealloc-hint={pre[0]}>
                                                {t(pre[2])}{chain && <span className="block mt-0.5" data-cetra-prealloc-chain="">{t('cetraPreChainNo')}</span>}
                                            </p>
                                        </div>
                                    </div>
                                )}
                            </div>
                            <p className="text-xs text-gray-500">{t('cetraAddTakes')}</p>
                            {busy && (
                                <p className="text-sm text-gray-300 flex items-center gap-2" role="status" data-cetra-adding="">
                                    <Icons.RotateCw className="w-4 h-4 animate-spin" /> {t('cetraAddingLong')}
                                </p>
                            )}
                            {fail && !busy && <CetraOutcomeBox out={fail} />}
                        </div>
                    )}

                    {/* sticks to the bottom of the dialog: Next stays in sight below a long list */}
                    <div className="sticky bottom-0 z-10 py-3 flex items-center gap-3 border-t border-proxmox-border bg-proxmox-card" data-cetra-wiz-nav="">
                        <button type="button" onClick={() => go(-1)} disabled={step === 'nodes' || working} data-cetra-wiz-back=""
                            className="px-4 py-2 bg-proxmox-dark hover:bg-proxmox-hover rounded-lg text-sm flex items-center gap-1.5 disabled:opacity-50 disabled:cursor-not-allowed">
                            <Icons.ChevronLeft className="w-4 h-4" /> {t('back')}
                        </button>
                        <span className="flex-1" />
                        <button type="button" onClick={onCancel} data-cetra-wiz-cancel=""
                            className="px-4 py-2 bg-proxmox-dark hover:bg-proxmox-hover rounded-lg text-sm">{t('cancel')}</button>
                        {step === 'add' ? (
                            <button type="button" onClick={onAdd} disabled={!canAdd} data-cetra-wiz-add=""
                                className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 disabled:opacity-50 disabled:cursor-not-allowed rounded-lg text-sm text-white">
                                {t(busy ? 'cetraAddingShort' : 'add')}
                            </button>
                        ) : step !== 'format' && (
                            <button type="button" onClick={() => { if (canNext) go(1); }} disabled={!canNext} data-cetra-wiz-next=""
                                className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 disabled:opacity-50 disabled:cursor-not-allowed rounded-lg text-sm text-white flex items-center gap-1.5">
                                {t('dcCetraWizNext')} <Icons.ChevronRight className="w-4 h-4" />
                            </button>
                        )}
                    </div>
                </div>
            );
        }

        // incus: the cluster when it is an Incus one, for the sections of its pools and networks (#542)
        // Datacenter Tab Component
        function DatacenterTab({ clusterId, addToast, initialSection, onSectionShown, crDc, summaryOnly, incus }) {
            const { t } = useTranslation();
            const { getAuthHeaders, user, haReadOnly } = useAuth();
            const { isCorporate, isCorpRedesigned } = useLayout();
            const [activeSection, setActiveSection] = useState(initialSection || 'summary');
            // LW Dec 2026 - OCFS2 has its own entry in Corporate Redesigned, for whoever may see storage
            const ocView = isCorpRedesigned && crOcGate(user, haReadOnly, null).view;
            useEffect(() => { if (activeSection === 'ocfs2' && !ocView) setActiveSection('storage'); }, [ocView, activeSection]);
            // LW Oct 2026 - opened from an overview on one section (the Ceph one): that once,
            // the next visit starts where the user left it
            useEffect(() => {
                if (!initialSection) return;
                setActiveSection(initialSection);
                if (onSectionShown) onSectionShown();
            }, [initialSection]);
            const [loading, setLoading] = useState(true);
            const [dcStatus, setDcStatus] = useState(null);
            const [dcStatusError, setDcStatusError] = useState(null);
            const [clusterNodes, setClusterNodes] = useState([]);
            const [joinInfo, setJoinInfo] = useState(null);
            const [showJoinInfo, setShowJoinInfo] = useState(false);
            const [dcOptions, setDcOptions] = useState({});
            const [showEditOptions, setShowEditOptions] = useState(false);
            const [editingOptions, setEditingOptions] = useState({});
            const [storage, setStorage] = useState([]);
            // LW Nov 2026 - the storages that are a datastore of an OCFS2 domain PegaProx manages,
            // per cluster: their remove (OCFS2 panel) unmounts them on every node first, so the
            // list has no plain Delete for them
            const [ocfs2Stores, setOcfs2Stores] = useState({ cid: null, ids: [] });
            const ocfs2Managed = (sid) => ocfs2Stores.cid === clusterId && ocfs2Stores.ids.includes(sid);
            // a storage may be one while the status of the cluster shown was never read, or every
            // read of it failed. Such a datastore is a directory storage, so only those wait for a
            // read; one the list does not have waits as well
            const ocfs2Unread = (sid) => {
                if (ocfs2Stores.cid === clusterId) return false;
                const s = storage.find(x => x.storage === sid);
                return !s || s.type === 'dir';
            };
            // an answer older than the one shown never lands: it would put back the ids from before
            // a job ended, or those of the cluster shown before. A newer read that fails takes
            // nothing away from an older one that answered
            const ocfs2Seq = useRef(0);
            const ocfs2Shown = useRef(0);
            // LW Dec 2026 - a cetrafs datastore of PegaProx goes with its mounts and confs, never as a
            // bare storage: (sid) => true when the cetrafs part took the delete over (set below)
            const cetraDeleteGuard = useRef(null);
            const [showAddStorage, setShowAddStorage] = useState(false);
            const [subscriptions, setSubscriptions] = useState([]);
            const [subscriptionsLoading, setSubscriptionsLoading] = useState(false);
            const [subscriptionsExporting, setSubscriptionsExporting] = useState(false);
            const [subscriptionKeys, setSubscriptionKeys] = useState({});
            const [subscriptionBusy, setSubscriptionBusy] = useState({});
            
            // Multipath Easy Setup - NS Feb 2026
            const [multipathStatus, setMultipathStatus] = useState(null);
            // the last refresh did not answer: what is shown is the read before it
            const [multipathFailed, setMultipathFailed] = useState(false);
            const [multipathLoading, setMultipathLoading] = useState(false);
            const [showMultipathSetup, setShowMultipathSetup] = useState(false);
            // LW Nov 2026 - allow_package_install is asked every time the dialog opens, never remembered
            const [multipathSetupData, setMultipathSetupData] = useState({ vendor: 'default', policy: 'service-time', skipExistingConfig: false, allow_package_install: false });
            const [multipathSetupResult, setMultipathSetupResult] = useState(null);
            const [multipathSelectedNodes, setMultipathSelectedNodes] = useState(null);  // null = all nodes
            
            // Reset multipath state when cluster changes
            useEffect(() => {
                setMultipathStatus(null);
                setMultipathSetupResult(null);
                setMultipathSelectedNodes(null);
                setShowMultipathSetup(false);
                setMultipathSetupData(d => ({ ...d, allow_package_install: false }));
            }, [clusterId]);
            const [newStorage, setNewStorage] = useState({ type: 'dir', storage: '', path: '', content: 'images,rootdir' });
            // LW: StarWind SAN plugin (starlvm) one-click install state
            const [swInstalling, setSwInstalling] = useState(false);
            const [swInstallResult, setSwInstallResult] = useState(null);  // {installed,total,results,success}
            const [backupJobs, setBackupJobs] = useState([]);
            const [replicationJobs, setReplicationJobs] = useState([]);
            const [snapshotReplJobs, setSnapshotReplJobs] = useState([]);  // snapshot-based repl
            // NS: Mar 2026 - replication CRUD (Issue #103)
            const [showAddReplication, setShowAddReplication] = useState(false);
            const [replVms, setReplVms] = useState([]);  // available VMs for replication
            const [replType, setReplType] = useState('snapshot');  // 'zfs' or 'snapshot'
            const [newReplication, setNewReplication] = useState({ vmid: '', target: '', schedule: '*/15', rate: '', comment: '', target_storage: '', target_vmid: '', mode: 'full' });
            const [replLoading, setReplLoading] = useState(false);
            const [firewallOptions, setFirewallOptions] = useState({});
            const [firewallRules, setFirewallRules] = useState([]);
            const [showAddRuleModal, setShowAddRuleModal] = useState(false);
            const [newRule, setNewRule] = useState({ type: 'in', action: 'ACCEPT', enable: 1 });
            
            // MK: HA State Variables
            const [haManagerStatus, setHaManagerStatus] = useState([]);
            const [haResources, setHaResources] = useState([]);
            const [haGroups, setHaGroups] = useState([]);
            const [availableVmsForHa, setAvailableVmsForHa] = useState([]);
            const [showAddHaResource, setShowAddHaResource] = useState(false);
            const [showAddHaGroup, setShowAddHaGroup] = useState(false);
            const [showEditHaResource, setShowEditHaResource] = useState(null);
            const [showEditHaGroup, setShowEditHaGroup] = useState(null);
            const [newHaResource, setNewHaResource] = useState({ sid: '', state: 'started', group: '', max_restart: 1, max_relocate: 1, comment: '', auto_rebalance: null });
            const [newHaGroup, setNewHaGroup] = useState({ group: '', nodes: '', restricted: 0, nofailback: 0 });
            
            const [metricServers, setMetricServers] = useState([]);
            const [showAddBackupJob, setShowAddBackupJob] = useState(false);
            const [editBackupJob, setEditBackupJob] = useState(null);
            const [backupJobRuns, setBackupJobRuns] = useState(null);  // the job whose runs are shown
            const [newBackupJob, setNewBackupJob] = useState({
                enabled: 1,
                schedule: 'daily',
                storage: '',
                mode: 'snapshot',
                compress: 'zstd',
                vmid: '',
                node: '',
                mailnotification: 'always',
                mailto: ''
            });
            const [cpuInfo, setCpuInfo] = useState([]);
            const [recommendedCpu, setRecommendedCpu] = useState(null);
            const authHeaders = getAuthHeaders();
            
            // Node Management state
            const [showNodeJoinWizard, setShowNodeJoinWizard] = useState(false);
            const [showRemoveNodeModal, setShowRemoveNodeModal] = useState(false);
            const [nodeToRemove, setNodeToRemove] = useState(null);
            const [showMoveNodeModal, setShowMoveNodeModal] = useState(false);
            const [nodeToMove, setNodeToMove] = useState(null);
            
            // LW: SDN State - Feb 2026, GitHub Issue #38
            const [sdnData, setSdnData] = useState({ available: false, zones: [], vnets: [], subnets: [], controllers: [], ipams: [], dns: [], pending: false, debug: {} });
            // LW May 2026 — PVE 9.2 SDN extras. Three new object families (fabrics,
            // route-maps, prefix-lists) sit under the same /cluster/sdn path. Lazy-load
            // when the user opens the SDN tab; pre-9.2 clusters return empty arrays
            // (backend translates the 404 → []).
            const [sdn92Fabrics, setSdn92Fabrics] = useState([]);
            const [sdn92RouteMaps, setSdn92RouteMaps] = useState([]);
            const [sdn92PrefixLists, setSdn92PrefixLists] = useState([]);
            const [sdn92Loaded, setSdn92Loaded] = useState(false);
            const [sdn92AddType, setSdn92AddType] = useState(null);  // null | 'fabric' | 'routemap' | 'prefixlist'
            const [sdn92Form, setSdn92Form] = useState({ name: '', protocol: 'openfabric', comment: '' });
            const [sdnLoading, setSdnLoading] = useState(false);
            const [showAddZone, setShowAddZone] = useState(false);
            const [showAddVnet, setShowAddVnet] = useState(false);
            const [showAddSubnet, setShowAddSubnet] = useState(null); // vnet name when adding subnet
            const [showAddController, setShowAddController] = useState(false);
            const [showAddIpam, setShowAddIpam] = useState(false);
            const [showAddDns, setShowAddDns] = useState(false);
            const [showEditZone, setShowEditZone] = useState(null);
            const [newZone, setNewZone] = useState({ zone: '', type: 'simple', bridge: '', mtu: '', nodes: '', ipam: '', dns: '', dnszone: '', reversedns: '' });
            const [newVnet, setNewVnet] = useState({ vnet: '', zone: '', tag: '', alias: '' });
            const [newSubnet, setNewSubnet] = useState({ subnet: '', gateway: '', snat: 0, dhcp: 'none', 'dhcp-range': '' });
            const [newController, setNewController] = useState({ controller: '', type: 'evpn', asn: '', peers: '', 'bgp-multipath-as-path-relax': 0, ebgp: 0, 'ebgp-multihop': 0 });
            const [newIpam, setNewIpam] = useState({ ipam: '', type: 'pve', url: '', token: '', section: '' });
            const [newDns, setNewDns] = useState({ dns: '', type: 'powerdns', url: '', key: '', reversemaskv6: 64, ttl: 3600 });

            // Ceph state
            const [cephData, setCephData] = useState(null);
            const [cephLoading, setCephLoading] = useState(false);
            const [cephNode, setCephNode] = useState('');
            const [showCreatePool, setShowCreatePool] = useState(false);
            const [newPool, setNewPool] = useState({ name: '', size: 3, min_size: 2, pg_num: 128 });
            const [showCreateMon, setShowCreateMon] = useState(false);
            const [showCreateMds, setShowCreateMds] = useState(false);
            const [cephSubTab, setCephSubTab] = useState('status');
            // NS 2026-07-17: Ceph create-UI (OSD deploy / Manager add-remove / CephFS create)
            const [showCreateOsd, setShowCreateOsd] = useState(false);
            const [osdForm, setOsdForm] = useState({ node: '', dev: '' });
            const [nodeDisks, setNodeDisks] = useState([]);
            const [disksLoading, setDisksLoading] = useState(false);
            const [showCreateMgr, setShowCreateMgr] = useState(false);
            const [showCreateFs, setShowCreateFs] = useState(false);
            const [newFs, setNewFs] = useState({ name: '', pg_num: 128, add_storage: true });
            // Load a node's block devices for the OSD disk-picker (PVE disks/list).
            const loadNodeDisks = async (node) => {
                if (!node) { setNodeDisks([]); return; }
                setDisksLoading(true);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/disks`);
                    const data = res?.ok ? await res.json().catch(() => []) : [];
                    setNodeDisks(Array.isArray(data) ? data : (data?.disks || []));
                } catch (e) {
                    setNodeDisks([]);
                } finally {
                    setDisksLoading(false);
                }
            };

            // MK: RBD Mirroring state
            const [mirrorData, setMirrorData] = useState(null);
            const [mirrorLoading, setMirrorLoading] = useState(false);
            const [mirrorPoolDetail, setMirrorPoolDetail] = useState(null); // pool name when viewing images
            const [mirrorImages, setMirrorImages] = useState([]);
            const [showMirrorModal, setShowMirrorModal] = useState(null); // 'enable' | 'peer' | 'schedule' | 'promote'
            const [mirrorForm, setMirrorForm] = useState({ mode: 'image', client: 'client.admin', site_name: '', mon_host: '', interval: '1h', image: '', force: false });

            /*
             * MK: CPU generation detection for recommended CPU type
             * Maps physical CPU model to x86-64 microarchitecture level
             * Used to suggest optimal QEMU cpu type in VM settings
             * 
             * Levels: v1 (baseline), v2-AES (most compatible), v3 (AVX2), v4 (AVX-512)
             * ChatGPT helped compile this list, I double-checked against Intel ARK
             */
            const detectCpuGeneration = (cpuModel) => {
                if (!cpuModel) return { level: 'v2-AES', generation: 'Unknown' };
                const model = cpuModel.toLowerCase();
                
                // Intel Xeon generations (server CPUs)
                if (model.includes('xeon')) {
                    // Xeon Scalable (Sapphire Rapids, Emerald Rapids)
                    if (model.includes('sapphire') || model.includes('emerald') || model.match(/[w\d]-[34]\d{3}/))
                        return { level: 'v4', generation: 'Intel Xeon Scalable 4th/5th Gen' };
                    // Xeon Scalable (Ice Lake, Cascade Lake)
                    if (model.includes('ice') || model.includes('cascade') || model.includes('platinum') || model.includes('gold') || model.includes('silver') || model.includes('bronze'))
                        return { level: 'v3', generation: 'Intel Xeon Scalable' };
                    // Xeon E5/E7 v4 (Broadwell)
                    if (model.includes('v4'))
                        return { level: 'v3', generation: 'Intel Xeon E5/E7 v4 (Broadwell)' };
                    // Xeon E5/E7 v3 (Haswell)
                    if (model.includes('v3'))
                        return { level: 'v3', generation: 'Intel Xeon E5/E7 v3 (Haswell)' };
                    // Xeon E5/E7 v2 (Ivy Bridge)
                    if (model.includes('v2'))
                        return { level: 'v2-AES', generation: 'Intel Xeon E5/E7 v2 (Ivy Bridge)' };
                    // Xeon E5/E7 v1 (Sandy Bridge)
                    if (model.includes('e5-') || model.includes('e7-'))
                        return { level: 'v2-AES', generation: 'Intel Xeon E5/E7 (Sandy Bridge)' };
                    // Older Xeons
                    return { level: 'v2-AES', generation: 'Intel Xeon (Legacy)' };
                }
                
                // Intel Core generations (desktop/laptop CPUs)
                if (model.includes('core')) {
                    if (model.includes('13th') || model.includes('14th') || model.includes('i9-13') || model.includes('i9-14') || model.includes('i7-13') || model.includes('i7-14'))
                        return { level: 'v4', generation: 'Intel Core 13th/14th Gen' };
                    if (model.includes('11th') || model.includes('12th') || model.includes('i9-12') || model.includes('i7-12') || model.includes('i9-11') || model.includes('i7-11'))
                        return { level: 'v3', generation: 'Intel Core 11th/12th Gen' };
                    if (model.includes('10th') || model.includes('i9-10') || model.includes('i7-10') || model.includes('i5-10'))
                        return { level: 'v3', generation: 'Intel Core 10th Gen' };
                    if (model.includes('8th') || model.includes('9th') || model.includes('i7-8') || model.includes('i7-9') || model.includes('i5-8') || model.includes('i5-9'))
                        return { level: 'v3', generation: 'Intel Core 8th/9th Gen' };
                    if (model.includes('6th') || model.includes('7th') || model.includes('i7-6') || model.includes('i7-7') || model.includes('i5-6') || model.includes('i5-7'))
                        return { level: 'v3', generation: 'Intel Core 6th/7th Gen (Skylake/Kaby Lake)' };
                    if (model.includes('4th') || model.includes('5th') || model.includes('i7-4') || model.includes('i7-5') || model.includes('i5-4') || model.includes('i5-5'))
                        return { level: 'v3', generation: 'Intel Core 4th/5th Gen (Haswell/Broadwell)' };
                    if (model.includes('3rd') || model.includes('2nd') || model.includes('i7-3') || model.includes('i7-2') || model.includes('i5-3') || model.includes('i5-2'))
                        return { level: 'v2-AES', generation: 'Intel Core 2nd/3rd Gen (Sandy/Ivy Bridge)' };
                    return { level: 'v2-AES', generation: 'Intel Core (Legacy)' };
                }
                
                // AMD EPYC generations (server CPUs)
                if (model.includes('epyc')) {
                    // EPYC 9xx4 series (Genoa, Zen 4)
                    if (model.match(/9\d{3}/) || model.includes('genoa'))
                        return { level: 'v4', generation: 'AMD EPYC Genoa (Zen 4)' };
                    // EPYC 7xx3 series (Milan, Zen 3)
                    if (model.match(/7\d{2}3/) || model.match(/77\d{2}/) || model.includes('milan'))
                        return { level: 'v3', generation: 'AMD EPYC Milan (Zen 3)' };
                    // EPYC 7xx2 series (Rome, Zen 2)
                    if (model.match(/7\d{2}2/) || model.includes('rome'))
                        return { level: 'v3', generation: 'AMD EPYC Rome (Zen 2)' };
                    // EPYC 7xx1 series (Naples, Zen 1)
                    if (model.match(/7\d{2}1/) || model.includes('naples'))
                        return { level: 'v2-AES', generation: 'AMD EPYC Naples (Zen 1)' };
                    return { level: 'v2-AES', generation: 'AMD EPYC' };
                }
                
                // AMD Ryzen/Threadripper generations
                if (model.includes('ryzen') || model.includes('threadripper')) {
                    if (model.includes('7000') || model.includes('9000') || model.match(/\d{1}-7\d{3}/) || model.match(/\d{1}-9\d{3}/))
                        return { level: 'v4', generation: 'AMD Ryzen 7000/9000 (Zen 4)' };
                    if (model.includes('5000') || model.includes('6000') || model.match(/\d{1}-5\d{3}/) || model.match(/\d{1}-6\d{3}/))
                        return { level: 'v3', generation: 'AMD Ryzen 5000/6000 (Zen 3)' };
                    if (model.includes('3000') || model.includes('4000') || model.match(/\d{1}-3\d{3}/) || model.match(/\d{1}-4\d{3}/))
                        return { level: 'v3', generation: 'AMD Ryzen 3000/4000 (Zen 2)' };
                    if (model.includes('1000') || model.includes('2000') || model.match(/\d{1}-1\d{3}/) || model.match(/\d{1}-2\d{3}/))
                        return { level: 'v2-AES', generation: 'AMD Ryzen 1000/2000 (Zen/Zen+)' };
                    return { level: 'v2-AES', generation: 'AMD Ryzen' };
                }
                
                // fallback for other/unknown CPUs
                if (model.includes('amd'))
                    return { level: 'v2-AES', generation: 'AMD (Unknown)' };
                if (model.includes('intel'))
                    return { level: 'v2-AES', generation: 'Intel (Unknown)' };
                
                return { level: 'v2-AES', generation: 'Unknown CPU' };
            };
            
            // Determine recommended CPU level based on all nodes
            const calculateRecommendedCpu = (cpuInfoList) => {
                if (!cpuInfoList || cpuInfoList.length === 0) return 'x86-64-v2-AES';
                
                const levels = cpuInfoList.map(c => c.detectedLevel);
                const levelOrder = ['v2-AES', 'v3', 'v4'];
                
                // Find the lowest common denominator
                let lowestIndex = levelOrder.length - 1;
                for (const level of levels) {
                    const idx = levelOrder.indexOf(level);
                    if (idx < lowestIndex && idx >= 0) lowestIndex = idx;
                }
                
                return `x86-64-${levelOrder[lowestIndex]}`;
            };
            
            // NS: authFetch wrapper with proper error handling
            // Returns null on network failure so callers need to check
            const authFetch = async function(url, options) {
                options = options || {};
                try {
                    const response = await fetch(url, {
                        ...options,
                        credentials: 'include',  // NS: Security - use cookies for auth
                        headers: Object.assign({}, options.headers, getAuthHeaders())
                    });
                    return response;
                } catch (err) {
                    console.error('Auth fetch error:', err);
                    return null;
                }
            };

            // LW Dec 2026 - cetrafs: the status lives here so Storage of either layout shows the same read
            const cetra = useCetrafsStatus(clusterId, authFetch, t);
            const cetraMay = cetraGate(user, haReadOnly);
            // LW Dec 2026 - the datastore rows of PegaProx (GET .../cetrafs/datastores, no node login), read
            // in either layout. The CetraFS entry of Corporate Redesigned (cr_cetrafs.js) is there while the
            // cluster has a row or a storage of the plugin type; Storage stands in for it otherwise
            // (not of a cluster with the summary alone, which has no cetrafs: Incus, #542)
            const cetraMenu = useCrCetraMenu(clusterId, authFetch, cetraMay.view && !summaryOnly);
            const cetraView = isCorpRedesigned && cetraMenu.shown;
            // a datastore of PegaProx is a directory storage: known by its row (Proxmox VE lists it on
            // /mnt/pve/<id>) or by the last status read, so its row never offers the generic edit and delete
            const cetraIds = [...new Set([...cetraDatastoreIds(cetra, clusterId),
                ...cetraMenu.datastores.filter(d => d.listed === true).map(d => d.storage)])];
            const cetraManaged = (sid) => cetraIds.includes(sid);
            const cetraShown = cetraMay.view && (cetra.asked || (Array.isArray(storage) && storage.some(s => s.type === 'cetrafs'
                || cetraManaged(s.storage) || (cetraMountShaped(s) && !ocfs2Managed(s.storage)))));
            useEffect(() => { if (activeSection === 'cetrafs' && cetraMenu.known && !cetraView) setActiveSection('storage'); },
                [cetraView, cetraMenu.known, activeSection]);
            const cetraRm = useCetraRemove(clusterId, authFetch, t, addToast, () => { refreshStorage(); cetra.read(); });
            const cetraScripts = useCetraScripts(clusterId, authFetch, t, addToast, () => cetra.read());
            // a known datastore goes with its mounts in either layout, never through the generic delete
            // LW Dec 2026 - the trash of a Modern row lands here: removed as the redesign does it, with
            // the same permissions, or the account hears which ones it lacks
            cetraDeleteGuard.current = (sid) => {
                if (!cetraManaged(sid)) return false;
                if (cetraMay.remove) cetraRm.open(sid);
                else addToast(t('cetraNeedsRemove'), 'warning');
                return true;
            };
            // the add of a datastore: { busy, fail } in the Add Storage dialog. It can take minutes,
            // and an answer that did not come is never sent again on its own
            const [cetraAdd, setCetraAdd] = useState({ busy: false, fail: null });
            const cetraAddSeq = useRef(0);
            useEffect(() => { cetraAddSeq.current++; setCetraAdd({ busy: false, fail: null }); }, [clusterId]);
            // LW Dec 2026 - CetraFS picked again: the wizard starts over at its first step
            const [cetraWizSeq, setCetraWizSeq] = useState(0);
            // the Cancel of Add Storage, in its footer or in the bar of the cetrafs wizard
            const closeAddStorage = () => {
                setShowAddStorage(false);
                setNewStorage({ type: 'dir', storage: '', path: '', content: 'images,rootdir', enabled: true });
                setCetraAdd(a => (a.busy ? a : { busy: false, fail: null }));
            };

            // LW: one-click install of the StarWind x Proxmox SAN plugin on every node
            // (backend picks PVE 8 vs 9, signed apt repo, idempotent). Needs node.maintenance.
            const installStarwindPlugin = async () => {
                setSwInstalling(true); setSwInstallResult(null);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/storage/starlvm/install`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({}),
                    });
                    const data = res ? await res.json().catch(() => null) : null;
                    if (res && res.ok && data) {
                        setSwInstallResult(data);
                        addToast(`StarWind: ${data.installed}/${data.total} ${t('nodes') || 'nodes'}`, data.success ? 'success' : 'error');
                    } else {
                        addToast((data && data.error) || t('starwindInstallFailed') || 'Plugin install failed', 'error');
                    }
                } catch (e) {
                    addToast(t('starwindInstallFailed') || 'Plugin install failed', 'error');
                } finally {
                    setSwInstalling(false);
                }
            };

            const sections = [
                { id: 'summary', labelKey: 'summary', icon: Icons.Activity, descKey: 'summary' },
                { id: 'cluster', labelKey: 'cluster', icon: Icons.Server, descKey: 'cluster' },
                { id: 'options', labelKey: 'options', icon: Icons.Settings, descKey: 'options' },
                { id: 'storage', labelKey: 'storage', icon: Icons.HardDrive, descKey: 'storage' },
                ocView && { id: 'ocfs2', labelKey: 'ocfs2Nav', icon: Icons.Layers, descKey: 'ocfs2' },
                cetraView && { id: 'cetrafs', labelKey: 'cetraStatusTitle', icon: CrCetraIcon, descKey: 'cetrafs', badgeKey: 'cetraBadge' },
                { id: 'mappings', labelKey: 'rmTitle', icon: Icons.Link, descKey: 'mappings' },
                { id: 'sdn', labelKey: 'sdn', icon: Icons.Network, descKey: 'sdn' },
                { id: 'backup', labelKey: 'backup', icon: Icons.Clock, descKey: 'backup' },
                { id: 'replication', labelKey: 'replication', icon: Icons.RefreshCw, descKey: 'replication' },
                { id: 'ha', labelKey: 'proxmoxNativeHa', icon: Icons.Activity, descKey: 'ha' },
                { id: 'cpucompat', labelKey: 'cpuCompatibility', icon: Icons.Cpu, descKey: 'cpucompat' },
                { id: 'firewall', labelKey: 'firewall', icon: Icons.Shield, descKey: 'firewall' },
                { id: 'subscriptions', labelKey: 'subscriptions', icon: Icons.FileKey, descKey: 'subscriptions' },
                { id: 'ceph', labelKey: 'ceph', icon: Icons.Database, descKey: 'ceph' },
                { id: 'metricserver', labelKey: 'metricServer', icon: Icons.BarChart, descKey: 'metricserver' },
            ].filter(Boolean);
            // LW Dec 2026 - an Incus cluster has the summary here (it comes first) and none of the Proxmox VE sections (#542),
            // then its pools and its networks as far as the gate of the server serves them
            if (summaryOnly) sections.splice(1);
            if (incusCan(incus, 'storage')) sections.push({ id: 'incus-pools', labelKey: 'storage', icon: Icons.HardDrive, descKey: 'storage' });
            if (incusCan(incus, 'networks')) sections.push({ id: 'incus-networks', labelKey: 'incusNetsTitle', icon: Icons.Network, descKey: 'sdn' });
            const shownIds = sections.map(s => s.id).join(',');
            useEffect(() => { if (summaryOnly && !shownIds.split(',').includes(activeSection)) setActiveSection('summary'); }, [summaryOnly, activeSection, shownIds]);

            const storageTypes = [
                { id: 'dir', label: 'Directory', icon: '📁' },
                { id: 'lvm', label: 'LVM', icon: '💾' },
                { id: 'lvmthin', label: 'LVM-Thin', icon: '💾' },
                { id: 'starlvm', label: 'StarWind LVM', icon: '🛰️' },
                { id: 'btrfs', label: 'BTRFS', icon: '🌲' },
                { id: 'nfs', label: 'NFS', icon: '🌐' },
                { id: 'cifs', label: 'SMB/CIFS', icon: '🖥' },
                { id: 'iscsi', label: 'iSCSI', icon: '🔗' },
                { id: 'cephfs', label: 'CephFS', icon: '🐙' },
                { id: 'rbd', label: 'RBD', icon: '🐙' },
                { id: 'cetrafs', label: 'CetraFS', icon: '🧪', experimental: true },
                { id: 'zfs', label: 'ZFS over iSCSI', icon: '⚡' },
                { id: 'zfspool', label: 'ZFS', icon: '⚡' },
                { id: 'pbs', label: 'Proxmox Backup Server', icon: '💼' },
                { id: 'esxi', label: 'ESXi', icon: '🖥' },
            ];

            const defaultOptions = {
                keyboard: 'de',
                http_proxy: '',
                console: '',
                email_from: '',
                mac_prefix: 'BC:24:11',
                max_workers: 4,
                // Migration (complex)
                migration_type: '',
                migration_network: '',
                // HA (complex)
                ha_shutdown_policy: '',
                // CRS (complex)
                crs_ha_rebalance: '',
                crs_mode: '',
                // MK May 2026 — PVE 9.2+ CRS auto-rebalance tuning (pve-ha-manager
                // Manager.pm update_crs_scheduler_mode). All sub-keys of `crs`.
                crs_ha_auto_rebalance: '',          // toggle '1' / ''
                crs_ha_auto_rebalance_threshold: '', // % int (default 30)
                crs_ha_auto_rebalance_method: '',    // 'bruteforce' default
                crs_ha_auto_rebalance_hold_duration: '',  // int (default 3)
                crs_ha_auto_rebalance_margin: '',    // % int (default 10)
                // Next ID Range (complex)
                next_id_lower: 100,
                next_id_upper: 999999999,
                // Bandwidth limits (complex)
                bwlimit_clone: '',
                bwlimit_migration: '',
                bwlimit_move: '',
                bwlimit_restore: '',
                bwlimit_default: '',
                // Tags
                user_tag_access: 'free',
                registered_tags: '',
                // Tag Style (complex)
                tag_style_shape: '',
                tag_style_color_map: '',
                tag_style_ordering: '',
            };
            
            // MK: Parse complex options from API response into editable fields
            const parseOptionsForEdit = (opts) => {
                const parsed = {...defaultOptions};
                
                // Simple fields
                if (opts.keyboard) parsed.keyboard = opts.keyboard;
                if (opts.http_proxy) parsed.http_proxy = opts.http_proxy;
                if (opts.console) parsed.console = opts.console;
                if (opts.email_from) parsed.email_from = opts.email_from;
                if (opts.mac_prefix) parsed.mac_prefix = opts.mac_prefix;
                if (opts.max_workers) parsed.max_workers = opts.max_workers;
                
                // Migration: can be string "type=secure,network=10.0.0.0/24" or object {type, network}
                if (opts.migration) {
                    if (typeof opts.migration === 'object') {
                        parsed.migration_type = opts.migration.type || '';
                        parsed.migration_network = opts.migration.network || '';
                    } else if (typeof opts.migration === 'string') {
                        opts.migration.split(',').forEach(part => {
                            const [k, v] = part.split('=');
                            if (k === 'type') parsed.migration_type = v;
                            if (k === 'network') parsed.migration_network = v;
                        });
                    }
                }
                
                // HA: can be object {shutdown_policy} or string
                if (opts.ha) {
                    if (typeof opts.ha === 'object') {
                        parsed.ha_shutdown_policy = opts.ha.shutdown_policy || '';
                    } else if (typeof opts.ha === 'string') {
                        opts.ha.split(',').forEach(part => {
                            const [k, v] = part.split('=');
                            if (k === 'shutdown_policy') parsed.ha_shutdown_policy = v;
                        });
                    }
                }
                
                // CRS: can be object {ha-rebalance-on-start, scheduling,
                //   ha-auto-rebalance, ha-auto-rebalance-{threshold,method,hold-duration,margin}}
                // OR the raw composite string PVE sometimes returns.
                // Note: the `scheduling` sub-key is pre-9.2 only — on 9.2 the
                // crs object is structured but `scheduling` is no longer in the
                // schema. We read whatever's there and let the user re-save.
                if (opts.crs) {
                    // MK May 2026 — PVE returns toggle values as integer 1 from
                    // /cluster/options (object form) but as string '1' from the
                    // composite-string form. Use truthy-check so we don't miss
                    // the int case. Earlier strict v === '1' check matched only
                    // the string variant and left the checkbox empty after
                    // reload, which made saves look like they had no effect.
                    const readPair = (k, v) => {
                        if (k === 'ha-rebalance-on-start') parsed.crs_ha_rebalance = v ? '1' : '';
                        else if (k === 'scheduling') parsed.crs_mode = v || '';
                        else if (k === 'ha-auto-rebalance') parsed.crs_ha_auto_rebalance = v ? '1' : '';
                        else if (k === 'ha-auto-rebalance-threshold') parsed.crs_ha_auto_rebalance_threshold = String(v || '');
                        else if (k === 'ha-auto-rebalance-method') parsed.crs_ha_auto_rebalance_method = String(v || '');
                        else if (k === 'ha-auto-rebalance-hold-duration') parsed.crs_ha_auto_rebalance_hold_duration = String(v || '');
                        else if (k === 'ha-auto-rebalance-margin') parsed.crs_ha_auto_rebalance_margin = String(v || '');
                    };
                    if (typeof opts.crs === 'object') {
                        for (const [k, v] of Object.entries(opts.crs)) readPair(k, v);
                    } else if (typeof opts.crs === 'string') {
                        opts.crs.split(',').forEach(part => {
                            const [k, v] = part.split('=');
                            readPair(k, v);
                        });
                    }
                }
                
                // Next ID: can be object {lower, upper} or string
                const nextId = opts['next-id'] || opts.next_id;
                if (nextId) {
                    if (typeof nextId === 'object') {
                        parsed.next_id_lower = nextId.lower || 100;
                        parsed.next_id_upper = nextId.upper || 999999999;
                    } else if (typeof nextId === 'string') {
                        nextId.split(',').forEach(part => {
                            const [k, v] = part.split('=');
                            if (k === 'lower') parsed.next_id_lower = parseInt(v) || 100;
                            if (k === 'upper') parsed.next_id_upper = parseInt(v) || 999999999;
                        });
                    }
                }
                
                // Bandwidth limits: can be object or string
                if (opts.bwlimit) {
                    if (typeof opts.bwlimit === 'object') {
                        parsed.bwlimit_clone = opts.bwlimit.clone || '';
                        parsed.bwlimit_migration = opts.bwlimit.migration || '';
                        parsed.bwlimit_move = opts.bwlimit.move || '';
                        parsed.bwlimit_restore = opts.bwlimit.restore || '';
                        parsed.bwlimit_default = opts.bwlimit.default || '';
                    } else if (typeof opts.bwlimit === 'string') {
                        opts.bwlimit.split(',').forEach(part => {
                            const [k, v] = part.split('=');
                            if (k === 'clone') parsed.bwlimit_clone = v;
                            if (k === 'migration') parsed.bwlimit_migration = v;
                            if (k === 'move') parsed.bwlimit_move = v;
                            if (k === 'restore') parsed.bwlimit_restore = v;
                            if (k === 'default') parsed.bwlimit_default = v;
                        });
                    }
                }
                
                // Tag access - can be string "user-allow=free" or object
                const userTagAccess = opts['user-tag-access'] || opts.user_tag_access;
                if (userTagAccess) {
                    if (typeof userTagAccess === 'string' && userTagAccess.includes('=')) {
                        // Parse "user-allow=free" format
                        userTagAccess.split(',').forEach(part => {
                            const [k, v] = part.split('=');
                            if (k === 'user-allow') parsed.user_tag_access = v;
                        });
                    } else if (typeof userTagAccess === 'object' && userTagAccess['user-allow']) {
                        parsed.user_tag_access = userTagAccess['user-allow'];
                    } else {
                        parsed.user_tag_access = userTagAccess;
                    }
                }
                
                // Registered tags
                const regTags = opts['registered-tags'] || opts.registered_tags;
                if (regTags) parsed.registered_tags = regTags;
                
                // Tag style: can be object or string
                const tagStyle = opts['tag-style'] || opts.tag_style;
                if (tagStyle) {
                    if (typeof tagStyle === 'object') {
                        parsed.tag_style_shape = tagStyle.shape || '';
                        parsed.tag_style_color_map = tagStyle['color-map'] || '';
                        parsed.tag_style_ordering = tagStyle.ordering || '';
                    } else if (typeof tagStyle === 'string') {
                        tagStyle.split(',').forEach(part => {
                            const [k, v] = part.split('=');
                            if (k === 'shape') parsed.tag_style_shape = v;
                            if (k === 'color-map') parsed.tag_style_color_map = v;
                            if (k === 'ordering') parsed.tag_style_ordering = v;
                        });
                    }
                }
                
                return parsed;
            };
            
            // MK: Load datacenter options from API
            const loadOptions = async () => {
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/options`);
                    if (res?.ok) {
                        const opts = await res.json();
                        setDcOptions(opts);
                        setEditingOptions(parseOptionsForEdit(opts));
                    }
                } catch(e) {
                    console.error('Failed to load datacenter options:', e);
                }
            };

            useEffect(() => {
                fetchAllData();
            }, [clusterId]);

            useEffect(() => {
                // NS 2026-05-30 — also depend on clusterId, otherwise switching clusters
                // while parked on ceph/metric/subscriptions leaves the table showing nodes
                // from the previous cluster.
                if (activeSection === 'ceph') fetchCephData();
                if (activeSection === 'metricserver') loadMetricServers();
                if (activeSection === 'subscriptions') loadSubscriptions();
                if (activeSection === 'storage') readOcfs2Stores();
            }, [activeSection, clusterId]);

            const loadMetricServers = async () => {
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/metric-servers`);
                    if (res?.ok) setMetricServers(await res.json());
                } catch (e) {
                    console.error('Error loading metric servers:', e);
                }
            };

            // LW Nov 2026 - from the OCFS2 status, the background's cache: no node is asked. A read
            // that fails changes nothing; the server refuses the plain delete of such a storage
            const readOcfs2Stores = async () => {
                const cid = clusterId;
                const my = ++ocfs2Seq.current;
                const r = await crOcCall(getAuthHeaders, 'GET', `${crOcBase(cid)}/status`, undefined, 30000);
                if (my < ocfs2Shown.current || !r.ok || !Array.isArray(r.data.domains)) return;
                ocfs2Shown.current = my;
                setOcfs2Stores({ cid, ids: crOcManagedStores(r.data) });
            };

            // NS: Dedicated function to refresh only storage list without full reload
            const refreshStorage = async () => {
                readOcfs2Stores();
                // an add or a remove of a cetrafs datastore may bring or take the CetraFS entry
                cetraMenu.read();
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/storage`);
                    if (res?.ok) {
                        const storageData = await res.json();
                        console.log('Refreshed storage data:', storageData?.length || 0, 'items');
                        setStorage(storageData);
                    }
                } catch (e) {
                    console.error('Error refreshing storage:', e);
                }
            };

            const readMultipath = async () => {
                setMultipathLoading(true);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/multipath/status`);
                    if (res.ok) {
                        const data = await res.json();
                        setMultipathStatus(data);
                        setMultipathFailed(false);
                    } else setMultipathFailed(true);
                } catch (e) {
                    console.error('Failed to get multipath status:', e);
                    setMultipathFailed(true);
                }
                setMultipathLoading(false);
            };
            const openMultipathSetup = async () => {
                // Load current status first
                setMultipathLoading(true);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/multipath/status`);
                    if (res.ok) {
                        setMultipathStatus(await res.json());
                    }
                } catch (e) {}
                setMultipathLoading(false);
                setMultipathSetupData(d => ({ ...d, allow_package_install: false }));
                setShowMultipathSetup(true);
            };

            const loadSubscriptions = async () => {
                setSubscriptionsLoading(true);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/subscriptions`);
                    if (res?.ok) {
                        setSubscriptions(await res.json());
                    } else {
                        const err = await res?.json().catch(() => ({}));
                        addToast(err?.error || 'Failed to load subscriptions', 'error');
                    }
                } catch (e) {
                    console.error('Error loading subscriptions:', e);
                    addToast('Failed to load subscriptions', 'error');
                } finally {
                    setSubscriptionsLoading(false);
                }
            };

            const setSubscriptionBusyForNode = (node, busy) => {
                setSubscriptionBusy(prev => ({ ...prev, [node]: busy }));
            };

            const exportSubscriptionsCsv = async () => {
                setSubscriptionsExporting(true);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/subscriptions`);
                    if (!res?.ok) {
                        const err = await res?.json().catch(() => ({}));
                        addToast(err?.error || 'Failed to export subscriptions', 'error');
                        return;
                    }

                    const data = await res.json();
                    const rows = Array.isArray(data) ? data : [];
                    if (!rows.length) {
                        addToast('No subscription data available', 'info');
                        return;
                    }

                    setSubscriptions(rows);
                    const clusterName = dcStatus?.cluster?.name || clusterId || '';
                    const columns = [
                        { key: 'id', label: 'id', map: () => '' },
                        { key: 'valid_server_id', label: 'valid_server_id', map: r => r.serverid || '' },
                        { key: 'socket', label: 'socket', map: r => r.sockets ?? '' },
                        { key: 'hostname', label: 'hostname', map: r => r.node || r.hostname || '' },
                        { key: 'clustername', label: 'clustername', map: () => clusterName },
                        { key: 'expiration_date', label: 'expiration_date', map: r => r.nextduedate || '' },
                        { key: 'registration_date', label: 'registration_date', map: r => r.regdate || '' },
                        { key: 'partner/id', label: 'partner/id', map: () => '' },
                        { key: 'sale_subscription/id', label: 'sale_subscription/id', map: () => '' },
                        { key: 'sale_order/id', label: 'sale_order/id', map: () => '' },
                    ];
                    const filename = `pegaprox-${clusterName || 'cluster'}-subscriptions-${new Date().toISOString().slice(0, 10)}.csv`;
                    window.PegaProxDownloadCsv?.(filename, rows, columns);
                    addToast(`Exported ${rows.length} subscription rows`, 'success');
                } catch (e) {
                    console.error('Error exporting subscriptions:', e);
                    addToast('Failed to export subscriptions', 'error');
                } finally {
                    setSubscriptionsExporting(false);
                }
            };

            const saveSubscriptionKey = async (node) => {
                const key = (subscriptionKeys[node] || '').trim();
                if (!key) {
                    addToast(t('pleaseEnterLicenseKey') || 'Please enter license key', 'error');
                    return;
                }

                setSubscriptionBusyForNode(node, true);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/subscription`, {
                        method: 'PUT',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ key })
                    });
                    if (res?.ok) {
                        setSubscriptionKeys(prev => ({ ...prev, [node]: '' }));
                        addToast(t('licenseActivated') || 'Subscription key saved', 'success');
                        await loadSubscriptions();
                    } else {
                        const err = await res?.json().catch(() => ({}));
                        addToast(err?.error || t('activationFailed') || 'Activation failed', 'error');
                    }
                } catch (e) {
                    console.error('Error saving subscription:', e);
                    addToast(t('activationFailed') || 'Activation failed', 'error');
                } finally {
                    setSubscriptionBusyForNode(node, false);
                }
            };

            const checkSubscription = async (node) => {
                setSubscriptionBusyForNode(node, true);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/subscription`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ force: true })
                    });
                    if (res?.ok) {
                        addToast(t('refreshStatus') || 'Subscription status refreshed', 'success');
                        await loadSubscriptions();
                    } else {
                        const err = await res?.json().catch(() => ({}));
                        addToast(err?.error || 'Failed to refresh subscription', 'error');
                    }
                } catch (e) {
                    console.error('Error checking subscription:', e);
                    addToast('Failed to refresh subscription', 'error');
                } finally {
                    setSubscriptionBusyForNode(node, false);
                }
            };

            const deleteSubscriptionKey = async (node) => {
                if (!confirm('Delete subscription key from this node?')) return;

                setSubscriptionBusyForNode(node, true);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/subscription`, {
                        method: 'DELETE'
                    });
                    if (res?.ok) {
                        addToast('Subscription key deleted', 'success');
                        await loadSubscriptions();
                    } else {
                        const err = await res?.json().catch(() => ({}));
                        addToast(err?.error || 'Failed to delete subscription key', 'error');
                    }
                } catch (e) {
                    console.error('Error deleting subscription:', e);
                    addToast('Failed to delete subscription key', 'error');
                } finally {
                    setSubscriptionBusyForNode(node, false);
                }
            };

            const fetchAllData = async () => {
                setLoading(true);
                try {
                    // LW Dec 2026 - a cluster with the summary alone (Incus, #542) is asked its status only: the gate
                    // answers the rest with NOT_ON_INCUS, and its pools and networks read themselves
                    const pveFetch = (url) => (summaryOnly ? Promise.resolve(null) : authFetch(url));
                    // fetch everything in parallel
                    const results = await Promise.all([
                        authFetch(`${API_URL}/clusters/${clusterId}/datacenter/status`),
                        pveFetch(`${API_URL}/clusters/${clusterId}/datacenter/cluster-info`),
                        pveFetch(`${API_URL}/clusters/${clusterId}/datacenter/options`),
                        pveFetch(`${API_URL}/clusters/${clusterId}/datacenter/storage`),
                        pveFetch(`${API_URL}/clusters/${clusterId}/datacenter/backup`),
                        pveFetch(`${API_URL}/clusters/${clusterId}/datacenter/replication`),
                        pveFetch(`${API_URL}/clusters/${clusterId}/datacenter/firewall/options`),
                        pveFetch(`${API_URL}/clusters/${clusterId}/datacenter/firewall/rules`),
                        pveFetch(`${API_URL}/clusters/${clusterId}/datacenter/join-info`),
                        // MK: HA Data
                        pveFetch(`${API_URL}/clusters/${clusterId}/datacenter/ha/status`),
                        pveFetch(`${API_URL}/clusters/${clusterId}/proxmox-ha/resources`),
                        pveFetch(`${API_URL}/clusters/${clusterId}/proxmox-ha/groups`),
                        // LW: SDN Data - Feb 2026
                        pveFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn`),
                        // NS: snapshot-based replication jobs (Issue #103)
                        pveFetch(`${API_URL}/clusters/${clusterId}/snapshot-replications`)
                    ]);
                    
                    const [r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, r13, r14] = results;
                    // LW Nov 2026 - what this cluster's status read answered, for the redesigned summary
                    crDcRead.current = { cid: clusterId, code: r1 ? r1.status : 0, at: Date.now() };

                    // NS Nov 2026 - a status read that failed left the figures of the cluster
                    // shown before on screen: show that it was not read instead
                    if (r1?.ok) {
                        setDcStatus(await r1.json());
                        setDcStatusError(null);
                    } else {
                        const why = r1 ? await r1.json().catch(() => null) : null;
                        setDcStatus(null);
                        setDcStatusError({ detail: (why && why.error) || (r1 ? `HTTP ${r1.status}` : '') });
                    }
                    // LW Nov 2026 - the variant takes the corosync list as it is; the per-node summaries only
                    // feed CPU Compatibility and are read when that section opens (crCpu below), not on every open
                    if (r2?.ok && isCorpRedesigned && crDc) {
                        const tmp = await r2.json();
                        setClusterNodes((Array.isArray(tmp) ? tmp : []).map(node => ({ ...node, summary: null, name: node.node || node.name })));
                    } else if (r2?.ok) {
                        const tmp = await r2.json();
                        
                        // Fetch summary for each node - NS Jan 2026
                        const nodesWithSummary = await Promise.all((tmp || []).map(async (node) => {
                            try {
                                const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node.node || node.name}/summary`);
                                if (res?.ok) {
                                    const summary = await res.json();
                                    return { ...node, summary, name: node.node || node.name };
                                }
                            } catch(e) { console.error('Failed to load node summary:', e); }
                            return { ...node, summary: null, name: node.node || node.name };
                        }));
                        
                        setClusterNodes(nodesWithSummary);
                        
                        // Fetch CPU info for each online node
                        const online = (nodesWithSummary || []).filter(n => n.online !== 0);
                        const cpuPromises = online.map(async (node) => {
                            try {
                                // Use already fetched summary if available
                                if (node.summary) {
                                    const cpuModel = node.summary.cpuinfo?.model || 'Unknown';
                                    const detected = detectCpuGeneration(cpuModel);
                                    return {
                                        node: node.name,
                                        model: cpuModel,
                                        cores: node.summary.cpuinfo?.cores || 0,
                                        sockets: node.summary.cpuinfo?.sockets || 1,
                                        detectedLevel: detected.level,
                                        generation: detected.generation
                                    };
                                }
                                const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node.name}/summary`);
                                if (res?.ok) {
                                    const s = await res.json();
                                    const cpuModel = s.cpuinfo?.model || 'Unknown';
                                    const detected = detectCpuGeneration(cpuModel);
                                    return {
                                        node: node.name,
                                        model: cpuModel,
                                        cores: s.cpuinfo?.cores || 0,
                                        sockets: s.cpuinfo?.sockets || 1,
                                        detectedLevel: detected.level,
                                        generation: detected.generation
                                    };
                                }
                            } catch(e) {}
                            return null;
                        });
                        
                        const cpuResults = (await Promise.all(cpuPromises)).filter(Boolean);
                        setCpuInfo(cpuResults);
                        setRecommendedCpu(calculateRecommendedCpu(cpuResults));
                    }
                    if (r3?.ok) {
                        const opts = await r3.json();
                        setDcOptions(opts);
                        setEditingOptions(parseOptionsForEdit(opts));
                    }
                    if (r4?.ok) {
                        const storageData = await r4.json();
                        console.log('Fetched storage data:', storageData?.length || 0, 'items');
                        setStorage(storageData);
                    }
                    if (r5?.ok) setBackupJobs(await r5.json());
                    if (r6?.ok) setReplicationJobs(await r6.json());
                    if (r7?.ok) setFirewallOptions(await r7.json());
                    if (r8?.ok) setFirewallRules(await r8.json());
                    if (r9?.ok) setJoinInfo(await r9.json());
                    // MK: HA Data
                    if (r10?.ok) setHaManagerStatus(await r10.json());
                    if (r11?.ok) setHaResources(await r11.json());
                    if (r12?.ok) setHaGroups(await r12.json());
                    // MK: SDN Data - Feb 2026
                    if (r13?.ok) {
                        const sdnResponse = await r13.json();
                        console.log('SDN API Response:', sdnResponse);
                        setSdnData(sdnResponse);
                    } else {
                        console.log('SDN API failed:', r13?.status, r13?.statusText);
                    }
                    // NS: snapshot replication jobs
                    if (r14?.ok) setSnapshotReplJobs(await r14.json());
                } catch(error) {
                    console.error('fetching datacenter data:', error);
                } finally {
                    setLoading(false);
                }
            };

            const fetchJoinInfo = async () => {
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/join-info`);
                    if (res && res.ok) {
                        const data = await res.json();
                        setJoinInfo(data);
                        setShowJoinInfo(true);
                    }
                } catch(e) { console.error(e); }
            };

            const fetchCephData = async () => {
                setCephLoading(true);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/ceph`);
                    if (res?.ok) {
                        const d = await res.json();
                        setCephData(d);
                        if (d.node && !cephNode) setCephNode(d.node);
                    } else if (res?.status === 403) {
                        // LW Nov 2026 (#1218) - refused to an account confined to some guests: said as such
                        setCephData({ available: false, denied: true });
                    } else {
                        setCephData({ available: false, read_failed: true });
                    }
                } catch (e) {
                    console.error('Failed to load Ceph data:', e);
                    setCephData({ available: false, read_failed: true });
                }
                setCephLoading(false);
            };

            // MK: fetch mirror overview data via SSH-based endpoints
            const fetchMirrorData = async () => {
                setMirrorLoading(true);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/ceph/mirror/overview`);
                    if (res?.ok) {
                        const d = await res.json();
                        setMirrorData(d);
                    } else {
                        setMirrorData({ pools: [], error: 'Failed to load mirror data' });
                    }
                } catch (e) {
                    console.error('Mirror data fetch failed:', e);
                    setMirrorData({ pools: [], error: e.message });
                }
                setMirrorLoading(false);
            };

            // NS: load images for a specific pool's mirror detail view
            const fetchMirrorImages = async (pool) => {
                setMirrorLoading(true);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/ceph/mirror/pool/${pool}/images`);
                    if (res?.ok) {
                        const d = await res.json();
                        setMirrorImages(d.images || []);
                    }
                } catch (e) {
                    console.error('Mirror images fetch failed:', e);
                }
                setMirrorLoading(false);
            };

            // NS: added PB for large storages, using toFixed(2) for more precision
            const formatBytes = (bytes) => {
                if (!bytes) return '0 B';
                const k = 1024;
                const sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
                const i = Math.floor(Math.log(bytes) / Math.log(k));
                return (bytes / Math.pow(k, i)).toFixed(2) + ' ' + sizes[i];
            };

            const saveOptions = async () => {
                try {
                    const payload = {};
                    
                    // === Basic Settings ===
                    if (editingOptions.keyboard && editingOptions.keyboard !== '') {
                        payload.keyboard = editingOptions.keyboard;
                    }
                    
                    const validConsoleValues = ['vv', 'html5', 'xtermjs'];
                    if (editingOptions.console && validConsoleValues.includes(editingOptions.console)) {
                        payload.console = editingOptions.console;
                    }
                    
                    if (editingOptions.http_proxy && editingOptions.http_proxy.trim() !== '') {
                        payload.http_proxy = editingOptions.http_proxy;
                    }
                    
                    if (editingOptions.email_from && editingOptions.email_from.includes('@') && !editingOptions.email_from.includes('$')) {
                        payload.email_from = editingOptions.email_from;
                    }
                    
                    if (editingOptions.mac_prefix && /^[A-Fa-f0-9]{2}(:[A-Fa-f0-9]{2})*$/.test(editingOptions.mac_prefix)) {
                        payload.mac_prefix = editingOptions.mac_prefix.toUpperCase();
                    }
                    
                    if (editingOptions.max_workers && !isNaN(editingOptions.max_workers)) {
                        payload.max_workers = Math.max(1, Math.min(64, parseInt(editingOptions.max_workers)));
                    }
                    
                    // === Migration Settings ===
                    const migrationParts = [];
                    if (editingOptions.migration_type && editingOptions.migration_type !== '') {
                        migrationParts.push(`type=${editingOptions.migration_type}`);
                    }
                    if (editingOptions.migration_network && editingOptions.migration_network.trim() !== '') {
                        migrationParts.push(`network=${editingOptions.migration_network}`);
                    }
                    if (migrationParts.length > 0) {
                        payload.migration = migrationParts.join(',');
                    }
                    
                    // === HA Settings ===
                    if (editingOptions.ha_shutdown_policy && editingOptions.ha_shutdown_policy !== '') {
                        payload.ha = `shutdown_policy=${editingOptions.ha_shutdown_policy}`;
                    }
                    
                    // === CRS Settings ===
                    // Mix of pre-9.2 (scheduling, ha-rebalance-on-start) and
                    // 9.2+ (ha-auto-rebalance + its tuning sub-keys). Send
                    // whatever the admin filled; PVE will reject keys it
                    // doesn't understand for its version.
                    const crsParts = [];
                    if (editingOptions.crs_ha_rebalance === '1') {
                        crsParts.push('ha-rebalance-on-start=1');
                    }
                    if (editingOptions.crs_mode && editingOptions.crs_mode !== '') {
                        crsParts.push(`scheduling=${editingOptions.crs_mode}`);
                    }
                    if (editingOptions.crs_ha_auto_rebalance === '1') {
                        crsParts.push('ha-auto-rebalance=1');
                    }
                    const arThresh = parseInt(editingOptions.crs_ha_auto_rebalance_threshold, 10);
                    if (!isNaN(arThresh) && arThresh >= 0 && arThresh <= 100) {
                        crsParts.push(`ha-auto-rebalance-threshold=${arThresh}`);
                    }
                    if (editingOptions.crs_ha_auto_rebalance_method) {
                        crsParts.push(`ha-auto-rebalance-method=${editingOptions.crs_ha_auto_rebalance_method}`);
                    }
                    const arHold = parseInt(editingOptions.crs_ha_auto_rebalance_hold_duration, 10);
                    if (!isNaN(arHold) && arHold >= 0) {
                        crsParts.push(`ha-auto-rebalance-hold-duration=${arHold}`);
                    }
                    const arMargin = parseInt(editingOptions.crs_ha_auto_rebalance_margin, 10);
                    if (!isNaN(arMargin) && arMargin >= 0 && arMargin <= 100) {
                        crsParts.push(`ha-auto-rebalance-margin=${arMargin}`);
                    }
                    if (crsParts.length > 0) {
                        payload.crs = crsParts.join(',');
                    }
                    
                    // === Next ID Range ===
                    const nextIdParts = [];
                    if (editingOptions.next_id_lower && !isNaN(editingOptions.next_id_lower)) {
                        nextIdParts.push(`lower=${editingOptions.next_id_lower}`);
                    }
                    if (editingOptions.next_id_upper && !isNaN(editingOptions.next_id_upper)) {
                        nextIdParts.push(`upper=${editingOptions.next_id_upper}`);
                    }
                    if (nextIdParts.length > 0) {
                        payload['next-id'] = nextIdParts.join(',');
                    }
                    
                    // === Bandwidth Limits ===
                    const bwParts = [];
                    if (editingOptions.bwlimit_clone && editingOptions.bwlimit_clone !== '' && editingOptions.bwlimit_clone !== '0') {
                        bwParts.push(`clone=${editingOptions.bwlimit_clone}`);
                    }
                    if (editingOptions.bwlimit_migration && editingOptions.bwlimit_migration !== '' && editingOptions.bwlimit_migration !== '0') {
                        bwParts.push(`migration=${editingOptions.bwlimit_migration}`);
                    }
                    if (editingOptions.bwlimit_move && editingOptions.bwlimit_move !== '' && editingOptions.bwlimit_move !== '0') {
                        bwParts.push(`move=${editingOptions.bwlimit_move}`);
                    }
                    if (editingOptions.bwlimit_restore && editingOptions.bwlimit_restore !== '' && editingOptions.bwlimit_restore !== '0') {
                        bwParts.push(`restore=${editingOptions.bwlimit_restore}`);
                    }
                    if (editingOptions.bwlimit_default && editingOptions.bwlimit_default !== '' && editingOptions.bwlimit_default !== '0') {
                        bwParts.push(`default=${editingOptions.bwlimit_default}`);
                    }
                    if (bwParts.length > 0) {
                        payload.bwlimit = bwParts.join(',');
                    }
                    
                    // === Tag Settings ===
                    if (editingOptions.user_tag_access) {
                        payload['user-tag-access'] = `user-allow=${editingOptions.user_tag_access}`;
                    }
                    
                    // registered-tags is simpler - just semicolon-separated list
                    
                    if (editingOptions.registered_tags && editingOptions.registered_tags.trim() !== '') {
                        payload['registered-tags'] = editingOptions.registered_tags;
                    }
                    
                    // === Tag Style ===
                    const tagStyleParts = [];
                    if (editingOptions.tag_style_shape && editingOptions.tag_style_shape !== '') {
                        tagStyleParts.push(`shape=${editingOptions.tag_style_shape}`);
                    }
                    if (editingOptions.tag_style_color_map && editingOptions.tag_style_color_map !== '') {
                        tagStyleParts.push(`color-map=${editingOptions.tag_style_color_map}`);
                    }
                    if (editingOptions.tag_style_ordering && editingOptions.tag_style_ordering !== '') {
                        tagStyleParts.push(`ordering=${editingOptions.tag_style_ordering}`);
                    }
                    if (tagStyleParts.length > 0) {
                        payload['tag-style'] = tagStyleParts.join(',');
                    }
                    
                    console.log('Sending datacenter options:', payload);
                    
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/datacenter/options`, {
                        method: 'PUT',
                        headers: { 'Content-Type': 'application/json' },
                        credentials: 'include',
                        body: JSON.stringify(payload)
                    });
                    if (res.ok) {
                        // Refresh options from server to get latest state
                        await loadOptions();
                        setShowEditOptions(false);
                        addToast(t('optionsSaved') || 'Options saved', 'success');
                    } else {
                        const err = await res.json();
                        console.error('Datacenter options error:', err);
                        addToast(err.errors ? JSON.stringify(err.errors) : (err.error || 'Failed to save options'), 'error');
                    }
                } catch(e) { 
                    console.error(e); 
                    addToast('Failed to save options', 'error');
                }
            };

            // LW Dec 2026 - Add Storage > CetraFS: PegaProx mounts the LUN on the nodes, then adds the
            // directory storage (POST .../storage/cetrafs/datastores). A refusal or a failed step stays
            // in the dialog with what the server said; a success closes it and reads the status again
            const createCetrafs = async () => {
                const stop = cetraFormProblem(newStorage, storage);
                if (stop) {
                    addToast(t(stop), 'error');
                    return;
                }
                if (!cetraMay.add || cetraAdd.busy) return;
                const my = ++cetraAddSeq.current;
                const form = newStorage;
                setCetraAdd({ busy: true, fail: null });
                let res = null, data = null;
                try {
                    res = await authFetch(`${API_URL}/clusters/${clusterId}/storage/cetrafs/datastores`, {
                        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(cetraBody(form)),
                    });
                    data = res ? await res.json().catch(() => null) : null;
                } catch (e) { /* said below */ }
                if (res && res.ok && data && data.success) {
                    addToast(crFill(t('cetraAdded'), { id: data.storage || form.storage, nodes: cetraList(data.nodes).join(', ') || '-' }), 'success');
                    const left = cetraList(data.skipped).map(x => x && x.node).filter(Boolean);
                    if (left.length) addToast(crFill(t('cetraAddedSkipped'), { nodes: left.join(', ') }), 'warning');
                    // the datastore is there, but PegaProx did not note it (its database refused)
                    if (cetraList(data.warnings).length) addToast(crFill(t('cetraRowNotNoted'), { id: data.storage || form.storage }), 'warning');
                    if (my !== cetraAddSeq.current) return;
                    setCetraAdd({ busy: false, fail: null });
                    setShowAddStorage(false);
                    setNewStorage({ type: 'dir', storage: '', path: '', content: 'images,rootdir', enabled: true });
                    await refreshStorage();
                    // another cluster or another add may have come while the list was read
                    if (my !== cetraAddSeq.current) return;
                    cetra.read();
                    return;
                }
                const fail = cetraOutcome('add', data, res, t);
                addToast(fail.head, 'error');
                if (my === cetraAddSeq.current) setCetraAdd({ busy: false, fail });
            };

            const createStorage = async () => {
                if (newStorage.type === 'cetrafs') return createCetrafs();
                // NS: Improved validation - Dec 2025
                // Validate required fields based on storage type
                const requiredFields = {
                    dir: ['path'],
                    nfs: ['server', 'export'],
                    cifs: ['server', 'share'],
                    lvm: ['vgname'],
                    lvmthin: ['vgname', 'thinpool'],
                    starlvm: ['vgname'],
                    iscsi: ['portal', 'target'],
                    rbd: ['pool', 'monhost'],
                    cephfs: ['monhost'],
                    zfspool: ['pool'],
                    zfs: ['portal', 'target', 'pool'],
                    pbs: ['server', 'datastore', 'username', 'password'],
                    btrfs: ['path'],
                };
                
                const required = requiredFields[newStorage.type] || [];
                const missing = required.filter(f => !newStorage[f]);
                
                if (!newStorage.storage) {
                    addToast(t('storageIdRequired') || 'Storage ID is required', 'error');
                    return;
                }
                
                // Validate storage ID format
                if (!/^[a-zA-Z][a-zA-Z0-9\-\_\.]*$/.test(newStorage.storage)) {
                    addToast(t('invalidStorageId') || 'Storage ID must start with a letter and contain only letters, numbers, -, _, .', 'error');
                    return;
                }
                
                if (missing.length > 0) {
                    addToast(`${t('missingFields') || 'Missing required fields'}: ${missing.join(', ')}`, 'error');
                    return;
                }
                
                // NS: Additional validation for Shared LVM - need base (storage:lun) when baseStorage is set
                if (newStorage.type === 'lvm' && newStorage.baseStorage && !newStorage.base) {
                    addToast('Please select a LUN for Shared LVM', 'error');
                    return;
                }
                
                try {
                    // Build storage data based on type
                    const storageData = { ...newStorage };
                    
                    // Remove UI-only fields that shouldn't be sent to API
                    delete storageData.baseStorage; // LW: This is UI-only, 'base' contains the actual value
                    
                    // Remove empty fields
                    Object.keys(storageData).forEach(key => {
                        if (storageData[key] === '' || storageData[key] === undefined) {
                            delete storageData[key];
                        }
                    });
                    
                    // Convert enabled to disable (Proxmox uses disable=1 to disable)
                    if (storageData.enabled === false) {
                        storageData.disable = 1;
                    }
                    delete storageData.enabled;
                    
                    // NS: Debug output for troubleshooting
                    console.log('=== Storage Creation Debug ===');
                    console.log('Type:', storageData.type);
                    console.log('ID:', storageData.storage);
                    console.log('Base:', storageData.base);
                    console.log('VGName:', storageData.vgname);
                    console.log('Full data:', JSON.stringify(storageData, null, 2));
                    
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/datacenter/storage`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...authHeaders, 'Content-Type': 'application/json' },
                        body: JSON.stringify(storageData)
                    });
                    
                    const data = await res.json();
                    console.log('Create storage response:', res.status, data);
                    
                    if (res.ok && data.success) {
                        setShowAddStorage(false);
                        setNewStorage({ type: 'dir', storage: '', path: '', content: 'images,rootdir', enabled: true });
                        setScanResults([]); // Clear scan results
                        addToast(t('storageCreated') || 'Storage created successfully', 'success');
                        // NS: Only refresh storage list, not everything
                        await refreshStorage();
                    } else {
                        console.error('Storage creation failed:', data);
                        const errorMsg = data.error || data.message || 'Failed to create storage';
                        addToast(`Error: ${errorMsg}`, 'error');
                    }
                } catch(e) { 
                    console.error('Create storage error:', e);
                    addToast(`Error creating storage: ${e.message}`, 'error');
                }
            };
            
            // NS: Scan storage targets (iSCSI, NFS, CIFS, etc.)
            const [scanning, setScanning] = useState(false);
            const [scanResults, setScanResults] = useState([]);
            const crDcRead = useRef(null);
            // the variant: the node summaries for CPU Compatibility, once per cluster when the section opens
            const crCpu = useRef({ cid: null, seq: 0 });
            useEffect(() => {
                if (!(isCorpRedesigned && crDc) || activeSection !== 'cpucompat' || loading) return undefined;
                const online = (clusterNodes || []).filter(n => n.online !== 0 && n.name);
                if (!online.length || crCpu.current.cid === clusterId) return undefined;
                const seq = ++crCpu.current.seq;
                crCpu.current.cid = clusterId;
                setCpuInfo([]);
                setRecommendedCpu(null);
                (async () => {
                    const got = await Promise.all(online.map(async (node) => {
                        try {
                            const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node.name}/summary`);
                            if (!res?.ok) return null;
                            const s = await res.json();
                            const cpuModel = s.cpuinfo?.model || 'Unknown';
                            const detected = detectCpuGeneration(cpuModel);
                            return { node: node.name, model: cpuModel, cores: s.cpuinfo?.cores || 0, sockets: s.cpuinfo?.sockets || 1,
                                     detectedLevel: detected.level, generation: detected.generation };
                        } catch (e) { return null; }
                    }));
                    if (seq !== crCpu.current.seq) return;
                    const list = got.filter(Boolean);
                    setCpuInfo(list);
                    setRecommendedCpu(calculateRecommendedCpu(list));
                })();
                return undefined;
            }, [isCorpRedesigned, crDc ? 1 : 0, activeSection, loading, clusterId, clusterNodes]);
            
            const scanStorage = async (type) => {
                setScanning(true);
                setScanResults([]);
                
                try {
                    const scanData = { type };
                    
                    // Add required params for each type
                    if (type === 'iscsi' && newStorage.portal) {
                        scanData.portal = newStorage.portal;
                    } else if (type === 'nfs' && newStorage.server) {
                        scanData.server = newStorage.server;
                    } else if (type === 'cifs' && newStorage.server) {
                        scanData.server = newStorage.server;
                        if (newStorage.username) scanData.username = newStorage.username;
                        if (newStorage.password) scanData.password = newStorage.password;
                        if (newStorage.domain) scanData.domain = newStorage.domain;
                    } else if (type === 'lvmthin' && newStorage.vgname) {
                        scanData.vgname = newStorage.vgname;
                    } else if (type === 'lvm') {
                        // No extra params needed
                    } else if (type === 'zfs') {
                        // No extra params needed
                    } else {
                        addToast(t('enterServerFirst') || 'Please enter server/portal address first', 'warning');
                        setScanning(false);
                        return;
                    }
                    
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/storage/scan`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...authHeaders, 'Content-Type': 'application/json' },
                        body: JSON.stringify(scanData)
                    });
                    
                    const data = await res.json();
                    
                    if (res.ok && data.success) {
                        setScanResults(data.data || []);
                        if (data.data?.length === 0) {
                            addToast(t('noTargetsFound') || 'No targets found', 'warning');
                        }
                    } else {
                        addToast(`Scan failed: ${data.error}`, 'error');
                    }
                } catch (e) {
                    console.error('Scan error:', e);
                    addToast(`Scan error: ${e.message}`, 'error');
                } finally {
                    setScanning(false);
                }
            };

            const deleteStorage = async (storageId) => {
                if (ocfs2Managed(storageId) || ocfs2Unread(storageId)) return;
                if (cetraDeleteGuard.current && cetraDeleteGuard.current(storageId)) return;
                if (!confirm(t('deleteStorageConfirm'))) return;
                try {
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/datacenter/storage/${storageId}`, { 
                        method: 'DELETE',
                        credentials: 'include',
                        headers: authHeaders
                    });
                    if (res.ok) {
                        setStorage(storage.filter(s => s.storage !== storageId));
                    }else{
                        const data = await res.json();
                        alert(`Error: ${data.error || 'Failed to delete storage'}`);
                    }
                } catch(e) { 
                    console.error('Delete storage error:', e);
                    // dont show alert here, too annoying
                }
            };

            // NS: backup job stuff below
            const deleteBackupJob = async (jobId) => {
                if (!confirm(t('deleteBackupJobConfirm'))) return;
                try {
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/datacenter/backup/${jobId}`, { 
                        method: 'DELETE',
                        credentials: 'include',
                        headers: authHeaders
                    });
                    if (res.ok) setBackupJobs(backupJobs.filter(j => j.id !== jobId));
                    else {
                        // LW Jan 2027 - a refused delete (it asks backup.schedule, as the edit does)
                        // left the job in the list without a word; it says why now, as the edit does
                        const err = await res.json().catch(() => ({}));
                        addToast(err.error || `HTTP ${res.status}`, 'error');
                    }
                } catch (e) { addToast('Error: ' + e.message, 'error'); }
            };

            const createBackupJob = async () => {
                try {
                    const jobData = { ...newBackupJob };
                    // Convert schedule to Proxmox systemd calender format
                    // Proxmox uses systemd calender events, not cron!
                    const scheduleMap = {
                        'daily': '02:00',           // Daily at 2 AM
                        'weekly': 'sun 02:00',      // Sunday at 2 AM
                        'monthly': '*-*-01 02:00',  // First of month at 2 AM
                        'hourly': '*:00'            // Every hour
                    };
                    if(scheduleMap[jobData.schedule]) {
                        jobData.schedule = scheduleMap[jobData.schedule];
                    }
                    
                    // handle vmid: if empty or 'all', set all=1 flag
                    if(!jobData.vmid || jobData.vmid === '' || jobData.vmid === 'all') {
                        jobData.all = 1;
                        delete jobData.vmid;
                    }
                    
                    // Remove empty fileds (but not 'all')
                    Object.keys(jobData).forEach(key => {
                        if(key !== 'all' && (jobData[key] === '' || jobData[key] === null)) {
                            delete jobData[key];
                        }
                    });
                    
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/datacenter/backup`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...authHeaders, 'Content-Type': 'application/json' },
                        body: JSON.stringify(jobData)
                    });
                    
                    if(res.ok) {
                        setShowAddBackupJob(false);
                        setNewBackupJob({
                            enabled: 1, schedule: 'daily', storage: '', mode: 'snapshot',
                            compress: 'zstd', vmid: '', node: '', mailnotification: 'always', mailto: ''
                        });
                        // Reload backup jobs
                        const backupRes = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/backup`);
                        if(backupRes && backupRes.ok) setBackupJobs(await backupRes.json());
                    }else{
                        const err = await res.json();
                        alert(err.error || 'Failed');
                    }
                } catch(e) {
                    console.error(e);
                }
            };

            // #207: update existing backup job
            const updateBackupJob = async () => {
                if (!editBackupJob?.id) return;
                try {
                    const jobData = { ...editBackupJob };
                    const jobId = jobData.id;
                    delete jobData.id; delete jobData.type;
                    // handle vmid
                    if (!jobData.vmid || jobData.vmid === '' || jobData.vmid === 'all') {
                        jobData.all = 1;
                        delete jobData.vmid;
                    }
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/datacenter/backup/${jobId}`, {
                        method: 'PUT', credentials: 'include',
                        headers: { ...authHeaders, 'Content-Type': 'application/json' },
                        body: JSON.stringify(jobData)
                    });
                    if (res.ok) {
                        setEditBackupJob(null);
                        const r = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/backup`);
                        if (r && r.ok) setBackupJobs(await r.json());
                        addToast(t('backupJobUpdated') || 'Backup job updated', 'success');
                    } else {
                        const err = await res.json().catch(() => ({}));
                        addToast(err.error || 'Failed to update', 'error');
                    }
                } catch (e) { addToast('Error: ' + e.message, 'error'); }
            };

            // NS: ZFS Replication CRUD - Issue #103
            // NS: unified replication CRUD - handles both ZFS native and snapshot-based
            const createReplicationJob = async () => {
                if (!newReplication.vmid || !newReplication.target) return;
                setReplLoading(true);
                try {
                    if (replType === 'zfs') {
                        // ZFS native via Proxmox API
                        const payload = {
                            vmid: parseInt(newReplication.vmid),
                            target: newReplication.target,
                            schedule: newReplication.schedule || '*/15',
                        };
                        if (newReplication.rate) payload.rate = parseInt(newReplication.rate);
                        if (newReplication.comment) payload.comment = newReplication.comment;

                        const res = await fetch(`${API_URL}/clusters/${clusterId}/replication`, {
                            method: 'POST', credentials: 'include',
                            headers: { ...authHeaders, 'Content-Type': 'application/json' },
                            body: JSON.stringify(payload)
                        });
                        if (res.ok) {
                            setShowAddReplication(false);
                            setNewReplication({ vmid: '', target: '', schedule: '*/15', rate: '', comment: '', target_storage: '', target_vmid: '' });
                            addToast(t('replicationJobCreated'), 'success');
                            refreshReplication();
                        } else {
                            const err = await res.json().catch(() => ({}));
                            addToast(err.error || 'Failed to create replication job', 'error');
                        }
                    } else {
                        // snapshot-based via PegaProx DB
                        const selectedVm = replVms.find(v => String(v.vmid) === String(newReplication.vmid));
                        const payload = {
                            source_cluster: clusterId,
                            target_cluster: clusterId,  // same cluster
                            vmid: parseInt(newReplication.vmid),
                            vm_type: selectedVm?.type || 'qemu',
                            target_node: newReplication.target,
                            target_storage: newReplication.target_storage || '',
                            schedule: newReplication.schedule || '*/15',
                            retention: 1,  // keep one replica
                            // #552 - optional pinned replica VMID (else PVE nextid)
                            target_vmid: newReplication.target_vmid ? parseInt(newReplication.target_vmid, 10) : null,
                            // #174 - opt-in incremental (rbd/zfs ship only the snapshot delta;
                            // engine falls back to full if disks aren't rbd/zfs on both sides)
                            mode: newReplication.mode || 'full',
                        };
                        const res = await fetch(`${API_URL}/cross-cluster-replications`, {
                            method: 'POST', credentials: 'include',
                            headers: { ...authHeaders, 'Content-Type': 'application/json' },
                            body: JSON.stringify(payload)
                        });
                        if (res.ok) {
                            setShowAddReplication(false);
                            setNewReplication({ vmid: '', target: '', schedule: '*/15', rate: '', comment: '', target_storage: '', target_vmid: '' });
                            addToast(t('replicationJobCreated'), 'success');
                            refreshReplication();
                        } else {
                            const err = await res.json().catch(() => ({}));
                            addToast(err.error || 'Failed', 'error');
                        }
                    }
                } catch(e) {
                    console.error('replication create err:', e);
                    addToast('Connection error', 'error');
                }
                setReplLoading(false);
            };

            // delete ZFS native job
            const deleteReplicationJob = async (jobId) => {
                if (!confirm(t('confirmDeleteReplication') || `Delete replication job ${jobId}?`)) return;
                try {
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/replication/${jobId}`, {
                        method: 'DELETE', credentials: 'include',
                        headers: { ...authHeaders, 'Content-Type': 'application/json' },
                        body: JSON.stringify({ keep: false })
                    });
                    if (res.ok) {
                        addToast(t('replicationDeleted'), 'success');
                        setReplicationJobs(prev => prev.filter(j => j.id !== jobId));
                    } else {
                        const err = await res.json().catch(() => ({}));
                        addToast(err.error || 'Delete failed', 'error');
                    }
                } catch(e) { console.error(e); }
            };

            // delete snapshot-based job
            const deleteSnapshotReplJob = async (jobId) => {
                if (!confirm(t('confirmDeleteReplication') || `Delete replication job ${jobId}?`)) return;
                // #552 - optionally also remove the replica VM on the target node
                const alsoDeleteTarget = confirm(t('confirmDeleteXReplTarget') || 'Also delete the replicated VM on the target? OK = remove the replica VM, Cancel = keep it.');
                try {
                    // MK #564 — explicit choice; omitting it let the stored delete_target
                    // flag override "keep replica" and wedge the job on a failed teardown.
                    const res = await fetch(`${API_URL}/cross-cluster-replications/${jobId}?delete_target=${alsoDeleteTarget ? '1' : '0'}`, {
                        method: 'DELETE', credentials: 'include',
                        headers: authHeaders
                    });
                    if (res.ok) {
                        addToast(t('replicationDeleted'), 'success');
                        setSnapshotReplJobs(prev => prev.filter(j => j.id !== jobId));
                    } else {
                        const err = await res.json().catch(() => ({}));
                        addToast(err.error || 'Delete failed', 'error');
                    }
                } catch(e) { console.error(e); }
            };

            const runReplicationNow = async (jobId) => {
                try {
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/replication/${jobId}/run`, {
                        method: 'POST', credentials: 'include',
                        headers: authHeaders
                    });
                    if (res.ok) {
                        addToast(t('replicationStarted'), 'success');
                    } else {
                        const err = await res.json().catch(() => ({}));
                        addToast(err.error || 'Failed', 'error');
                    }
                } catch(e) { console.error(e); }
            };

            // run snapshot repl now
            const runSnapshotReplNow = async (jobId) => {
                try {
                    const res = await fetch(`${API_URL}/cross-cluster-replications/${jobId}/run`, {
                        method: 'POST', credentials: 'include',
                        headers: authHeaders
                    });
                    if (res.ok) {
                        addToast(t('replicationStarted'), 'success');
                    } else {
                        const err = await res.json().catch(() => ({}));
                        addToast(err.error || 'Failed', 'error');
                    }
                } catch(e) { console.error(e); }
            };

            const refreshReplication = async () => {
                const [r1, r2] = await Promise.all([
                    authFetch(`${API_URL}/clusters/${clusterId}/datacenter/replication`),
                    authFetch(`${API_URL}/clusters/${clusterId}/snapshot-replications`)
                ]);
                if (r1?.ok) setReplicationJobs(await r1.json());
                if (r2?.ok) setSnapshotReplJobs(await r2.json());
            };

            const deleteFirewallRule = async (pos) => {
                if(!confirm(t('deleteRuleConfirm'))) return;
                try {
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/datacenter/firewall/rules/${pos}`, { 
                        method: 'DELETE',
                        credentials: 'include',
                        headers: authHeaders
                    });
                    // JB Nov 2026 - Proxmox renumbers what follows, so the rows kept here would point at the wrong rule from now on
                    if (res.ok) {
                        const rulesRes = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/firewall/rules`);
                        if (rulesRes?.ok) setFirewallRules(await rulesRes.json());
                        // no fresh list: pos is the index in the ruleset, so the rules after the deleted one move up by one
                        else setFirewallRules(firewallRules.filter(r => r.pos !== pos).map(r => r.pos > pos ? { ...r, pos: r.pos - 1 } : r));
                    } else {
                        const err = await res.json().catch(() => ({}));
                        addToast(err.error || t('error') || 'Error', 'error');
                    }
                } catch(e) { console.error(e); addToast(t('connectionError'), 'error'); }
            };

            // LW Nov 2026 - the redesigned summary draws from what the dashboard holds: it does not wait for the reads below.
            // Another section still waits for them, with the section list kept so the summary stays one click away
            const crSummary = isCorpRedesigned && !!crDc;
            // LW Dec 2026 - the classic summary of an Incus cluster (#542): no quorum figure, and counts of a guest
            // list that was not read are no zeros
            const dcIncusNoQuorum = !!dcStatus && dcStatus.cluster?.cluster_type === 'incus' && !dcStatus.cluster?.standalone
                && typeof dcStatus.cluster?.quorate !== 'boolean';
            const dcGuestCount = (n) => (dcStatus && dcStatus.guests_unread ? '-' : (n || 0));
            if (loading && crSummary && activeSection !== 'summary' && activeSection !== 'ocfs2') {
                return (
                    <div className="flex gap-0" data-cr-dc-wait="">
                        <div className="corp-subnav" style={{position: 'sticky', top: 0, alignSelf: 'flex-start'}}>
                            {sections.map(section => (
                                <button key={section.id} type="button" onClick={() => setActiveSection(section.id)} title={section.id === 'ocfs2' ? t('ocfs2Title') : undefined}
                                    className={`corp-subnav-item ${activeSection === section.id ? 'active' : ''}`} style={{display: 'flex', alignItems: 'center', gap: 6}}>
                                    <section.icon style={{width: 14, height: 14, flexShrink: 0}} />
                                    <span>{t(section.labelKey)}</span>
                                    {section.badgeKey && <span data-cr-dc-nav-badge={section.id}><CrBadge tone="warning" dot={false}>{t(section.badgeKey)}</CrBadge></span>}
                                </button>
                            ))}
                        </div>
                        <div className="flex-1 flex items-center justify-center h-64">
                            <Icons.RotateCw />
                            <span className="ml-2">{t('loadingDatacenter') || 'Loading datacenter data / Lade Datacenter Daten...'}</span>
                        </div>
                    </div>
                );
            }
            if (loading && !(crSummary && (activeSection === 'summary' || activeSection === 'ocfs2'))) {
                return (
                    <div className="flex items-center justify-center h-64">
                        <Icons.RotateCw />
                        <span className="ml-2">{t('loadingDatacenter') || 'Loading datacenter data / Lade Datacenter Daten...'}</span>
                    </div>
                );
            }

            // LW May 2026 — CRS settings block, rendered in both
            // Datacenter → Options AND Datacenter → Proxmox Native HA.
            // Shares editingOptions / setEditingOptions state so edits in
            // either panel show up in the other immediately; saveOptions
            // remains the single submit path.
            const crsBlock = (
                <div className="border-t border-proxmox-border pt-4">
                    <h4 className="text-sm font-medium text-gray-300 mb-3">{t('crsHeader') || 'Cluster Resource Scheduling (CRS)'}</h4>
                    <div className="grid grid-cols-2 gap-4">
                        <div>
                            <label className="block text-sm text-gray-400 mb-1">{t('crsHaRebalanceOnStart') || 'HA Rebalance on Start'}</label>
                            <select value={editingOptions.crs_ha_rebalance || ''} onChange={e => setEditingOptions({...editingOptions, crs_ha_rebalance: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                <option value="">{t('disabled') || 'Disabled'}</option>
                                <option value="1">{t('crsHaRebalanceOnStartHint') || 'Auto-rebalance HA resources on node start'}</option>
                            </select>
                        </div>
                        <div>
                            <label className="block text-sm text-gray-400 mb-1">
                                {t('crsSchedulingMode') || 'CRS Scheduling Mode'} <span className="text-[10px] text-gray-500">PVE &lt; 9.2</span>
                            </label>
                            <select value={editingOptions.crs_mode || ''} onChange={e => setEditingOptions({...editingOptions, crs_mode: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                <option value="">—</option>
                                <option value="basic">Basic</option>
                                <option value="static">Static</option>
                            </select>
                            <p className="text-[11px] text-gray-500 mt-1">{t('crsSchedulingModeRemoved') || 'Removed from schema in PVE 9.2 — backend silently drops the field on 9.2+ clusters so the rest of the form still saves.'}</p>
                        </div>
                    </div>
                    <div className="mt-4 pt-3 border-t border-proxmox-border/50">
                        <p className="text-xs text-gray-500 mb-2">
                            {t('crsAutoRebalanceTuning') || 'Auto-Rebalance tuning'} <span className="text-[10px] text-orange-400">PVE 9.2+</span>
                        </p>
                        <div className="grid grid-cols-2 gap-4">
                            <div>
                                <label className="block text-sm text-gray-400 mb-1">{t('crsAutoRebalance') || 'Auto-Rebalance'}</label>
                                <select value={editingOptions.crs_ha_auto_rebalance || ''} onChange={e => setEditingOptions({...editingOptions, crs_ha_auto_rebalance: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                    <option value="">{t('crsAutoRebalanceOff') || 'Disabled (PVE default)'}</option>
                                    <option value="1">{t('crsAutoRebalanceOn') || 'Enabled — CRS rebalances HA resources continuously'}</option>
                                </select>
                            </div>
                            <div>
                                <label className="block text-sm text-gray-400 mb-1">{t('crsMethod') || 'Method'}</label>
                                <select value={editingOptions.crs_ha_auto_rebalance_method || ''} onChange={e => setEditingOptions({...editingOptions, crs_ha_auto_rebalance_method: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                    <option value="">{(t('default') || 'Default') + ' (bruteforce)'}</option>
                                    <option value="bruteforce">bruteforce</option>
                                </select>
                            </div>
                            <div>
                                <label className="block text-sm text-gray-400 mb-1">{t('crsThreshold') || 'Threshold (%)'}</label>
                                <input type="number" min="0" max="100" placeholder="30"
                                    value={editingOptions.crs_ha_auto_rebalance_threshold || ''}
                                    onChange={e => setEditingOptions({...editingOptions, crs_ha_auto_rebalance_threshold: e.target.value})}
                                    className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                <p className="text-[11px] text-gray-500 mt-1">{t('crsThresholdHint') || 'Imbalance threshold before CRS acts. Lower = more aggressive.'}</p>
                            </div>
                            <div>
                                <label className="block text-sm text-gray-400 mb-1">{t('crsMargin') || 'Margin (%)'}</label>
                                <input type="number" min="0" max="100" placeholder="10"
                                    value={editingOptions.crs_ha_auto_rebalance_margin || ''}
                                    onChange={e => setEditingOptions({...editingOptions, crs_ha_auto_rebalance_margin: e.target.value})}
                                    className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                <p className="text-[11px] text-gray-500 mt-1">{t('crsMarginHint') || 'Required improvement margin to justify a move.'}</p>
                            </div>
                            <div>
                                <label className="block text-sm text-gray-400 mb-1">{t('crsHoldDuration') || 'Hold Duration (cycles)'}</label>
                                <input type="number" min="0" placeholder="3"
                                    value={editingOptions.crs_ha_auto_rebalance_hold_duration || ''}
                                    onChange={e => setEditingOptions({...editingOptions, crs_ha_auto_rebalance_hold_duration: e.target.value})}
                                    className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                <p className="text-[11px] text-gray-500 mt-1">{t('crsHoldDurationHint') || 'CRM cycles a VM stays pinned after being placed.'}</p>
                            </div>
                        </div>
                    </div>
                </div>
            );

            return (
                <div className={`flex ${isCorporate ? 'gap-0' : 'gap-6'}`}>
                    {/* Sidebar */}
                    {isCorporate ? (
                        <div className="corp-subnav" style={{position: 'sticky', top: 0, alignSelf: 'flex-start'}}>
                            {sections.map(section => (
                                <button
                                    key={section.id}
                                    onClick={() => setActiveSection(section.id)}
                                    title={section.id === 'ocfs2' ? t('ocfs2Title') : undefined}
                                    data-dc-section={section.id}
                                    className={`corp-subnav-item ${activeSection === section.id ? 'active' : ''}`}
                                    style={{display: 'flex', alignItems: 'center', gap: 6}}
                                >
                                    <section.icon style={{width: 14, height: 14, flexShrink: 0}} />
                                    <span>{t(section.labelKey)}</span>
                                    {section.badgeKey && <span data-cr-dc-nav-badge={section.id}><CrBadge tone="warning" dot={false}>{t(section.badgeKey)}</CrBadge></span>}
                                </button>
                            ))}
                        </div>
                    ) : (
                    <div className="w-48 flex-shrink-0">
                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-3 sticky top-6">
                            <nav className="space-y-1">
                                {sections.map(section => (
                                    <button
                                        key={section.id}
                                        onClick={() => setActiveSection(section.id)}
                                        title={section.id === 'ocfs2' ? t('ocfs2Title') : undefined}
                                        data-dc-section={section.id}
                                        className={`w-full flex items-center gap-2 px-3 py-2 rounded-lg text-sm transition-all ${
                                            activeSection === section.id
                                                ? 'bg-proxmox-orange text-white'
                                                : 'text-gray-400 hover:bg-proxmox-dark hover:text-white'
                                        }`}
                                    >
                                        <section.icon />
                                        {t(section.labelKey)}
                                    </button>
                                ))}
                            </nav>
                        </div>
                    </div>
                    )}

                    {/* Content */}
                    <div className={`flex-1 ${isCorporate ? 'space-y-3 p-3' : 'space-y-6'}${isCorpRedesigned ? ' min-w-0' : ''}`}>
                        {/* LW: Mar 2026 - corporate section header for active section */}
                        {isCorporate && (() => {
                            const sec = sections.find(s => s.id === activeSection);
                            if (!sec) return null;
                            const SIcon = sec.icon;
                            return (
                                <div className="corp-dc-section-header">
                                    <SIcon className="corp-dc-section-icon" style={{width: 16, height: 16}} />
                                    <span className="corp-dc-section-title">{t(sec.labelKey)}</span>
                                </div>
                            );
                        })()}
                        {/* LW Dec 2026 - the pools and the networks of an Incus cluster (#542) */}
                        {activeSection === 'incus-pools' && incusCan(incus, 'storage') && <IncusPoolsPanel key={clusterId} clusterId={clusterId} addToast={addToast} />}
                        {activeSection === 'incus-networks' && incusCan(incus, 'networks') && <IncusNetworksPanel key={clusterId} clusterId={clusterId} addToast={addToast} />}
                        {/* Summary */}
                        {activeSection === 'summary' && crSummary && (
                            <CrBoundary key={clusterId} id="dc-summary">
                                <CrDcSummary clusterId={clusterId} {...crDc} read={crDcRead.current} clusterNodes={clusterNodes} nodesLoading={loading} />
                            </CrBoundary>
                        )}
                        {activeSection === 'summary' && !crSummary && !dcStatus && dcStatusError && (
                            <div className="bg-red-500/10 border border-red-500/30 rounded-xl p-4 text-sm">
                                <div className="text-red-400">{t('dcStatusNotRead') || 'The cluster status could not be read. No figures are shown until a read succeeds.'}</div>
                                {dcStatusError.detail && <div className="text-xs text-gray-400 mt-1">{dcStatusError.detail}</div>}
                            </div>
                        )}
                        {activeSection === 'summary' && !crSummary && dcStatus && (
                            <>
                                <div className="grid grid-cols-2 gap-6">
                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-6">
                                        <h3 className="text-lg font-semibold mb-4 text-green-400">Status</h3>
                                        {/* LW Dec 2026 - an Incus cluster has no corosync quorum (null): not applicable, as Corporate
                                            Redesigned says it, never lost (#542) */}
                                        {dcIncusNoQuorum ? (<>
                                        <div className="flex items-center justify-center" data-dc-quorum="na">
                                            <div className="w-20 h-20 rounded-full flex items-center justify-center bg-gray-500/20 text-gray-400" title={t('crDcQuorumIncusWhy')}>
                                                <Icons.Info />
                                            </div>
                                        </div>
                                        <p className="text-center mt-4 text-sm text-gray-400" data-dc-quorum-line="">
                                            {`${dcStatus.cluster?.name} | ${t('crDcQuorum')}: ${t('crDcNotApplicable')}`}
                                        </p>
                                        <p className="text-center mt-1 text-xs text-gray-500">{t('crDcQuorumIncusWhy')}</p>
                                        </>) : (<>
                                        <div className="flex items-center justify-center">
                                            <div className={`w-20 h-20 rounded-full flex items-center justify-center text-3xl ${dcStatus.cluster?.standalone ? 'bg-blue-500/20 text-blue-400' : dcStatus.cluster?.quorate ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'}`}>
                                                {dcStatus.cluster?.standalone ? '●' : dcStatus.cluster?.quorate ? '✓' : '✗'}
                                            </div>
                                        </div>
                                        <p className="text-center mt-4 text-sm text-gray-400">
                                            {dcStatus.cluster?.standalone
                                                ? `${dcStatus.cluster?.name} | Standalone Node`
                                                : `${dcStatus.cluster?.name} | Quorate: ${dcStatus.cluster?.quorate ? 'Yes' : 'No'}`}
                                        </p>
                                        </>)}
                                    </div>
                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-6">
                                        <h3 className="text-lg font-semibold mb-4">Nodes</h3>
                                        <div className="space-y-3">
                                            <div className="flex justify-between"><span className="text-green-400">● Online</span><span className="font-bold text-xl">{dcStatus.nodes?.online || 0}</span></div>
                                            <div className="flex justify-between"><span className="text-red-400">✗ Offline</span><span className="font-bold text-xl">{dcStatus.nodes?.offline || 0}</span></div>
                                        </div>
                                    </div>
                                </div>

                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-6">
                                    <h3 className="text-lg font-semibold mb-4 text-cyan-400">Guests</h3>
                                    {/* LW Dec 2026 - an instance list that was not read is no cluster without guests (#542) */}
                                    {dcStatus.guests_unread && <p className="text-xs text-gray-400 mb-3" data-dc-guests-unread="">{t('incusGuestsUnread')}</p>}
                                    <div className="grid grid-cols-2 gap-6">
                                        <div>
                                            <h4 className="font-medium mb-3">Virtual Machines</h4>
                                            <div className="space-y-2 text-sm">
                                                <div className="flex justify-between"><span className="text-green-400">● Running</span><span>{dcGuestCount(dcStatus.guests?.vms?.running)}</span></div>
                                                <div className="flex justify-between"><span className="text-gray-400">○ Stopped</span><span>{dcGuestCount(dcStatus.guests?.vms?.stopped)}</span></div>
                                            </div>
                                        </div>
                                        <div>
                                            <h4 className="font-medium mb-3">{dcStatus.cluster?.cluster_type === 'incus' ? t('containers') : 'LXC Container'}</h4>
                                            <div className="space-y-2 text-sm">
                                                <div className="flex justify-between"><span className="text-green-400">● Running</span><span>{dcGuestCount(dcStatus.guests?.containers?.running)}</span></div>
                                                <div className="flex justify-between"><span className="text-gray-400">○ Stopped</span><span>{dcGuestCount(dcStatus.guests?.containers?.stopped)}</span></div>
                                            </div>
                                        </div>
                                    </div>
                                </div>

                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-6">
                                    <h3 className="text-lg font-semibold mb-4 text-yellow-400">Resources</h3>
                                    <div className="grid grid-cols-3 gap-6">
                                        {['cpu', 'memory', 'storage'].map(type => (
                                            <div key={type} className="text-center">
                                                <h4 className="font-medium mb-3 capitalize">{type}</h4>
                                                <div className="text-3xl font-bold text-blue-400">{dcStatus.resources?.[type]?.percent || 0}%</div>
                                                <p className="text-xs text-gray-500 mt-2">
                                                    {type === 'cpu' ? `${dcStatus.resources?.cpu?.total || 0} CPU(s)` : formatBytes(dcStatus.resources?.[type]?.total)}
                                                </p>
                                            </div>
                                        ))}
                                    </div>
                                </div>
                            </>
                        )}

                        {/* Cluster Nodes */}
                        {activeSection === 'cluster' && (
                            <div className="space-y-4">
                                {/* Cluster Information Card */}
                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                    <div className="p-4 border-b border-proxmox-border">
                                        <h3 className="font-semibold flex items-center gap-2">
                                            <Icons.Info />
                                            Cluster Information
                                        </h3>
                                    </div>
                                    <div className="p-4 grid grid-cols-1 md:grid-cols-2 gap-4">
                                        <div>
                                            <label className="block text-xs text-gray-500 mb-1">Cluster Name</label>
                                            <div className="flex items-center gap-2">
                                                <input 
                                                    readOnly 
                                                    value={joinInfo?.cluster_name || dcStatus?.cluster?.name || 'Loading...'} 
                                                    className="flex-1 bg-proxmox-dark border border-proxmox-border rounded px-3 py-2 font-mono text-sm"
                                                />
                                                <button 
                                                    onClick={() => navigator.clipboard.writeText(joinInfo?.cluster_name || dcStatus?.cluster?.name || '')}
                                                    className="p-2 bg-proxmox-dark hover:bg-proxmox-border rounded transition-colors"
                                                    title="Copy"
                                                >
                                                    <Icons.Copy />
                                                </button>
                                            </div>
                                        </div>
                                        <div>
                                            <label className="block text-xs text-gray-500 mb-1">Cluster IP / Join Address</label>
                                            <div className="flex items-center gap-2">
                                                <input 
                                                    readOnly 
                                                    value={joinInfo?.preferred_node || clusterNodes[0]?.ring0_addr || clusterNodes[0]?.ip || 'Loading...'} 
                                                    className="flex-1 bg-proxmox-dark border border-proxmox-border rounded px-3 py-2 font-mono text-sm"
                                                />
                                                <button 
                                                    onClick={() => navigator.clipboard.writeText(joinInfo?.preferred_node || clusterNodes[0]?.ring0_addr || '')}
                                                    className="p-2 bg-proxmox-dark hover:bg-proxmox-border rounded transition-colors"
                                                    title="Copy"
                                                >
                                                    <Icons.Copy />
                                                </button>
                                            </div>
                                        </div>
                                        <div className="md:col-span-2">
                                            <label className="block text-xs text-gray-500 mb-1">Fingerprint</label>
                                            <div className="flex items-center gap-2">
                                                <textarea 
                                                    readOnly 
                                                    value={joinInfo?.fingerprint || 'Loading... (If empty, run "pvecm status" on a node)'} 
                                                    className="flex-1 bg-proxmox-dark border border-proxmox-border rounded px-3 py-2 font-mono text-xs h-16 resize-none"
                                                />
                                                <button 
                                                    onClick={() => navigator.clipboard.writeText(joinInfo?.fingerprint || '')}
                                                    className="p-2 bg-proxmox-dark hover:bg-proxmox-border rounded transition-colors self-start"
                                                    title="Copy"
                                                >
                                                    <Icons.Copy />
                                                </button>
                                            </div>
                                        </div>
                                        {joinInfo?.nodelist && joinInfo.nodelist.length > 0 && (
                                            <div className="md:col-span-2">
                                                <label className="block text-xs text-gray-500 mb-1">Available Join Nodes</label>
                                                <div className="flex flex-wrap gap-2">
                                                    {joinInfo.nodelist.map((node, idx) => (
                                                        <div key={idx} className="px-3 py-1.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-sm font-mono">
                                                            {node.name}: {node.ring0_addr || node.pve_addr}
                                                        </div>
                                                    ))}
                                                </div>
                                            </div>
                                        )}
                                    </div>
                                    <div className="px-4 pb-4">
                                        <p className="text-xs text-gray-500">
                                            {t('nodeJoinHint') || 'To add a new node, run on the new node:'} <code className="bg-proxmox-dark px-1 rounded">pvecm add {joinInfo?.preferred_node || clusterNodes[0]?.ring0_addr || 'IP'}</code>
                                        </p>
                                    </div>
                                </div>

                                {/* Cluster Nodes Table */}
                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                    <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                        <h3 className="font-semibold">Cluster Nodes</h3>
                                        <div className="flex items-center gap-3">
                                            <span className="text-sm text-gray-400">{(clusterNodes || []).length} Node(s)</span>
                                            <button onClick={() => setShowNodeJoinWizard(true)} className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm text-white"><Icons.Plus className="w-4 h-4" />Add Node</button>
                                        </div>
                                    </div>
                                    <table className="w-full">
                                        <thead className="bg-proxmox-dark">
                                            <tr>
                                                <th className="text-left p-3 text-sm text-gray-400">Nodename</th>
                                                <th className="text-left p-3 text-sm text-gray-400">ID</th>
                                                <th className="text-left p-3 text-sm text-gray-400">Votes</th>
                                                <th className="text-left p-3 text-sm text-gray-400">Ring 0 Address</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {(clusterNodes || []).map((node, idx) => (
                                                <tr key={idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                    <td className="p-3 font-medium">{node.name}</td>
                                                    <td className="p-3">{node.nodeid}</td>
                                                    <td className="p-3">{node.quorum_votes || 1}</td>
                                                    <td className="p-3 font-mono text-sm">{node.ring0_addr || node.ip || '-'}</td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        )}
                        
                        
                        {/* Options */}
                        {activeSection === 'options' && (
                            <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                    <h3 className="font-semibold">Datacenter Options</h3>
                                    <button onClick={() => {
                                        if (!showEditOptions) {
                                            // MK: Parse complex options when opening edit form
                                            setEditingOptions(parseOptionsForEdit(dcOptions));
                                        }
                                        setShowEditOptions(!showEditOptions);
                                    }} className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-border rounded-lg text-sm">
                                        <Icons.Edit /> Edit
                                    </button>
                                </div>
                                {showEditOptions ? (
                                    <div className="p-4 space-y-4">
                                        <div className="grid grid-cols-2 gap-4">
                                            {/* Basic Settings */}
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">Keyboard Layout</label>
                                                <select value={editingOptions.keyboard || 'de'} onChange={e => setEditingOptions({...editingOptions, keyboard: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                    <option value="de">German (de)</option>
                                                    <option value="de-ch">German (Swiss)</option>
                                                    <option value="en-us">English (US)</option>
                                                    <option value="en-gb">English (GB)</option>
                                                    <option value="fr">French</option>
                                                    <option value="fr-ch">French (Swiss)</option>
                                                    <option value="es">Spanish</option>
                                                    <option value="it">Italian</option>
                                                    <option value="nl">Dutch</option>
                                                    <option value="pl">Polish</option>
                                                    <option value="pt">Portuguese</option>
                                                    <option value="pt-br">Portuguese (Brazil)</option>
                                                    <option value="ru">Russian</option>
                                                    <option value="ja">Japanese</option>
                                                    <option value="sv">Swedish</option>
                                                    <option value="no">Norwegian</option>
                                                    <option value="da">Danish</option>
                                                    <option value="fi">Finnish</option>
                                                    <option value="tr">Turkish</option>
                                                </select>
                                            </div>
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">Console Viewer</label>
                                                <select value={editingOptions.console || ''} onChange={e => setEditingOptions({...editingOptions, console: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                    <option value="">Default (xterm.js)</option>
                                                    <option value="xtermjs">xterm.js</option>
                                                    <option value="html5">noVNC</option>
                                                    <option value="vv">SPICE (virt-viewer)</option>
                                                </select>
                                            </div>
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">HTTP Proxy</label>
                                                <input value={editingOptions.http_proxy || ''} onChange={e => setEditingOptions({...editingOptions, http_proxy: e.target.value})} placeholder="http://proxy:port" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                            </div>
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">Email from address</label>
                                                <input value={editingOptions.email_from || ''} onChange={e => setEditingOptions({...editingOptions, email_from: e.target.value})} placeholder="root@$hostname" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                            </div>
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">MAC address prefix</label>
                                                <input value={editingOptions.mac_prefix || ''} onChange={e => setEditingOptions({...editingOptions, mac_prefix: e.target.value})} placeholder="BC:24:11" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                            </div>
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">Max Workers/bulk-action</label>
                                                <input type="number" min="1" max="64" value={editingOptions.max_workers || 4} onChange={e => setEditingOptions({...editingOptions, max_workers: parseInt(e.target.value) || 4})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                            </div>
                                        </div>
                                        
                                        {/* Migration Settings */}
                                        <div className="border-t border-proxmox-border pt-4">
                                            <h4 className="text-sm font-medium text-gray-300 mb-3">Migration Settings</h4>
                                            <div className="grid grid-cols-2 gap-4">
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Migration Type</label>
                                                    <select value={editingOptions.migration_type || ''} onChange={e => setEditingOptions({...editingOptions, migration_type: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                        <option value="">Default (secure)</option>
                                                        <option value="secure">Secure (encrypted)</option>
                                                        <option value="insecure">Insecure (faster)</option>
                                                    </select>
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Migration Network</label>
                                                    <input value={editingOptions.migration_network || ''} onChange={e => setEditingOptions({...editingOptions, migration_network: e.target.value})} placeholder="e.g. 10.0.0.0/24" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                                    <span className="text-xs text-gray-500">CIDR network for migration traffic</span>
                                                </div>
                                            </div>
                                        </div>
                                        
                                        {/* HA Settings */}
                                        <div className="border-t border-proxmox-border pt-4">
                                            <h4 className="text-sm font-medium text-gray-300 mb-3">HA Settings</h4>
                                            <div className="grid grid-cols-2 gap-4">
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Shutdown Policy</label>
                                                    <select value={editingOptions.ha_shutdown_policy || ''} onChange={e => setEditingOptions({...editingOptions, ha_shutdown_policy: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                        <option value="">Default (conditional)</option>
                                                        <option value="freeze">Freeze - keep resources frozen on shutdown</option>
                                                        <option value="failover">Failover - migrate to other node</option>
                                                        <option value="migrate">Migrate - always migrate</option>
                                                        <option value="conditional">Conditional - migrate if possible</option>
                                                    </select>
                                                </div>
                                            </div>
                                        </div>
                                        
                                        {crsBlock /* LW May 2026 — shared with 'ha' section */}

                                        {/* VMID Range */}
                                        <div className="border-t border-proxmox-border pt-4">
                                            <h4 className="text-sm font-medium text-gray-300 mb-3">Next Free VMID Range</h4>
                                            <div className="grid grid-cols-2 gap-4">
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Lower Bound</label>
                                                    <input type="number" min="100" max="999999999" value={editingOptions.next_id_lower || 100} onChange={e => setEditingOptions({...editingOptions, next_id_lower: parseInt(e.target.value) || 100})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Upper Bound</label>
                                                    <input type="number" min="100" max="999999999" value={editingOptions.next_id_upper || 999999999} onChange={e => setEditingOptions({...editingOptions, next_id_upper: parseInt(e.target.value) || 999999999})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                </div>
                                            </div>
                                        </div>
                                        
                                        {/* Bandwidth Limits */}
                                        <div className="border-t border-proxmox-border pt-4">
                                            <h4 className="text-sm font-medium text-gray-300 mb-3">Bandwidth Limits (MiB/s, 0 = unlimited)</h4>
                                            <div className="grid grid-cols-3 gap-4">
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Clone</label>
                                                    <input type="number" min="0" value={editingOptions.bwlimit_clone || ''} onChange={e => setEditingOptions({...editingOptions, bwlimit_clone: e.target.value})} placeholder="0" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Migration</label>
                                                    <input type="number" min="0" value={editingOptions.bwlimit_migration || ''} onChange={e => setEditingOptions({...editingOptions, bwlimit_migration: e.target.value})} placeholder="0" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Move</label>
                                                    <input type="number" min="0" value={editingOptions.bwlimit_move || ''} onChange={e => setEditingOptions({...editingOptions, bwlimit_move: e.target.value})} placeholder="0" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Restore</label>
                                                    <input type="number" min="0" value={editingOptions.bwlimit_restore || ''} onChange={e => setEditingOptions({...editingOptions, bwlimit_restore: e.target.value})} placeholder="0" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Default</label>
                                                    <input type="number" min="0" value={editingOptions.bwlimit_default || ''} onChange={e => setEditingOptions({...editingOptions, bwlimit_default: e.target.value})} placeholder="0" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                </div>
                                            </div>
                                        </div>
                                        
                                        {/* Tags */}
                                        <div className="border-t border-proxmox-border pt-4">
                                            <h4 className="text-sm font-medium text-gray-300 mb-3">Tag Settings</h4>
                                            <div className="grid grid-cols-2 gap-4">
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">User Tag Access</label>
                                                    <select value={editingOptions.user_tag_access || 'free'} onChange={e => setEditingOptions({...editingOptions, user_tag_access: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                        <option value="free">Free - users can create any tags</option>
                                                        <option value="existing">Existing - only use existing tags</option>
                                                        <option value="list">List - only use registered tags</option>
                                                        <option value="none">None - no tag editing allowed</option>
                                                    </select>
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Registered Tags</label>
                                                    <input value={editingOptions.registered_tags || ''} onChange={e => setEditingOptions({...editingOptions, registered_tags: e.target.value})} placeholder="tag1;tag2;tag3" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                    <span className="text-xs text-gray-500">Semicolon-separated list of allowed tags</span>
                                                </div>
                                            </div>
                                        </div>
                                        
                                        {/* Tag Style */}
                                        <div className="border-t border-proxmox-border pt-4">
                                            <h4 className="text-sm font-medium text-gray-300 mb-3">Tag Style Override</h4>
                                            <div className="grid grid-cols-3 gap-4">
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Shape</label>
                                                    <select value={editingOptions.tag_style_shape || ''} onChange={e => setEditingOptions({...editingOptions, tag_style_shape: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                        <option value="">Default</option>
                                                        <option value="full">Full</option>
                                                        <option value="circle">Circle</option>
                                                        <option value="dense">Dense</option>
                                                        <option value="none">None</option>
                                                    </select>
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Color Mode</label>
                                                    <select value={editingOptions.tag_style_color_map || ''} onChange={e => setEditingOptions({...editingOptions, tag_style_color_map: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                        <option value="">Default</option>
                                                        <option value="auto">Auto - generate from tag name</option>
                                                    </select>
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Ordering</label>
                                                    <select value={editingOptions.tag_style_ordering || ''} onChange={e => setEditingOptions({...editingOptions, tag_style_ordering: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                        <option value="">Default (config)</option>
                                                        <option value="config">Config order</option>
                                                        <option value="alphabetical">Alphabetical</option>
                                                    </select>
                                                </div>
                                            </div>
                                        </div>
                                        
                                        <div className="flex gap-2 pt-4 border-t border-proxmox-border">
                                            <button onClick={saveOptions} className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm">{t('save')}</button>
                                            <button onClick={() => setShowEditOptions(false)} className="px-4 py-2 bg-proxmox-dark hover:bg-proxmox-border rounded-lg text-sm">{t('cancel')}</button>
                                        </div>
                                    </div>
                                ) : (
                                    <table className="w-full">
                                        <tbody>
                                            {(() => {
                                                // MK: Helper to safely format values - API sometimes returns objects
                                                const formatVal = (val, fallback = 'Default') => {
                                                    if (val === null || val === undefined || val === '') return fallback;
                                                    if (typeof val === 'object') {
                                                        // Convert object to readable string
                                                        return Object.entries(val).map(([k,v]) => `${k}: ${v}`).join(', ') || fallback;
                                                    }
                                                    return String(val);
                                                };
                                                return [
                                                    ['Keyboard Layout', formatVal(dcOptions.keyboard, 'German (de)')],
                                                    ['HTTP proxy', formatVal(dcOptions.http_proxy, 'none')],
                                                    ['Console Viewer', formatVal(dcOptions.console, 'Default (xterm.js)')],
                                                    ['Email from address', formatVal(dcOptions.email_from, 'root@$hostname')],
                                                    ['MAC address prefix', formatVal(dcOptions.mac_prefix, 'BC:24:11')],
                                                    ['Migration Settings', formatVal(dcOptions.migration, 'Default')],
                                                    ['HA Settings', formatVal(dcOptions.ha, 'Default')],
                                                    ['Cluster Resource Scheduling', formatVal(dcOptions.crs, 'Default')],
                                                    ['U2F Settings', formatVal(dcOptions.u2f, 'None')],
                                                    ['WebAuthn Settings', formatVal(dcOptions.webauthn, 'None')],
                                                    ['Bandwidth Limits', formatVal(dcOptions.bwlimit, 'None')],
                                                    ['Maximal Workers/bulk-action', formatVal(dcOptions.max_workers, '4')],
                                                    ['Next Free VMID Range', formatVal(dcOptions['next-id'], 'Default')],
                                                    ['Tag Style Override', formatVal(dcOptions['tag-style'], 'No Overrides')],
                                                    ['User Tag Access', formatVal(dcOptions['user-tag-access'], 'Mode: free')],
                                                    ['Registered Tags', formatVal(dcOptions['registered-tags'], 'No Registered Tags')],
                                                ].map(([key, value], idx) => (
                                                    <tr key={idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/30">
                                                        <td className="p-3 text-gray-400 w-1/3">{key}</td>
                                                        <td className="p-3">{value}</td>
                                                    </tr>
                                                ));
                                            })()}
                                        </tbody>
                                    </table>
                                )}
                            </div>
                        )}

                        {/* Storage */}
                        {activeSection === 'storage' && (
                            <div className={isCorporate ? 'space-y-2' : 'space-y-4'}>
                                {/* LW Dec 2026 - the redesign lists storage.cfg in a kit table */}
                                {isCorpRedesigned && (
                                    <CrBoundary key={clusterId} id="dc-storage">
                                        <CrDcStorage rows={storage} managed={ocfs2Managed} unread={ocfs2Unread}
                                            cetraIds={cetraIds} onCetraRemove={cetraMay.remove ? (sid) => cetraRm.open(sid) : null}
                                            onRefresh={refreshStorage} onAdd={() => setShowAddStorage(true)}
                                            onEdit={s => { setNewStorage({ ...s, enabled: !s.disable }); setShowAddStorage(true); }}
                                            onDelete={deleteStorage} onOpenOcfs2={ocView ? () => setActiveSection('ocfs2') : null} />
                                        {cetraShown && <CrDcCetrafs st={cetra} gate={cetraMay} rm={cetraRm} scripts={cetraScripts} />}
                                        <CrDcCetraRemove rm={cetraRm} />
                                        <CrDcMultipath status={multipathStatus} loading={multipathLoading} stale={multipathFailed} onRefresh={readMultipath} onSetup={openMultipathSetup} />
                                    </CrBoundary>
                                )}
                                {/* NS: corporate storage cards variant */}
                                {isCorporate && !isCorpRedesigned && (
                                    <div style={{background: 'var(--corp-header-bg)', border: '1px solid var(--corp-border-medium)'}}>
                                        <div className="flex justify-between items-center" style={{padding: '6px 12px', borderBottom: '1px solid var(--corp-divider)'}}>
                                            <span className="text-[12px] font-medium" style={{color: 'var(--corp-text-secondary)'}}>Storage Configuration</span>
                                            <div className="flex gap-1">
                                                <button onClick={refreshStorage} className="corp-action-btn" title="Refresh"><Icons.RefreshCw style={{width: 14, height: 14}} /></button>
                                                <button onClick={() => setShowAddStorage(true)} className="corp-action-btn" style={{color: 'var(--corp-accent)'}} title={t('add')}><Icons.Plus style={{width: 14, height: 14}} /></button>
                                            </div>
                                        </div>
                                        {(!storage || storage.length === 0) ? (
                                            <div className="p-4 text-center text-[12px]" style={{color: 'var(--corp-text-muted)'}}>No storage configured</div>
                                        ) : storage.map((s, idx) => {
                                            const isShared = s.shared || ['nfs', 'cifs', 'rbd', 'cephfs', 'iscsi', 'pbs', 'starlvm', 'cetrafs'].includes(s.type);
                                            const typeColor = isShared ? {bg: 'rgba(73,175,217,0.12)', color: '#49afd9'} : s.type === 'lvm' || s.type === 'lvmthin' || s.type === 'zfspool' ? {bg: 'rgba(155,89,182,0.12)', color: '#9b59b6'} : {bg: 'rgba(114,139,154,0.12)', color: '#728b9a'};
                                            return (
                                                <div key={idx} className="corp-storage-card">
                                                    <span className={`w-2 h-2 rounded-full flex-shrink-0 ${s.disable ? 'bg-gray-500' : 'bg-green-500'}`}></span>
                                                    <span className="font-medium text-[13px] w-28 truncate" style={{color: 'var(--color-text)'}}>{s.storage}</span>
                                                    <span className="corp-storage-type-badge" style={{background: typeColor.bg, color: typeColor.color, border: `1px solid ${typeColor.color}33`}}>{s.type}</span>
                                                    {isShared && <span className="corp-storage-type-badge" style={{background: 'rgba(96,181,21,0.1)', color: '#60b515', border: '1px solid rgba(96,181,21,0.2)'}}>shared</span>}
                                                    <span className="text-[11px] flex-1 truncate" style={{color: 'var(--corp-text-muted)'}}>{s.path || s.server || s.pool || s.portal || s.export || ''}</span>
                                                    <div className="flex gap-0.5 ml-auto">
                                                        <button onClick={() => { setNewStorage({...s, enabled: !s.disable}); setShowAddStorage(true); }} className="corp-action-btn" title="Edit"><Icons.Cog style={{width: 13, height: 13}} /></button>
                                                        {ocfs2Managed(s.storage) ? (
                                                            <span className="corp-action-btn" title={t('ocfs2DeleteInPanel')} data-ocfs2-managed={s.storage}><Icons.Lock style={{width: 13, height: 13}} /></span>
                                                        ) : ocfs2Unread(s.storage) ? (
                                                            <span className="corp-action-btn" title={t('ocfs2DeleteUnread')} data-ocfs2-unread={s.storage} style={{opacity: 0.4, cursor: 'not-allowed'}}><Icons.Trash style={{width: 13, height: 13}} /></span>
                                                        ) : (
                                                            <button onClick={() => deleteStorage(s.storage)} className="corp-action-btn danger" title={t('delete')}><Icons.Trash style={{width: 13, height: 13}} /></button>
                                                        )}
                                                    </div>
                                                </div>
                                            );
                                        })}
                                    </div>
                                )}
                                {!isCorporate && (
                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                    <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                        <h3 className="font-semibold flex items-center gap-2">
                                            <Icons.HardDrive />
                                            Storage Configuration
                                        </h3>
                                        <div className="flex gap-2">
                                            <button 
                                                onClick={refreshStorage} 
                                                className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover border border-proxmox-border rounded-lg text-sm transition-colors"
                                                title="Refresh storage list"
                                            >
                                                <Icons.RefreshCw />
                                            </button>
                                            <button onClick={() => setShowAddStorage(true)} className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm text-white transition-colors">
                                                <Icons.Plus /> {t('add')}
                                            </button>
                                        </div>
                                    </div>
                                    <div className="overflow-x-auto">
                                        <table className="w-full">
                                            <thead className="bg-proxmox-dark">
                                                <tr>
                                                    <th className="text-left p-3 text-sm text-gray-400">ID</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('type')}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Content</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Path/Server</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('nodes')}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Shared</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('status')}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400"></th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {(!storage || storage.length === 0) ? (
                                                    <tr><td colSpan="8" className="p-8 text-center text-gray-500">No storage configured</td></tr>
                                                ) : storage.map((s, idx) => (
                                                    <tr key={idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                        <td className="p-3">
                                                            <div className="flex items-center gap-2">
                                                                <span className={`w-2 h-2 rounded-full ${s.disable ? 'bg-gray-500' : 'bg-green-500'}`}></span>
                                                                <span className="font-medium text-white">{s.storage}</span>
                                                            </div>
                                                        </td>
                                                        <td className="p-3">
                                                            <span className="px-2 py-0.5 bg-proxmox-dark rounded text-xs text-gray-300">
                                                                {s.type}
                                                            </span>
                                                            {s.type === 'cetrafs' && <span className="ml-1"><CetraBadge /></span>}
                                                            {cetraManaged(s.storage) && <span className="ml-1"><CetraBadge ds /></span>}
                                                        </td>
                                                        <td className="p-3 text-sm text-gray-400 max-w-48">
                                                            <div className="flex flex-wrap gap-1">
                                                                {(s.content || '').split(',').map((c, i) => (
                                                                    <span key={i} className="px-1.5 py-0.5 bg-blue-500/20 text-blue-400 rounded text-xs">
                                                                        {c.trim()}
                                                                    </span>
                                                                ))}
                                                            </div>
                                                        </td>
                                                        <td className="p-3 font-mono text-sm text-gray-400 max-w-40 truncate">
                                                            {s.path || s.server || s.pool || s.portal || s.export || (s.type === 'cetrafs' && (s['cetrafs-device'] || s.base)) || '-'}
                                                        </td>
                                                        <td className="p-3 text-sm text-gray-400">
                                                            {s.nodes ? (() => {
                                                                const nodeList = s.nodes.split(',').map(n => n.trim());
                                                                const show = nodeList.slice(0, 2);
                                                                const rest = nodeList.length - show.length;
                                                                return <span>{show.join(', ')}{rest > 0 && <span className="text-xs text-gray-500 ml-1 cursor-help" title={nodeList.join(', ')}>+{rest} more</span>}</span>;
                                                            })() : <span className="text-gray-500 italic">All</span>}
                                                        </td>
                                                        <td className="p-3">
                                                            {s.shared || s.type === 'cetrafs' ? (
                                                                <span className="text-green-400">✓</span>
                                                            ) : (
                                                                <span className="text-gray-500">-</span>
                                                            )}
                                                        </td>
                                                        <td className="p-3">
                                                            {s.disable ? (
                                                                <span className="px-2 py-0.5 bg-red-500/20 text-red-400 rounded text-xs">{t('disabled')}</span>
                                                            ) : (
                                                                <span className="px-2 py-0.5 bg-green-500/20 text-green-400 rounded text-xs">{t('enabled')}</span>
                                                            )}
                                                        </td>
                                                        <td className="p-3">
                                                            <div className="flex gap-1">
                                                                {/* LW Dec 2026 - a cetrafs datastore keeps its nodes, path and mount check: not edited here, as in Corporate */}
                                                                {cetraManaged(s.storage) ? (
                                                                    <span className="p-1.5 text-gray-500 opacity-50 cursor-not-allowed" title={t('cetraEditNo')} data-cetra-ds-edit={s.storage}>
                                                                        <Icons.Cog />
                                                                    </span>
                                                                ) : (
                                                                <button 
                                                                    onClick={() => {
                                                                        setNewStorage({...s, enabled: !s.disable});
                                                                        setShowAddStorage(true);
                                                                    }}
                                                                    className="p-1.5 hover:bg-blue-500/20 rounded text-blue-400 transition-colors" 
                                                                    title="Edit"
                                                                >
                                                                    <Icons.Cog />
                                                                </button>
                                                                )}
                                                                {ocfs2Managed(s.storage) ? (
                                                                    <span className="p-1.5 text-gray-500" title={t('ocfs2DeleteInPanel')} data-ocfs2-managed={s.storage}>
                                                                        <Icons.Lock />
                                                                    </span>
                                                                ) : ocfs2Unread(s.storage) ? (
                                                                    <span className="p-1.5 text-gray-500 opacity-50 cursor-not-allowed" title={t('ocfs2DeleteUnread')} data-ocfs2-unread={s.storage}>
                                                                        <Icons.Trash />
                                                                    </span>
                                                                ) : (
                                                                    <button
                                                                        onClick={() => deleteStorage(s.storage)}
                                                                        className="p-1.5 hover:bg-red-500/20 rounded text-red-400 transition-colors"
                                                                        title={cetraManaged(s.storage) ? t(cetraMay.remove ? 'cetraRemove' : 'cetraNeedsRemove') : t('delete')}
                                                                        data-cetra-ds-remove={cetraManaged(s.storage) ? s.storage : undefined}
                                                                    >
                                                                        <Icons.Trash />
                                                                    </button>
                                                                )}
                                                            </div>
                                                        </td>
                                                    </tr>
                                                ))}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>
                                )}

                                {/* LW Dec 2026 - only while the cluster has a cetrafs storage or the status was asked for */}
                                {!isCorporate && cetraShown && <CetrafsStatusPanel st={cetra} gate={cetraMay} rm={cetraRm} />}
                                {!isCorporate && <CetraRemoveDialog rm={cetraRm} />}

                                {/* Multipath Easy Setup */}
                                {!isCorpRedesigned && (
                                <div className={isCorporate ? '' : 'bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden'} style={isCorporate ? {background: 'var(--corp-header-bg)', border: '1px solid var(--corp-border-medium)'} : undefined}>
                                    <div className={isCorporate ? 'flex justify-between items-center' : 'p-4 border-b border-proxmox-border flex justify-between items-center'} style={isCorporate ? {padding: '6px 12px', borderBottom: '1px solid var(--corp-divider)'} : undefined}>
                                        <h3 className={isCorporate ? 'text-[12px] font-medium flex items-center gap-2' : 'font-semibold flex items-center gap-2'} style={isCorporate ? {color: 'var(--corp-text-secondary)'} : undefined}>
                                            <Icons.Layers className="text-purple-400" />
                                            Multipath Redundancy
                                        </h3>
                                        <div className="flex gap-2">
                                            <button
                                                onClick={readMultipath}
                                                className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover border border-proxmox-border rounded-lg text-sm"
                                            >
                                                <Icons.RefreshCw className={multipathLoading ? 'animate-spin' : ''} />
                                                {t('refresh')}
                                            </button>
                                            <button
                                                onClick={openMultipathSetup}
                                                className="flex items-center gap-2 px-3 py-1.5 bg-purple-600 hover:bg-purple-700 rounded-lg text-sm"
                                            >
                                                <Icons.Zap /> Easy Setup
                                            </button>
                                        </div>
                                    </div>
                                    <div className="p-4">
                                        {!multipathStatus ? (
                                            <div className="text-center text-gray-500 py-4">
                                                <p>Click refresh to check multipath status across all nodes.</p>
                                                <p className="text-xs mt-2">Multipath provides redundant SAN/iSCSI connectivity for high availability.</p>
                                            </div>
                                        ) : (
                                            <div className="space-y-4">
                                                {/* Summary */}
                                                <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
                                                    <div className="bg-proxmox-dark rounded-lg p-3 text-center">
                                                        <div className="text-2xl font-bold">{multipathStatus.summary?.nodes_with_multipath || 0}</div>
                                                        <div className="text-xs text-gray-400">Nodes with Multipath</div>
                                                    </div>
                                                    <div className="bg-proxmox-dark rounded-lg p-3 text-center">
                                                        <div className="text-2xl font-bold">{multipathStatus.summary?.total_devices || 0}</div>
                                                        <div className="text-xs text-gray-400">Total Devices</div>
                                                    </div>
                                                    <div className="bg-proxmox-dark rounded-lg p-3 text-center">
                                                        <div className="text-2xl font-bold text-green-400">{multipathStatus.summary?.healthy_devices || 0}</div>
                                                        <div className="text-xs text-gray-400">Healthy</div>
                                                    </div>
                                                    <div className="bg-proxmox-dark rounded-lg p-3 text-center">
                                                        <div className="text-2xl font-bold text-yellow-400">{multipathStatus.summary?.degraded_devices || 0}</div>
                                                        <div className="text-xs text-gray-400">Degraded</div>
                                                    </div>
                                                    <div className="bg-proxmox-dark rounded-lg p-3 text-center">
                                                        <div className="text-2xl font-bold text-red-400">{multipathStatus.summary?.failed_devices || 0}</div>
                                                        <div className="text-xs text-gray-400">Failed</div>
                                                    </div>
                                                </div>
                                                {(multipathStatus.name_conflicts || []).length > 0 && (
                                                    <div className="text-xs text-yellow-400 bg-yellow-500/10 border border-yellow-500/30 rounded-lg p-2">
                                                        {t('mpNameConflict').replace('{names}', () => multipathStatus.name_conflicts.join(', '))}
                                                    </div>
                                                )}

                                                {/* Per-Node Status */}
                                                {Object.entries(multipathStatus.nodes || {}).map(([nodeName, nodeData]) => (
                                                    <div key={nodeName} className="bg-proxmox-dark rounded-lg p-3">
                                                        <div className="flex items-center justify-between mb-2">
                                                            <span className="font-medium flex items-center gap-2">
                                                                <Icons.Server className="w-4 h-4" />
                                                                {nodeName}
                                                            </span>
                                                            <div className="flex items-center gap-2">
                                                                {nodeData.managed_by_pve && (
                                                                    <span className="px-2 py-0.5 bg-blue-500/20 text-blue-400 rounded text-xs" title={t('mpManagedByPveHint')}>{t('mpManagedByPve')}</span>
                                                                )}
                                                                {/* LW Nov 2026 - a node that did not answer is unknown, not "not installed"; one whose
                                                                    maps could not be read is no green "running" over an empty device list either */}
                                                                {nodeData.state === 'unknown' ? (
                                                                    <span className="px-2 py-0.5 bg-gray-500/20 text-gray-400 rounded text-xs">{t('mpNoAnswer')}</span>
                                                                ) : nodeData.state === 'error' ? (
                                                                    <span className="px-2 py-0.5 bg-red-500/20 text-red-400 rounded text-xs">{t('mpNotReadable')}</span>
                                                                ) : nodeData.running ? (
                                                                    <span className="px-2 py-0.5 bg-green-500/20 text-green-400 rounded text-xs">multipathd running</span>
                                                                ) : nodeData.installed ? (
                                                                    <span className="px-2 py-0.5 bg-yellow-500/20 text-yellow-400 rounded text-xs">installed but stopped</span>
                                                                ) : (
                                                                    <span className="px-2 py-0.5 bg-gray-500/20 text-gray-400 rounded text-xs">not installed</span>
                                                                )}
                                                            </div>
                                                        </div>
                                                        {nodeData.devices && nodeData.devices.length > 0 && (
                                                            <div className="mt-2 space-y-1">
                                                                {nodeData.devices.map((dev, idx) => (
                                                                    <div key={idx} className="flex items-center justify-between text-sm bg-proxmox-card/50 rounded px-2 py-1">
                                                                        <span className="flex items-baseline gap-2 min-w-0">
                                                                            <span className="font-mono text-purple-400">/dev/mapper/{dev.name}</span>
                                                                            {dev.wwid && <span className="font-mono text-xs text-gray-500 truncate" title={dev.by_id || dev.wwid}>{t('mpWwid')} {dev.wwid}</span>}
                                                                        </span>
                                                                        <div className="flex items-center gap-3">
                                                                            <span className="text-gray-400">{dev.size_gb} GB</span>
                                                                            <span className={`px-2 py-0.5 rounded text-xs ${
                                                                                dev.status === 'healthy' ? 'bg-green-500/20 text-green-400' :
                                                                                dev.status === 'degraded' ? 'bg-yellow-500/20 text-yellow-400' :
                                                                                'bg-red-500/20 text-red-400'
                                                                            }`}>
                                                                                {dev.active_paths}/{dev.total_paths} paths
                                                                            </span>
                                                                        </div>
                                                                    </div>
                                                                ))}
                                                            </div>
                                                        )}
                                                        {nodeData.error && (
                                                            <div className="text-xs text-red-400 mt-1">{nodeData.error}</div>
                                                        )}
                                                    </div>
                                                ))}
                                            </div>
                                        )}
                                    </div>
                                </div>
                                )}

                                {/* LW Nov 2026 - OCFS2 shared datastores live in Corporate Redesigned (its own entry); the other layouts say where */}
                                {!isCorpRedesigned && (
                                    <p className="text-xs text-gray-400" data-ocfs2-hint="">{t('ocfs2OnlyInRedesign')}</p>
                                )}

                                {/* Multipath Easy Setup Modal */}
                                {showMultipathSetup && (
                                    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-2xl max-h-[90vh] overflow-y-auto">
                                            <div className="flex justify-between items-center p-4 border-b border-proxmox-border">
                                                <h3 className="text-lg font-semibold flex items-center gap-2">
                                                    <Icons.Zap className="text-purple-400" />
                                                    Multipath Easy Setup
                                                </h3>
                                                <button onClick={() => setShowMultipathSetup(false)} className="text-gray-400 hover:text-white">
                                                    <Icons.X />
                                                </button>
                                            </div>
                                            <div className="p-4 space-y-4">
                                                <div className="bg-blue-500/10 border border-blue-500/30 rounded-lg p-3 text-sm">
                                                    <p className="text-blue-400 font-medium mb-1">What this does:</p>
                                                    <ul className="text-gray-300 text-xs space-y-1 list-disc list-inside">
                                                        <li>{t('mpWhatInstall')}</li>
                                                        <li>{t('mpWhatConfig')}</li>
                                                        <li>{t('mpWhatPve')}</li>
                                                        <li>Enables and starts multipathd service</li>
                                                        <li>Scans for existing multipath devices</li>
                                                    </ul>
                                                    <p className="text-green-400 text-xs mt-2">
                                                        ✓ Once active, all future iSCSI/FC connections automatically use multipath!
                                                    </p>
                                                </div>

                                                {/* Node Status Summary */}
                                                {multipathStatus && (
                                                    <div className="bg-proxmox-dark rounded-lg p-3">
                                                        <p className="text-sm font-medium mb-2">Current Node Status:</p>
                                                        <div className="grid grid-cols-2 md:grid-cols-3 gap-2 text-xs">
                                                            {Object.entries(multipathStatus.nodes || {}).map(([nodeName, nodeData]) => (
                                                                <div key={nodeName} className="flex items-center gap-2">
                                                                    <span className={`w-2 h-2 rounded-full ${nodeData.running ? 'bg-green-500' : nodeData.installed ? 'bg-yellow-500' : nodeData.running == null ? 'bg-red-500' : 'bg-gray-500'}`}></span>
                                                                    <span>{nodeName}</span>
                                                                    <span className="text-gray-500">
                                                                        {nodeData.running ? '(active)' : nodeData.installed ? '(stopped)'
                                                                            : nodeData.running == null ? `(${nodeData.state === 'unknown' ? t('mpNoAnswer') : t('mpNotReadable')})` : '(not installed)'}
                                                                    </span>
                                                                    {nodeData.managed_by_pve && <span className="text-blue-400">{t('mpManagedByPve')}</span>}
                                                                </div>
                                                            ))}
                                                        </div>
                                                    </div>
                                                )}

                                                {/* Node Selection */}
                                                <div className="bg-proxmox-dark rounded-lg p-3">
                                                    <div className="flex items-center justify-between mb-2">
                                                        <p className="text-sm font-medium">Target Nodes</p>
                                                        <button
                                                            onClick={() => {
                                                                if (multipathSelectedNodes === null) {
                                                                    // Switch to manual: start with all selected
                                                                    const allNodes = (clusterNodes || []).filter(n => n.online !== 0).map(n => n.node || n.name);
                                                                    setMultipathSelectedNodes(allNodes);
                                                                } else {
                                                                    setMultipathSelectedNodes(null);
                                                                }
                                                            }}
                                                            className="text-xs text-purple-400 hover:text-purple-300"
                                                        >
                                                            {multipathSelectedNodes === null ? 'Select individual nodes' : 'Select all nodes'}
                                                        </button>
                                                    </div>
                                                    {multipathSelectedNodes === null ? (
                                                        <p className="text-xs text-gray-400">All {(clusterNodes || []).filter(n => n.online !== 0).length} online nodes will be configured.</p>
                                                    ) : (
                                                        <div className="space-y-1">
                                                            {(clusterNodes || []).filter(n => n.online !== 0).map(n => {
                                                                const name = n.node || n.name;
                                                                const isSelected = multipathSelectedNodes.includes(name);
                                                                const nodeStatus = multipathStatus?.nodes?.[name];
                                                                return (
                                                                    <label key={name} className={`flex items-center gap-2 px-2 py-1.5 rounded cursor-pointer hover:bg-proxmox-hover ${isSelected ? 'bg-purple-500/10' : ''}`}>
                                                                        <input
                                                                            type="checkbox"
                                                                            checked={isSelected}
                                                                            onChange={() => {
                                                                                setMultipathSelectedNodes(prev =>
                                                                                    isSelected ? prev.filter(x => x !== name) : [...prev, name]
                                                                                );
                                                                            }}
                                                                            className="accent-purple-500"
                                                                        />
                                                                        <Icons.Server className="w-3 h-3 text-gray-400" />
                                                                        <span className="text-sm">{name}</span>
                                                                        {nodeStatus && (
                                                                            <span className={`text-xs ml-auto ${nodeStatus.running ? 'text-green-500' : nodeStatus.installed ? 'text-yellow-500' : nodeStatus.running == null ? 'text-red-400' : 'text-gray-500'}`}>
                                                                                {nodeStatus.managed_by_pve ? `${t('mpManagedByPve')} · ` : ''}
                                                                                {nodeStatus.running ? 'active' : nodeStatus.installed ? 'stopped'
                                                                                    : nodeStatus.running == null ? (nodeStatus.state === 'unknown' ? t('mpNoAnswer') : t('mpNotReadable')) : 'not installed'}
                                                                            </span>
                                                                        )}
                                                                    </label>
                                                                );
                                                            })}
                                                            {multipathSelectedNodes.length === 0 && (
                                                                <p className="text-xs text-yellow-400 mt-1">Select at least one node</p>
                                                            )}
                                                        </div>
                                                    )}
                                                </div>

                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-2">Storage Vendor</label>
                                                    <select
                                                        value={multipathSetupData.vendor}
                                                        onChange={e => setMultipathSetupData({...multipathSetupData, vendor: e.target.value})}
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                    >
                                                        <option value="default">Default (Generic) - Works with most storage</option>
                                                        <option value="netapp">NetApp - ONTAP, E-Series, SolidFire</option>
                                                        <option value="emc">Dell EMC - VNX, Unity, PowerStore, XtremIO</option>
                                                        <option value="hpe">HPE - 3PAR, Primera, Nimble, MSA</option>
                                                        <option value="pure">Pure Storage - FlashArray, FlashBlade</option>
                                                        <option value="dell">Dell - Compellent, EqualLogic, PowerVault</option>
                                                    </select>
                                                </div>

                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-2">Load Balancing Policy</label>
                                                    <select
                                                        value={multipathSetupData.policy}
                                                        onChange={e => setMultipathSetupData({...multipathSetupData, policy: e.target.value})}
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                    >
                                                        <option value="service-time">Service Time (Recommended)</option>
                                                        <option value="round-robin">Round Robin</option>
                                                        <option value="queue-length">Queue Length</option>
                                                    </select>
                                                    <div className="text-xs text-gray-500 mt-2 space-y-1">
                                                        {multipathSetupData.policy === 'service-time' && (
                                                            <p>📊 <strong>Service Time:</strong> Routes I/O to the path with the shortest estimated service time. Best for mixed workloads - automatically adapts to path latency.</p>
                                                        )}
                                                        {multipathSetupData.policy === 'round-robin' && (
                                                            <p>🔄 <strong>Round Robin:</strong> Distributes I/O evenly across all paths in rotation. Good for symmetric active/active arrays with equal path performance.</p>
                                                        )}
                                                        {multipathSetupData.policy === 'queue-length' && (
                                                            <p>📋 <strong>Queue Length:</strong> Routes I/O to the path with the fewest pending requests. Good for paths with different throughput capabilities.</p>
                                                        )}
                                                    </div>
                                                </div>

                                                <div>
                                                    <label className="flex items-center gap-2 cursor-pointer">
                                                        <input
                                                            type="checkbox"
                                                            checked={multipathSetupData.skipExistingConfig !== true}
                                                            onChange={e => setMultipathSetupData({...multipathSetupData, skipExistingConfig: !e.target.checked})}
                                                            className="w-4 h-4 rounded"
                                                        />
                                                        <span className="text-sm">Write multipath.conf (uncheck to keep existing config)</span>
                                                    </label>
                                                    <p className="text-xs text-gray-500 mt-1 ml-6">
                                                        {t('mpKeepExistingHint')}
                                                    </p>
                                                </div>

                                                <div>
                                                    <label className="flex items-start gap-2 cursor-pointer">
                                                        <input
                                                            type="checkbox"
                                                            checked={multipathSetupData.allow_package_install === true}
                                                            onChange={e => setMultipathSetupData({...multipathSetupData, allow_package_install: e.target.checked})}
                                                            className="w-4 h-4 rounded mt-0.5"
                                                            data-multipath-allow-packages
                                                        />
                                                        <span className="text-sm">{t('mpAllowInstall')}</span>
                                                    </label>
                                                    <p className="text-xs text-gray-500 mt-1 ml-6">
                                                        {t('mpAllowInstallHint')}
                                                    </p>
                                                </div>

                                                {multipathSetupResult && (
                                                    <div className={`rounded-lg p-3 ${multipathSetupResult.success ? 'bg-green-500/10 border border-green-500/30' : 'bg-red-500/10 border border-red-500/30'}`}>
                                                        <p className={`font-medium ${multipathSetupResult.success ? 'text-green-400' : 'text-red-400'}`}>
                                                            {multipathSetupResult.success ? '✓ Setup completed successfully!' : '✗ Setup had errors'}
                                                        </p>
                                                        {multipathSetupResult.error && (
                                                            <p className="text-red-400 text-sm mt-1">{multipathSetupResult.error}</p>
                                                        )}
                                                        <div className="mt-2 space-y-1 text-xs">
                                                            {multipathSetupResult.results?.map((r, idx) => (
                                                                <div key={idx} className="py-1">
                                                                    <div className="flex items-center gap-2">
                                                                        <span className={r.success ? 'text-green-400' : 'text-red-400'}>
                                                                            {r.success ? '✓' : '✗'}
                                                                        </span>
                                                                        <span className="font-medium">{r.node}</span>
                                                                        {r.managed_by_pve ? (
                                                                            <span className="px-1.5 py-0.5 bg-blue-500/20 text-blue-400 rounded">{t('mpManagedByPve')}</span>
                                                                        ) : r.skipped_config && <span className="text-yellow-400">(config preserved)</span>}
                                                                        {r.code === 'package_missing' && <span className="px-1.5 py-0.5 bg-yellow-500/20 text-yellow-400 rounded">{t('mpPackageMissing')}</span>}
                                                                        {r.code === 'sudo_refused' && <span className="px-1.5 py-0.5 bg-red-500/20 text-red-400 rounded">{t('mpSudoRefused')}</span>}
                                                                    </div>
                                                                    {r.managed_by_pve && <p className="text-blue-300 text-xs ml-5 mt-0.5">{t('mpManagedByPveHint')}</p>}
                                                                    {r.error && <p className="text-red-400 text-xs ml-5 mt-0.5">{r.error}</p>}
                                                                    {(r.steps || []).filter(s => s.action === 'config' && s.backup).map((s, bi) => (
                                                                        <p key={bi} className="text-gray-400 text-xs ml-5 mt-0.5 font-mono">{t('mpBackupKept').replace('{path}', () => s.backup)}</p>
                                                                    ))}
                                                                    {r.steps && r.steps.length > 0 && !r.success && (
                                                                        <div className="ml-5 mt-1 space-y-0.5 text-gray-500">
                                                                            {r.steps.map((step, si) => (
                                                                                <div key={si} className="flex items-center gap-1">
                                                                                    <span className={step.success ? 'text-green-600' : 'text-red-500'}>{step.success ? '✓' : '✗'}</span>
                                                                                    <span>{step.action}</span>
                                                                                    {step.output && !step.success && <span className="text-red-500/70 truncate max-w-md">- {typeof step.output === 'string' ? step.output.substring(0, 150) : ''}</span>}
                                                                                </div>
                                                                            ))}
                                                                        </div>
                                                                    )}
                                                                </div>
                                                            ))}
                                                        </div>
                                                        {multipathSetupResult.success && (
                                                            <p className="text-green-400 text-xs mt-2">
                                                                ✓ New iSCSI/FC LUNs will automatically use multipath redundancy!
                                                            </p>
                                                        )}
                                                    </div>
                                                )}
                                            </div>
                                            <div className="flex justify-between items-center gap-3 p-4 border-t border-proxmox-border">
                                                <div className="text-xs text-gray-500">
                                                    {multipathSelectedNodes === null 
                                                        ? `Deploys to all ${(clusterNodes || []).filter(n => n.online !== 0).length} online nodes`
                                                        : `Deploys to ${multipathSelectedNodes.length} selected node${multipathSelectedNodes.length !== 1 ? 's' : ''}`
                                                    }
                                                </div>
                                                <div className="flex gap-3">
                                                    <button
                                                        onClick={() => { setShowMultipathSetup(false); setMultipathSetupResult(null); setMultipathSelectedNodes(null); }}
                                                        className="px-4 py-2 bg-proxmox-border hover:bg-proxmox-hover rounded-lg"
                                                    >
                                                        {t('cancel')}
                                                    </button>
                                                    <button
                                                        onClick={async () => {
                                                            const targetNodes = multipathSelectedNodes !== null
                                                                ? multipathSelectedNodes
                                                                : (clusterNodes || []).filter(n => n.online !== 0).map(n => n.node || n.name);
                                                            if (targetNodes.length === 0) {
                                                                addToast('No nodes selected', 'error');
                                                                return;
                                                            }
                                                            setMultipathSetupResult(null);
                                                            addToast(`Starting multipath setup on ${targetNodes.length} node${targetNodes.length !== 1 ? 's' : ''}...`, 'info');
                                                            try {
                                                                const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/multipath/setup`, {
                                                                    method: 'POST',
                                                                    headers: { 'Content-Type': 'application/json' },
                                                                    body: JSON.stringify({
                                                                        ...multipathSetupData,
                                                                        nodes: targetNodes
                                                                    })
                                                                });
                                                                const data = await res.json();
                                                                if (!res.ok && !data.results) {
                                                                    // API returned error before reaching nodes (e.g. missing credentials)
                                                                    setMultipathSetupResult({ success: false, error: data.error || `Server error (${res.status})`, results: [] });
                                                                    addToast(data.error || 'Setup failed', 'error');
                                                                } else {
                                                                    setMultipathSetupResult(data);
                                                                    if (data.success) {
                                                                        addToast('Multipath setup completed!', 'success');
                                                                        // Wait a moment for services to stabilize, then refresh status
                                                                        addToast('Refreshing multipath status...', 'info');
                                                                        await new Promise(r => setTimeout(r, 2000));
                                                                        try {
                                                                            const statusRes = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/multipath/status`);
                                                                            if (statusRes.ok) {
                                                                                const statusData = await statusRes.json();
                                                                                setMultipathStatus(statusData);
                                                                                const running = statusData.summary?.nodes_with_multipath || 0;
                                                                                const total = statusData.summary?.total_nodes || 0;
                                                                                addToast(`Multipath active on ${running}/${total} nodes`, running === total ? 'success' : 'warning');
                                                                            }
                                                                        } catch (e) {
                                                                            console.error('Status refresh failed:', e);
                                                                        }
                                                                    } else {
                                                                        addToast(data.error || 'Multipath setup completed with errors', data.error ? 'error' : 'warning');
                                                                    }
                                                                }
                                                            } catch (e) {
                                                                addToast('Setup failed: ' + e.message, 'error');
                                                            }
                                                        }}
                                                        className="px-4 py-2 bg-purple-600 hover:bg-purple-700 rounded-lg flex items-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
                                                        disabled={multipathSelectedNodes !== null && multipathSelectedNodes.length === 0}
                                                    >
                                                        <Icons.Zap className="w-4 h-4" />
                                                        {multipathSelectedNodes === null 
                                                            ? 'Deploy to All Nodes'
                                                            : `Deploy to ${multipathSelectedNodes.length} Node${multipathSelectedNodes.length !== 1 ? 's' : ''}`
                                                        }
                                                    </button>
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                )}

                                {/* Add Storage Modal */}
                                {showAddStorage && (
                                    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" onClick={() => { setShowAddStorage(false); setNewStorage(ns => (ns && ns.experimental_ack ? { ...ns, experimental_ack: false } : ns)); setCetraAdd(a => (a.busy ? a : { busy: false, fail: null })); }}>
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-2xl max-h-[90vh] overflow-y-auto" onClick={e => e.stopPropagation()}>
                                            <div className="flex justify-between items-center p-4 border-b border-proxmox-border sticky top-0 bg-proxmox-card z-10">
                                                <h3 className="text-lg font-semibold flex items-center gap-2">
                                                    <Icons.HardDrive />
                                                    {newStorage.storage && newStorage.type !== 'cetrafs' ? `Edit: ${newStorage.storage}` : `Add: ${storageTypes.find(s => s.id === newStorage.type)?.label || 'Storage'}`}
                                                </h3>
                                                <button onClick={() => { setShowAddStorage(false); setNewStorage(ns => (ns && ns.experimental_ack ? { ...ns, experimental_ack: false } : ns)); setCetraAdd(a => (a.busy ? a : { busy: false, fail: null })); }} className="p-1.5 hover:bg-proxmox-dark rounded-lg transition-colors"><Icons.X /></button>
                                            </div>
                                            
                                            {/* Storage Type Selection */}
                                            <div className="p-4 border-b border-proxmox-border">
                                                <label className="block text-sm text-gray-400 mb-2">Type</label>
                                                <div className="grid grid-cols-5 gap-2">
                                                    {storageTypes.map(st => (
                                                        <button key={st.id} onClick={() => {
                                                            const base = {type: st.id, storage: '', content: 'images,rootdir', enabled: true};
                                                            // LW: starlvm only makes sense as shared block storage — default shared on
                                                            if (st.id === 'starlvm') base.shared = true;
                                                            // cetrafs: the defaults of the server, the acknowledgement asked again for every new form
                                                            if (st.id === 'cetrafs') {
                                                                Object.assign(base, { content: 'images', experimental_ack: false, device: '', snapshot_mode: 'qcow2', preallocation: 'metadata', nodes: '' });
                                                                setCetraWizSeq(n => n + 1);
                                                            }
                                                            setCetraAdd(a => (a.busy ? a : { busy: false, fail: null }));
                                                            setNewStorage(base);
                                                            setScanResults([]); // Clear scan results when type changes
                                                        }}
                                                            className={`p-2 rounded-lg border text-xs flex flex-col items-center gap-1 ${newStorage.type === st.id ? 'border-proxmox-orange bg-proxmox-orange/20' : 'border-proxmox-border hover:bg-proxmox-dark'}`}>
                                                            <span className="text-lg">{st.icon}</span> {st.label}
                                                            {st.experimental && <CetraBadge />}
                                                        </button>
                                                    ))}
                                                </div>
                                            </div>

                                            <div className="p-4 space-y-4">
                                                {/* Common Fields; the cetrafs wizard asks for its id in its last step and picks its nodes in its first */}
                                                {newStorage.type !== 'cetrafs' && <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">ID *</label>
                                                        <input value={newStorage.storage || ''} onChange={e => setNewStorage({...newStorage, storage: e.target.value})} placeholder="storage-name" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Nodes</label>
                                                        <select value={newStorage.nodes || ''} onChange={e => setNewStorage({...newStorage, nodes: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                            <option value="">All (No restrictions)</option>
                                                            {(clusterNodes || []).map(n => <option key={n.name} value={n.name}>{n.name}</option>)}
                                                        </select>
                                                    </div>
                                                </div>}

                                                {newStorage.type === 'cetrafs' && (
                                                    <CetrafsAddWizard key={cetraWizSeq} value={newStorage} set={setNewStorage} storages={storage} nodes={clusterNodes}
                                                        clusterId={clusterId} fetcher={authFetch} addToast={addToast} gate={cetraMay} st={cetra} onAdd={createCetrafs}
                                                        onCancel={closeAddStorage} outcome={cetraAdd} />
                                                )}

                                                {/* iSCSI Fields */}
                                                {newStorage.type === 'iscsi' && (
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Portal *</label>
                                                            <div className="flex gap-2">
                                                                <input value={newStorage.portal || ''} onChange={e => setNewStorage({...newStorage, portal: e.target.value})} placeholder="192.168.1.100" className="flex-1 bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                                                <button 
                                                                    onClick={() => scanStorage('iscsi')} 
                                                                    disabled={!newStorage.portal || scanning}
                                                                    className="px-3 py-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded text-sm whitespace-nowrap"
                                                                >
                                                                    {scanning ? '...' : 'Scan'}
                                                                </button>
                                                            </div>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Target *</label>
                                                            {scanResults.length > 0 && newStorage.type === 'iscsi' ? (
                                                                <select 
                                                                    value={newStorage.target || ''} 
                                                                    onChange={e => setNewStorage({...newStorage, target: e.target.value})} 
                                                                    className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono"
                                                                >
                                                                    <option value="">Select target...</option>
                                                                    {scanResults.map((r, i) => (
                                                                        <option key={i} value={r.target}>{r.target}</option>
                                                                    ))}
                                                                </select>
                                                            ) : (
                                                                <input value={newStorage.target || ''} onChange={e => setNewStorage({...newStorage, target: e.target.value})} placeholder="iqn.2024..." className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                                            )}
                                                        </div>
                                                        <div className="flex items-center gap-4 col-span-2">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.enabled !== false} onChange={e => setNewStorage({...newStorage, enabled: e.target.checked})} className="rounded" /> Enable
                                                            </label>
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.comstar_tg || false} onChange={e => setNewStorage({...newStorage, comstar_tg: e.target.checked})} className="rounded" /> Use LUNs directly
                                                            </label>
                                                        </div>
                                                    </div>
                                                )}

                                                {/* LVM Fields */}
                                                {newStorage.type === 'lvm' && (
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Base storage (for Shared LVM)</label>
                                                            <select value={newStorage.baseStorage || ''} onChange={e => {
                                                                const baseStorage = e.target.value;
                                                                // NS: If base storage is selected, it becomes shared automatically
                                                                setNewStorage({...newStorage, baseStorage, base: '', shared: baseStorage ? true : newStorage.shared});
                                                                // Clear scan results when base changes
                                                                setScanResults([]);
                                                            }} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                <option value="">Existing volume groups (local)</option>
                                                                {storage.filter(s => s.type === 'iscsi').map(s => <option key={s.storage} value={s.storage}>iSCSI: {s.storage}</option>)}
                                                            </select>
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.enabled !== false} onChange={e => setNewStorage({...newStorage, enabled: e.target.checked})} className="rounded" /> Enable
                                                            </label>
                                                        </div>
                                                        
                                                        {/* Shared LVM Info */}
                                                        {newStorage.baseStorage && (
                                                            <div className="col-span-2 p-3 bg-blue-900/30 border border-blue-500/50 rounded text-sm text-blue-300">
                                                                <strong>Shared LVM:</strong> Select a LUN from "{newStorage.baseStorage}" below. 
                                                                The volume group will be created on or use the selected LUN.
                                                                All cluster nodes must have access to the iSCSI target.
                                                            </div>
                                                        )}
                                                        
                                                        {/* LUN Selection for Shared LVM */}
                                                        {newStorage.baseStorage && (
                                                            <div className="col-span-2">
                                                                <label className="block text-sm text-gray-400 mb-1">Select LUN *</label>
                                                                <div className="flex gap-2">
                                                                    <select 
                                                                        value={newStorage.base || ''} 
                                                                        onChange={e => setNewStorage({...newStorage, base: e.target.value})}
                                                                        className="flex-1 bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono"
                                                                    >
                                                                        <option value="">Select LUN...</option>
                                                                        {/* NS: volid from Proxmox already includes storage name like "iscsi-storage:0.0.0.1.lun-0" */}
                                                                        {scanResults.filter(l => l.volid).map((lun, i) => (
                                                                            <option key={i} value={lun.volid}>
                                                                                {lun.volid} {lun.size ? `(${(lun.size / 1024 / 1024 / 1024).toFixed(1)} GB)` : ''}
                                                                            </option>
                                                                        ))}
                                                                    </select>
                                                                    <button 
                                                                        onClick={async () => {
                                                                            // Fetch LUNs from iSCSI storage
                                                                            setScanning(true);
                                                                            try {
                                                                                const res = await authFetch(`${API_URL}/clusters/${clusterId}/datastores/${newStorage.baseStorage}/content`);
                                                                                if (res?.ok) {
                                                                                    const luns = await res.json();
                                                                                    console.log('LUNs from', newStorage.baseStorage, ':', luns);
                                                                                    setScanResults(luns || []);
                                                                                } else {
                                                                                    addToast('Failed to scan LUNs', 'error');
                                                                                }
                                                                            } catch (e) {
                                                                                console.error('Error fetching LUNs:', e);
                                                                                addToast('Error scanning LUNs', 'error');
                                                                            }
                                                                            setScanning(false);
                                                                        }}
                                                                        disabled={scanning}
                                                                        className="px-3 py-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded text-sm whitespace-nowrap"
                                                                    >
                                                                        {scanning ? '...' : 'Scan LUNs'}
                                                                    </button>
                                                                </div>
                                                                {scanResults.length === 0 && !scanning && (
                                                                    <p className="text-xs text-gray-500 mt-1">Click "Scan LUNs" to discover available LUNs</p>
                                                                )}
                                                                {newStorage.baseStorage && !newStorage.base && scanResults.length > 0 && (
                                                                    <p className="text-xs text-yellow-400 mt-1">⚠️ Select a LUN to continue</p>
                                                                )}
                                                            </div>
                                                        )}
                                                        
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Volume group name *</label>
                                                            <div className="flex gap-2">
                                                                {!newStorage.baseStorage && scanResults.length > 0 && newStorage.type === 'lvm' ? (
                                                                    <select 
                                                                        value={newStorage.vgname || ''} 
                                                                        onChange={e => setNewStorage({...newStorage, vgname: e.target.value})} 
                                                                        className="flex-1 bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                                                    >
                                                                        <option value="">Select VG...</option>
                                                                        {scanResults.filter(r => r.vg).map((r, i) => (
                                                                            <option key={i} value={r.vg}>{r.vg} ({(r.size / 1024 / 1024 / 1024).toFixed(1)} GB)</option>
                                                                        ))}
                                                                    </select>
                                                                ) : (
                                                                    <input 
                                                                        value={newStorage.vgname || ''} 
                                                                        onChange={e => setNewStorage({...newStorage, vgname: e.target.value})} 
                                                                        placeholder={newStorage.baseStorage ? "shared-vg" : "pve"} 
                                                                        className="flex-1 bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" 
                                                                    />
                                                                )}
                                                                {!newStorage.baseStorage && (
                                                                    <button 
                                                                        onClick={() => scanStorage('lvm')} 
                                                                        disabled={scanning}
                                                                        className="px-3 py-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded text-sm whitespace-nowrap"
                                                                    >
                                                                        {scanning ? '...' : 'Scan'}
                                                                    </button>
                                                                )}
                                                            </div>
                                                            {newStorage.baseStorage && !newStorage.vgname && (
                                                                <p className="text-xs text-yellow-400 mt-1">⚠️ Enter a volume group name</p>
                                                            )}
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input 
                                                                    type="checkbox" 
                                                                    checked={newStorage.shared || false} 
                                                                    onChange={e => setNewStorage({...newStorage, shared: e.target.checked})} 
                                                                    disabled={!!newStorage.baseStorage}
                                                                    className="rounded" 
                                                                /> Shared {newStorage.baseStorage && '(auto)'}
                                                            </label>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Content</label>
                                                            <select value={newStorage.content || 'images,rootdir'} onChange={e => setNewStorage({...newStorage, content: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                <option value="images,rootdir">Disk image, Container</option>
                                                                <option value="images">Disk image</option>
                                                                <option value="rootdir">Container</option>
                                                            </select>
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm" title="Wipe disk when deleting volumes (more secure, slower)">
                                                                <input type="checkbox" checked={newStorage.saferemove || false} onChange={e => setNewStorage({...newStorage, saferemove: e.target.checked})} className="rounded" /> Wipe on Delete
                                                            </label>
                                                        </div>
                                                        
                                                        {/* Snapshot as Volume Chain - PVE 9+ Feature for LVM */}
                                                        <div className="col-span-2 p-3 bg-proxmox-dark border border-proxmox-border rounded">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input 
                                                                    type="checkbox" 
                                                                    checked={newStorage['snapshot-as-volume-chain'] || false} 
                                                                    onChange={e => setNewStorage({...newStorage, 'snapshot-as-volume-chain': e.target.checked})} 
                                                                    className="rounded" 
                                                                />
                                                                <span className="font-medium">Snapshot as Volume Chain</span>
                                                                <span className="text-xs px-1.5 py-0.5 bg-green-600/30 text-green-400 rounded">PVE 9+</span>
                                                            </label>
                                                            <p className="text-xs text-gray-500 mt-1 ml-6">
                                                                Uses separate volumes for snapshot data instead of internal LVM snapshots. 
                                                                This provides better performance and compatibility.
                                                            </p>
                                                        </div>
                                                    </div>
                                                )}

                                                {/* StarWind LVM (starlvm) — LW: shared thin-LVM via the StarWind x Proxmox SAN plugin */}
                                                {newStorage.type === 'starlvm' && (
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <div className="col-span-2 p-3 bg-teal-900/30 border border-teal-500/50 rounded text-sm text-teal-200">
                                                            <strong>StarWind shared LVM:</strong> the volume group must already exist on the shared SAN LUN, and the <code>starwind-proxmox-plugin</code> must be installed on every node. Gives thin snapshots + live migration on shared block storage.
                                                        </div>
                                                        <div className="col-span-2 p-3 bg-amber-900/30 border border-amber-500/50 rounded text-xs text-amber-200">
                                                            ⚠️ {t('starwindThirdPartyNote') || 'StarWind LVM is a third-party product by StarWind Software, not part of PegaProx. PegaProx gives no support or warranty for it — for problems, contact StarWind directly:'}{' '}
                                                            <a href="https://www.starwindsoftware.com/" target="_blank" rel="noopener noreferrer" className="underline text-amber-300 hover:text-amber-100">starwindsoftware.com</a>
                                                        </div>
                                                        <div className="col-span-2 flex items-center gap-3 flex-wrap">
                                                            <button type="button" onClick={installStarwindPlugin} disabled={swInstalling}
                                                                className="px-3 py-1.5 text-sm rounded bg-teal-600 hover:bg-teal-700 disabled:opacity-50 flex items-center gap-2">
                                                                {swInstalling ? <Icons.RotateCw className="w-4 h-4 animate-spin" /> : <Icons.Download className="w-4 h-4" />}
                                                                {t('installStarwindPlugin') || 'Install plugin on all nodes'}
                                                            </button>
                                                            <span className="text-xs text-gray-400">{t('installStarwindPluginHint') || 'Installs starwind-proxmox-plugin from the signed StarWind apt repo on every node.'}</span>
                                                        </div>
                                                        {swInstallResult && (
                                                            <div className="col-span-2 text-xs space-y-1 max-h-40 overflow-auto">
                                                                {(swInstallResult.results || []).map(r => (
                                                                    <div key={r.node} className="flex items-center gap-2">
                                                                        <span className={r.success ? 'text-green-400' : 'text-red-400'}>{r.success ? '✓' : '✗'}</span>
                                                                        <span className="font-mono">{r.node}</span>
                                                                        <span className="text-gray-400">{r.success ? (r.already_installed ? (t('alreadyInstalled') || 'already installed') : (t('installed') || 'installed')) : (r.error || '')}</span>
                                                                    </div>
                                                                ))}
                                                            </div>
                                                        )}
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Volume group name *</label>
                                                            <input type="text" value={newStorage.vgname || ''} onChange={e => setNewStorage({...newStorage, vgname: e.target.value})} placeholder="e.g. swvg" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Content</label>
                                                            <select value={newStorage.content || 'images,rootdir'} onChange={e => setNewStorage({...newStorage, content: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                <option value="images,rootdir">Disk image, Container</option>
                                                                <option value="images">Disk image</option>
                                                                <option value="rootdir">Container</option>
                                                            </select>
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.shared !== false} onChange={e => setNewStorage({...newStorage, shared: e.target.checked})} className="rounded" /> Shared
                                                            </label>
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.enabled !== false} onChange={e => setNewStorage({...newStorage, enabled: e.target.checked})} className="rounded" /> Enable
                                                            </label>
                                                        </div>
                                                    </div>
                                                )}

                                                {/* LVM-Thin Fields */}
                                                {newStorage.type === 'lvmthin' && (
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Volume group *</label>
                                                            <div className="flex gap-2">
                                                                {scanResults.length > 0 && newStorage.type === 'lvmthin' && !newStorage.vgname ? (
                                                                    <select 
                                                                        value={newStorage.vgname || ''} 
                                                                        onChange={e => setNewStorage({...newStorage, vgname: e.target.value})} 
                                                                        className="flex-1 bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                                                    >
                                                                        <option value="">Select VG...</option>
                                                                        {scanResults.filter(r => r.vg).map((r, i) => (
                                                                            <option key={i} value={r.vg}>{r.vg}</option>
                                                                        ))}
                                                                    </select>
                                                                ) : (
                                                                    <input value={newStorage.vgname || ''} onChange={e => setNewStorage({...newStorage, vgname: e.target.value})} placeholder="pve" className="flex-1 bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                                )}
                                                                <button 
                                                                    onClick={() => scanStorage('lvm')} 
                                                                    disabled={scanning}
                                                                    className="px-3 py-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded text-sm whitespace-nowrap"
                                                                >
                                                                    {scanning ? '...' : 'Scan VG'}
                                                                </button>
                                                            </div>
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.enabled !== false} onChange={e => setNewStorage({...newStorage, enabled: e.target.checked})} className="rounded" /> Enable
                                                            </label>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Thin Pool *</label>
                                                            <div className="flex gap-2">
                                                                {scanResults.length > 0 && newStorage.vgname && scanResults.some(r => r.lv) ? (
                                                                    <select 
                                                                        value={newStorage.thinpool || ''} 
                                                                        onChange={e => setNewStorage({...newStorage, thinpool: e.target.value})} 
                                                                        className="flex-1 bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                                                    >
                                                                        <option value="">Select pool...</option>
                                                                        {scanResults.filter(r => r.lv).map((r, i) => (
                                                                            <option key={i} value={r.lv}>{r.lv} ({(r.size / 1024 / 1024 / 1024).toFixed(1)} GB, {r.used_percent}% used)</option>
                                                                        ))}
                                                                    </select>
                                                                ) : (
                                                                    <input value={newStorage.thinpool || ''} onChange={e => setNewStorage({...newStorage, thinpool: e.target.value})} placeholder="data" className="flex-1 bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                                )}
                                                                {newStorage.vgname && (
                                                                    <button 
                                                                        onClick={() => scanStorage('lvmthin')} 
                                                                        disabled={scanning || !newStorage.vgname}
                                                                        className="px-3 py-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded text-sm whitespace-nowrap"
                                                                    >
                                                                        {scanning ? '...' : 'Scan'}
                                                                    </button>
                                                                )}
                                                            </div>
                                                        </div>
                                                        <div></div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Content</label>
                                                            <select value={newStorage.content || 'images,rootdir'} onChange={e => setNewStorage({...newStorage, content: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                <option value="images,rootdir">Disk image, Container</option>
                                                                <option value="images">Disk image</option>
                                                                <option value="rootdir">Container</option>
                                                            </select>
                                                        </div>
                                                        <div></div>
                                                        
                                                        {/* Snapshot as Volume Chain - PVE 9+ Feature */}
                                                        <div className="col-span-2 p-3 bg-proxmox-dark border border-proxmox-border rounded">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input 
                                                                    type="checkbox" 
                                                                    checked={newStorage['snapshot-as-volume-chain'] || false} 
                                                                    onChange={e => setNewStorage({...newStorage, 'snapshot-as-volume-chain': e.target.checked})} 
                                                                    className="rounded" 
                                                                />
                                                                <span className="font-medium">Snapshot as Volume Chain</span>
                                                                <span className="text-xs px-1.5 py-0.5 bg-green-600/30 text-green-400 rounded">PVE 9+</span>
                                                            </label>
                                                            <p className="text-xs text-gray-500 mt-1 ml-6">
                                                                Uses separate volumes for snapshot data instead of internal snapshots. 
                                                                Improves performance and allows online snapshots for LVM-thin.
                                                            </p>
                                                        </div>
                                                        
                                                        {/* LVM-thin cannot be shared warning */}
                                                        <div className="col-span-2 p-2 bg-yellow-900/30 border border-yellow-500/50 rounded text-xs text-yellow-300">
                                                            ⚠️ LVM-thin storage cannot be shared between cluster nodes. For shared block storage, use regular LVM on iSCSI or Ceph RBD.
                                                        </div>
                                                    </div>
                                                )}

                                                {/* BTRFS Fields */}
                                                {newStorage.type === 'btrfs' && (
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Path *</label>
                                                            <input value={newStorage.path || ''} onChange={e => setNewStorage({...newStorage, path: e.target.value})} placeholder="/mnt/btrfs" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.enabled !== false} onChange={e => setNewStorage({...newStorage, enabled: e.target.checked})} className="rounded" /> Enable
                                                            </label>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Content</label>
                                                            <select value={newStorage.content || 'images,rootdir'} onChange={e => setNewStorage({...newStorage, content: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                <option value="images,rootdir">Disk image, Container</option>
                                                                <option value="images">Disk image</option>
                                                                <option value="rootdir">Container</option>
                                                            </select>
                                                        </div>
                                                        <div></div>
                                                        <div className="col-span-2 p-3 bg-blue-900/30 border border-blue-500/50 rounded text-sm text-blue-300">
                                                            BTRFS integration is currently a technology preview.
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Preallocation</label>
                                                            <select value={newStorage.preallocation || ''} onChange={e => setNewStorage({...newStorage, preallocation: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                <option value="">Default</option>
                                                                <option value="off">Off</option>
                                                                <option value="metadata">Metadata</option>
                                                                <option value="falloc">Falloc</option>
                                                                <option value="full">Full</option>
                                                            </select>
                                                        </div>
                                                    </div>
                                                )}

                                                {/* NFS Fields */}
                                                {newStorage.type === 'nfs' && (
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Server *</label>
                                                            <div className="flex gap-2">
                                                                <input value={newStorage.server || ''} onChange={e => setNewStorage({...newStorage, server: e.target.value})} placeholder="192.168.1.100" className="flex-1 bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                                                <button 
                                                                    onClick={() => scanStorage('nfs')} 
                                                                    disabled={!newStorage.server || scanning}
                                                                    className="px-3 py-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded text-sm whitespace-nowrap"
                                                                >
                                                                    {scanning ? '...' : 'Scan'}
                                                                </button>
                                                            </div>
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.enabled !== false} onChange={e => setNewStorage({...newStorage, enabled: e.target.checked})} className="rounded" /> Enable
                                                            </label>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Export *</label>
                                                            {scanResults.length > 0 && newStorage.type === 'nfs' ? (
                                                                <select 
                                                                    value={newStorage.export || ''} 
                                                                    onChange={e => setNewStorage({...newStorage, export: e.target.value})} 
                                                                    className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono"
                                                                >
                                                                    <option value="">Select export...</option>
                                                                    {scanResults.map((r, i) => (
                                                                        <option key={i} value={r.path}>{r.path} {r.options ? `(${r.options})` : ''}</option>
                                                                    ))}
                                                                </select>
                                                            ) : (
                                                                <input value={newStorage.export || ''} onChange={e => setNewStorage({...newStorage, export: e.target.value})} placeholder="/export/share" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                                            )}
                                                        </div>
                                                        <div></div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Content</label>
                                                            <select value={newStorage.content || 'images'} onChange={e => setNewStorage({...newStorage, content: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                <option value="images">Disk image</option>
                                                                <option value="images,rootdir">Disk image, Container</option>
                                                                <option value="backup">Backup</option>
                                                                <option value="iso">ISO image</option>
                                                                <option value="vztmpl">Container template</option>
                                                                <option value="snippets">Snippets</option>
                                                            </select>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">NFS Version</label>
                                                            <select value={newStorage.options || ''} onChange={e => setNewStorage({...newStorage, options: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                <option value="">Default</option>
                                                                <option value="vers=3">NFSv3</option>
                                                                <option value="vers=4">NFSv4</option>
                                                                <option value="vers=4.1">NFSv4.1</option>
                                                                <option value="vers=4.2">NFSv4.2</option>
                                                            </select>
                                                        </div>
                                                        <div className="col-span-2 p-3 bg-proxmox-dark border border-proxmox-border rounded">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input 
                                                                    type="checkbox" 
                                                                    checked={newStorage['snapshot-as-volume-chain'] || false} 
                                                                    onChange={e => setNewStorage({...newStorage, 'snapshot-as-volume-chain': e.target.checked})} 
                                                                    className="rounded" 
                                                                />
                                                                <span className="font-medium">Snapshot as Volume Chain</span>
                                                                <span className="text-xs px-1.5 py-0.5 bg-green-600/30 text-green-400 rounded">PVE 9+</span>
                                                            </label>
                                                            <p className="text-xs text-gray-500 mt-1 ml-6">
                                                                Uses separate qcow2 files for snapshot data instead of internal qcow2 snapshots.
                                                            </p>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Preallocation</label>
                                                            <select value={newStorage.preallocation || ''} onChange={e => setNewStorage({...newStorage, preallocation: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                <option value="">Default</option>
                                                                <option value="off">Off</option>
                                                                <option value="metadata">Metadata</option>
                                                                <option value="falloc">Falloc</option>
                                                                <option value="full">Full</option>
                                                            </select>
                                                        </div>
                                                    </div>
                                                )}

                                                {/* SMB/CIFS Fields */}
                                                {newStorage.type === 'cifs' && (
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Server *</label>
                                                            <input value={newStorage.server || ''} onChange={e => setNewStorage({...newStorage, server: e.target.value})} placeholder="192.168.1.100" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.enabled !== false} onChange={e => setNewStorage({...newStorage, enabled: e.target.checked})} className="rounded" /> Enable
                                                            </label>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Username</label>
                                                            <input value={newStorage.username || ''} onChange={e => setNewStorage({...newStorage, username: e.target.value})} placeholder="Guest user" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Content</label>
                                                            <select value={newStorage.content || 'images'} onChange={e => setNewStorage({...newStorage, content: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                <option value="images">Disk image</option>
                                                                <option value="images,rootdir">Disk image, Container</option>
                                                                <option value="backup">Backup</option>
                                                                <option value="iso">ISO image</option>
                                                            </select>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Password</label>
                                                            <input type="password" value={newStorage.password || ''} onChange={e => setNewStorage({...newStorage, password: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Domain</label>
                                                            <input value={newStorage.domain || ''} onChange={e => setNewStorage({...newStorage, domain: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Share *</label>
                                                            <input value={newStorage.share || ''} onChange={e => setNewStorage({...newStorage, share: e.target.value})} placeholder="share-name" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Subdirectory</label>
                                                            <input value={newStorage.subdir || ''} onChange={e => setNewStorage({...newStorage, subdir: e.target.value})} placeholder="/some/path" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Preallocation</label>
                                                            <select value={newStorage.preallocation || ''} onChange={e => setNewStorage({...newStorage, preallocation: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                <option value="">Default</option>
                                                                <option value="off">Off</option>
                                                                <option value="metadata">Metadata</option>
                                                                <option value="full">Full</option>
                                                            </select>
                                                        </div>
                                                        <div className="col-span-2 p-3 bg-proxmox-dark border border-proxmox-border rounded">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input 
                                                                    type="checkbox" 
                                                                    checked={newStorage['snapshot-as-volume-chain'] || false} 
                                                                    onChange={e => setNewStorage({...newStorage, 'snapshot-as-volume-chain': e.target.checked})} 
                                                                    className="rounded" 
                                                                />
                                                                <span className="font-medium">Snapshot as Volume Chain</span>
                                                                <span className="text-xs px-1.5 py-0.5 bg-green-600/30 text-green-400 rounded">PVE 9+</span>
                                                            </label>
                                                            <p className="text-xs text-gray-500 mt-1 ml-6">
                                                                Uses separate qcow2 files for snapshot data instead of internal qcow2 snapshots.
                                                            </p>
                                                        </div>
                                                    </div>
                                                )}

                                                {/* Directory Fields */}
                                                {newStorage.type === 'dir' && (
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Directory *</label>
                                                            <input value={newStorage.path || ''} onChange={e => setNewStorage({...newStorage, path: e.target.value})} placeholder="/mnt/storage" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.enabled !== false} onChange={e => setNewStorage({...newStorage, enabled: e.target.checked})} className="rounded" /> Enable
                                                            </label>
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.shared || false} onChange={e => setNewStorage({...newStorage, shared: e.target.checked})} className="rounded" /> Shared
                                                            </label>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Content</label>
                                                            <select value={newStorage.content || 'images,rootdir,vztmpl,backup,iso,snippets'} onChange={e => setNewStorage({...newStorage, content: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                <option value="images,rootdir,vztmpl,backup,iso,snippets">All</option>
                                                                <option value="images,rootdir">Disk image, Container</option>
                                                                <option value="backup">Backup</option>
                                                                <option value="iso">ISO image</option>
                                                                <option value="vztmpl">Container template</option>
                                                            </select>
                                                        </div>
                                                        <div></div>
                                                        <div className="col-span-2 p-3 bg-proxmox-dark border border-proxmox-border rounded">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input 
                                                                    type="checkbox" 
                                                                    checked={newStorage['snapshot-as-volume-chain'] || false} 
                                                                    onChange={e => setNewStorage({...newStorage, 'snapshot-as-volume-chain': e.target.checked})} 
                                                                    className="rounded" 
                                                                />
                                                                <span className="font-medium">Snapshot as Volume Chain</span>
                                                                <span className="text-xs px-1.5 py-0.5 bg-green-600/30 text-green-400 rounded">PVE 9+</span>
                                                            </label>
                                                            <p className="text-xs text-gray-500 mt-1 ml-6">
                                                                Uses separate qcow2 files for snapshot data instead of internal qcow2 snapshots.
                                                            </p>
                                                        </div>
                                                    </div>
                                                )}

                                                {/* PBS Fields */}
                                                {newStorage.type === 'pbs' && (
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Server *</label>
                                                            <input value={newStorage.server || ''} onChange={e => setNewStorage({...newStorage, server: e.target.value})} placeholder="pbs.example.com" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.enabled !== false} onChange={e => setNewStorage({...newStorage, enabled: e.target.checked})} className="rounded" /> Enable
                                                            </label>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Username *</label>
                                                            <input value={newStorage.username || ''} onChange={e => setNewStorage({...newStorage, username: e.target.value})} placeholder="user@pbs" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Password *</label>
                                                            <input type="password" value={newStorage.password || ''} onChange={e => setNewStorage({...newStorage, password: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Datastore *</label>
                                                            <input value={newStorage.datastore || ''} onChange={e => setNewStorage({...newStorage, datastore: e.target.value})} placeholder="store1" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1 flex items-center justify-between">
                                                                <span>Fingerprint</span>
                                                                {/* NS May 2026 — auto-fetch + preflight */}
                                                                {window.PegaProxFingerprintFetcher && React.createElement(window.PegaProxFingerprintFetcher, {
                                                                    host: newStorage.server,
                                                                    port: newStorage.port || 8007,
                                                                    authFetch,
                                                                    apiUrl: API_URL,
                                                                    onFetched: (fp) => setNewStorage({...newStorage, fingerprint: fp}),
                                                                })}
                                                            </label>
                                                            <input value={newStorage.fingerprint || ''} onChange={e => setNewStorage({...newStorage, fingerprint: e.target.value})} placeholder="optional" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono text-xs" />
                                                        </div>
                                                    </div>
                                                )}
                                                {/* NS May 2026 — preflight check button for PBS storage */}
                                                {newStorage.type === 'pbs' && clusterId && window.PegaProxStoragePreflightCheck && (
                                                    <div className="mt-3">
                                                        {React.createElement(window.PegaProxStoragePreflightCheck, {
                                                            clusterId, config: newStorage, authFetch, apiUrl: API_URL,
                                                        })}
                                                    </div>
                                                )}

                                                {/* ZFS Pool Fields */}
                                                {newStorage.type === 'zfspool' && (
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Pool *</label>
                                                            <input value={newStorage.pool || ''} onChange={e => setNewStorage({...newStorage, pool: e.target.value})} placeholder="rpool/data" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.enabled !== false} onChange={e => setNewStorage({...newStorage, enabled: e.target.checked})} className="rounded" /> Enable
                                                            </label>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Content</label>
                                                            <select value={newStorage.content || 'images,rootdir'} onChange={e => setNewStorage({...newStorage, content: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                <option value="images,rootdir">Disk image, Container</option>
                                                                <option value="images">Disk image</option>
                                                                <option value="rootdir">Container</option>
                                                            </select>
                                                        </div>
                                                    </div>
                                                )}

                                                {/* ESXi Fields */}
                                                {newStorage.type === 'esxi' && (
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Server *</label>
                                                            <input value={newStorage.server || ''} onChange={e => setNewStorage({...newStorage, server: e.target.value})} placeholder="IP address or hostname" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.enabled !== false} onChange={e => setNewStorage({...newStorage, enabled: e.target.checked})} className="rounded" /> Enable
                                                            </label>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Username *</label>
                                                            <input value={newStorage.username || ''} onChange={e => setNewStorage({...newStorage, username: e.target.value})} placeholder="root" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm">
                                                                <input type="checkbox" checked={newStorage.skip_cert_verification || false} onChange={e => setNewStorage({...newStorage, skip_cert_verification: e.target.checked})} className="rounded" /> Skip Certificate Verification
                                                            </label>
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Password *</label>
                                                            <input type="password" value={newStorage.password || ''} onChange={e => setNewStorage({...newStorage, password: e.target.value})} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                    </div>
                                                )}
                                            </div>

                                            {/* LW Dec 2026 - the cetrafs wizard has Cancel, Back and Next in a bar of its own and adds from its last step */}
                                            {newStorage.type !== 'cetrafs' && <div className="flex justify-end gap-3 p-4 border-t border-proxmox-border sticky bottom-0 bg-proxmox-card">
                                                <button 
                                                    onClick={closeAddStorage} 
                                                    className="px-4 py-2 bg-proxmox-dark hover:bg-proxmox-hover rounded-lg text-sm transition-colors"
                                                >
                                                    {t('cancel')}
                                                </button>
                                                <button 
                                                    onClick={createStorage} 
                                                    disabled={!newStorage.storage}
                                                    className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 disabled:opacity-50 disabled:cursor-not-allowed rounded-lg text-sm text-white transition-colors"
                                                >
                                                    {newStorage.storage && storage.some(s => s.storage === newStorage.storage) ? t('save') : t('add')}
                                                </button>
                                            </div>}
                                        </div>
                                    </div>
                                )}
                            </div>
                        )}

                        {/* LW Dec 2026 - OCFS2 shared datastores, a view of its own in Corporate Redesigned */}
                        {activeSection === 'ocfs2' && isCorpRedesigned && (
                            <CrBoundary key={clusterId} id="dc-ocfs2">
                                <CrOcfs2 key={clusterId} clusterId={clusterId} onJobEnd={refreshStorage} />
                            </CrBoundary>
                        )}

                        {/* LW Dec 2026 - cetrafs (highly experimental), a view of its own in Corporate Redesigned */}
                        {activeSection === 'cetrafs' && isCorpRedesigned && !cetraMenu.known && <CrNcState id="dc-cetrafs-wait" kind="loading" />}
                        {activeSection === 'cetrafs' && isCorpRedesigned && cetraView && (
                            <CrBoundary key={clusterId} id="dc-cetrafs">
                                <CrCetrafs key={clusterId} clusterId={clusterId} st={cetra} menu={cetraMenu} fetcher={authFetch} addToast={addToast}
                                    onChanged={refreshStorage} />
                            </CrBoundary>
                        )}

                        {/* SDN - Software Defined Networking - NS Feb 2026 */}
                        {activeSection === 'sdn' && (
                            <div className="space-y-4">
                                {!sdnData.available ? (
                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-8 text-center">
                                        <Icons.Network className="w-12 h-12 mx-auto mb-4 text-gray-500" />
                                        <h3 className="text-lg font-semibold mb-2">{t('sdnNotAvailable') || 'SDN Not Available'}</h3>
                                        <p className="text-gray-400 text-sm mb-4">
                                            {sdnData.error || t('sdnNotConfigured') || 'Software Defined Networking is not configured on this cluster.'}
                                        </p>
                                        
                                        {/* Troubleshooting hints */}
                                        <div className="bg-proxmox-dark rounded-lg p-4 text-left mb-4 max-w-md mx-auto">
                                            <p className="text-xs text-gray-400 mb-2 font-medium">Troubleshooting:</p>
                                            <ul className="text-xs text-gray-500 space-y-1 list-disc list-inside">
                                                <li>SDN requires Proxmox VE 6.2 or newer</li>
                                                <li>Install: <code className="text-orange-400">apt install libpve-network-perl</code></li>
                                                <li>Enable SDN in Datacenter ↑ SDN in Proxmox UI</li>
                                                <li>API user needs SDN.Audit permission</li>
                                            </ul>
                                        </div>
                                        
                                        <div className="flex gap-3 justify-center">
                                            <a 
                                                href="https://pve.proxmox.com/wiki/Software_Defined_Network" 
                                                target="_blank" 
                                                rel="noopener noreferrer"
                                                className="text-blue-400 hover:underline text-sm"
                                            >
                                                {t('learnMore') || 'Learn more about Proxmox SDN'} ↑
                                            </a>
                                            <button
                                                onClick={() => {
                                                    console.log('SDN Data:', sdnData);
                                                    console.log('SDN Debug:', sdnData.debug);
                                                    alert(`SDN Debug Info:\n\nAvailable: ${sdnData.available}\nSDN Status: ${sdnData.debug?.sdn_status || 'N/A'}\nZones Status: ${sdnData.debug?.zones_status || 'N/A'}\nError: ${sdnData.debug?.error || sdnData.debug?.zones_error || 'None'}\n\nCheck browser console (F12) for full details.`);
                                                }}
                                                className="text-gray-400 hover:text-white text-sm"
                                            >
                                                Debug Info
                                            </button>
                                        </div>
                                    </div>
                                ) : (
                                    <>
                                        {/* SDN Status Banner */}
                                        {/* Apply Button - always visible */}
                                        <div className={`rounded-xl p-4 flex items-center justify-between ${sdnData.pending ? 'bg-yellow-500/10 border border-yellow-500/30' : 'bg-proxmox-card border border-proxmox-border'}`}>
                                            <div className="flex items-center gap-3">
                                                {sdnData.pending ? (
                                                    <>
                                                        <Icons.AlertTriangle className="text-yellow-500" />
                                                        <span className="text-yellow-500">
                                                            {t('sdnPendingChanges') || 'There are pending SDN changes that need to be applied.'}
                                                        </span>
                                                    </>
                                                ) : (
                                                    <>
                                                        <Icons.CheckCircle className="text-green-500" />
                                                        <span className="text-gray-400">
                                                            {t('sdnConfigSynced') || 'SDN configuration is in sync with all nodes.'}
                                                        </span>
                                                    </>
                                                )}
                                            </div>
                                            <button
                                                onClick={async () => {
                                                    try {
                                                        addToast(t('applyingSDN') || 'Applying SDN configuration to all nodes...', 'info');
                                                        const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/apply`, { method: 'POST' });
                                                        if (res.ok) {
                                                            addToast(t('sdnApplied') || 'SDN configuration applied to all nodes', 'success');
                                                            // Short delay then refresh
                                                            setTimeout(() => fetchAllData(), 1000);
                                                        } else {
                                                            const err = await res.json();
                                                            addToast(err.error || 'Failed to apply SDN', 'error');
                                                        }
                                                    } catch (e) {
                                                        addToast('Failed to apply SDN', 'error');
                                                    }
                                                }}
                                                className={`px-4 py-2 rounded-lg text-sm font-medium flex items-center gap-2 ${
                                                    sdnData.pending 
                                                        ? 'bg-yellow-500 hover:bg-yellow-600 text-black' 
                                                        : 'bg-proxmox-orange hover:bg-orange-600 text-white'
                                                }`}
                                            >
                                                <Icons.RefreshCw className="w-4 h-4" />
                                                {t('applyChanges') || 'Apply / Reload'}
                                            </button>
                                        </div>

                                        {/* Zones */}
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                            <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                                <h3 className="font-semibold flex items-center gap-2">
                                                    <Icons.Layers className="w-5 h-5" />
                                                    {t('sdnZones') || 'Zones'}
                                                </h3>
                                                <button 
                                                    onClick={() => { setNewZone({ zone: '', type: 'simple' }); setShowAddZone(true); }}
                                                    className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm"
                                                >
                                                    <Icons.Plus /> {t('add')}
                                                </button>
                                            </div>
                                            {sdnData.zones.length === 0 ? (
                                                <div className="p-8 text-center text-gray-500">
                                                    <p>{t('noZones') || 'No zones configured'}</p>
                                                </div>
                                            ) : (
                                                <table className="w-full">
                                                    <thead className="bg-proxmox-dark">
                                                        <tr>
                                                            <th className="text-left p-3 text-sm text-gray-400">{t('zone') || 'Zone'}</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">{t('type') || 'Type'}</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">MTU</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">Nodes</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">{t('vnets') || 'VNets'}</th>
                                                            <th className="text-right p-3 text-sm text-gray-400">{t('actions')}</th>
                                                        </tr>
                                                    </thead>
                                                    <tbody>
                                                        {sdnData.zones.map(zone => (
                                                            <tr key={zone.zone} className="border-t border-proxmox-border hover:bg-proxmox-hover">
                                                                <td className="p-3">
                                                                    <span className="font-medium text-white">{zone.zone}</span>
                                                                </td>
                                                                <td className="p-3">
                                                                    <span className={`px-2 py-1 rounded text-xs ${
                                                                        zone.type === 'simple' ? 'bg-green-500/20 text-green-400' :
                                                                        zone.type === 'vlan' ? 'bg-blue-500/20 text-blue-400' :
                                                                        zone.type === 'vxlan' ? 'bg-purple-500/20 text-purple-400' :
                                                                        zone.type === 'evpn' ? 'bg-orange-500/20 text-orange-400' :
                                                                        'bg-gray-500/20 text-gray-400'
                                                                    }`}>
                                                                        {zone.type}
                                                                    </span>
                                                                </td>
                                                                <td className="p-3 text-gray-400">{zone.mtu || '-'}</td>
                                                                <td className="p-3 text-gray-400">{zone.nodes || 'all'}</td>
                                                                <td className="p-3 text-gray-400">
                                                                    {sdnData.vnets.filter(v => v.zone === zone.zone).length}
                                                                </td>
                                                                <td className="p-3 text-right">
                                                                    <button
                                                                        onClick={async () => {
                                                                            if (confirm(t('confirmDeleteZone') || `Delete zone "${zone.zone}"?`)) {
                                                                                try {
                                                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/zones/${zone.zone}`, { method: 'DELETE' });
                                                                                    if (res.ok) {
                                                                                        addToast(t('zoneDeleted') || 'Zone deleted', 'success');
                                                                                        addToast('💡 Click "Apply / Reload" to deploy', 'info');
                                                                                        fetchAllData();
                                                                                    } else {
                                                                                        const err = await res.json();
                                                                                        addToast(err.error || 'Failed to delete zone', 'error');
                                                                                    }
                                                                                } catch (e) {
                                                                                    addToast('Failed to delete zone', 'error');
                                                                                }
                                                                            }
                                                                        }}
                                                                        className="p-1.5 hover:bg-red-500/20 rounded text-red-400"
                                                                        title={t('delete')}
                                                                    >
                                                                        <Icons.Trash2 className="w-4 h-4" />
                                                                    </button>
                                                                </td>
                                                            </tr>
                                                        ))}
                                                    </tbody>
                                                </table>
                                            )}
                                        </div>

                                        {/* VNets */}
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                            <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                                <h3 className="font-semibold flex items-center gap-2">
                                                    <Icons.Network className="w-5 h-5 text-purple-400" />
                                                    {t('sdnVnets') || 'VNets'}
                                                </h3>
                                                <button 
                                                    onClick={() => { 
                                                        setNewVnet({ vnet: '', zone: sdnData.zones[0]?.zone || '', tag: '', alias: '' }); 
                                                        setShowAddVnet(true); 
                                                    }}
                                                    className="flex items-center gap-2 px-3 py-1.5 bg-purple-600 hover:bg-purple-700 rounded-lg text-sm"
                                                    disabled={sdnData.zones.length === 0}
                                                >
                                                    <Icons.Plus /> {t('add')}
                                                </button>
                                            </div>
                                            {sdnData.vnets.length === 0 ? (
                                                <div className="p-8 text-center text-gray-500">
                                                    <p>{t('noVnets') || 'No VNets configured'}</p>
                                                    {sdnData.zones.length === 0 && (
                                                        <p className="text-sm mt-2">{t('createZoneFirst') || 'Create a zone first'}</p>
                                                    )}
                                                </div>
                                            ) : (
                                                <table className="w-full">
                                                    <thead className="bg-proxmox-dark">
                                                        <tr>
                                                            <th className="text-left p-3 text-sm text-gray-400">{t('vnet') || 'VNet'}</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">{t('zone') || 'Zone'}</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">{t('alias') || 'Alias'}</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">VLAN Tag</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">{t('subnets') || 'Subnets'}</th>
                                                            <th className="text-right p-3 text-sm text-gray-400">{t('actions')}</th>
                                                        </tr>
                                                    </thead>
                                                    <tbody>
                                                        {sdnData.vnets.map(vnet => {
                                                            const vnetSubnets = sdnData.subnets.filter(s => s.vnet === vnet.vnet);
                                                            return (
                                                                <tr key={vnet.vnet} className="border-t border-proxmox-border hover:bg-proxmox-hover">
                                                                    <td className="p-3">
                                                                        <span className="font-medium text-white flex items-center gap-2">
                                                                            <span className="text-purple-400">🌐</span>
                                                                            {vnet.vnet}
                                                                        </span>
                                                                    </td>
                                                                    <td className="p-3 text-gray-400">{vnet.zone}</td>
                                                                    <td className="p-3 text-gray-400">{vnet.alias || '-'}</td>
                                                                    <td className="p-3">
                                                                        {vnet.tag ? (
                                                                            <span className="px-2 py-0.5 bg-blue-500/20 text-blue-400 rounded text-xs">{vnet.tag}</span>
                                                                        ) : '-'}
                                                                    </td>
                                                                    <td className="p-3">
                                                                        <div className="flex flex-wrap gap-1">
                                                                            {vnetSubnets.length > 0 ? vnetSubnets.map(s => (
                                                                                <span key={s.subnet || s.cidr} className="px-2 py-0.5 bg-green-500/20 text-green-400 rounded text-xs">
                                                                                    {s.subnet || s.cidr}
                                                                                </span>
                                                                            )) : (
                                                                                <span className="text-gray-500 text-xs">-</span>
                                                                            )}
                                                                            <button
                                                                                onClick={() => {
                                                                                    setNewSubnet({ subnet: '', gateway: '', snat: 0, dhcp: 'none' });
                                                                                    setShowAddSubnet(vnet.vnet);
                                                                                }}
                                                                                className="px-2 py-0.5 bg-proxmox-dark hover:bg-proxmox-hover border border-proxmox-border rounded text-xs text-gray-400"
                                                                                title={t('addSubnet') || 'Add Subnet'}
                                                                            >
                                                                                +
                                                                            </button>
                                                                        </div>
                                                                    </td>
                                                                    <td className="p-3 text-right">
                                                                        <button
                                                                            onClick={async () => {
                                                                                if (confirm(t('confirmDeleteVnet') || `Delete VNet "${vnet.vnet}"?`)) {
                                                                                    try {
                                                                                        const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/vnets/${vnet.vnet}`, { method: 'DELETE' });
                                                                                        if (res.ok) {
                                                                                            addToast(t('vnetDeleted') || 'VNet deleted', 'success');
                                                                                            addToast('💡 Click "Apply / Reload" to deploy', 'info');
                                                                                            fetchAllData();
                                                                                        } else {
                                                                                            const err = await res.json();
                                                                                            addToast(err.error || 'Failed to delete VNet', 'error');
                                                                                        }
                                                                                    } catch (e) {
                                                                                        addToast('Failed to delete VNet', 'error');
                                                                                    }
                                                                                }
                                                                            }}
                                                                            className="p-1.5 hover:bg-red-500/20 rounded text-red-400"
                                                                            title={t('delete')}
                                                                        >
                                                                            <Icons.Trash2 className="w-4 h-4" />
                                                                        </button>
                                                                    </td>
                                                                </tr>
                                                            );
                                                        })}
                                                    </tbody>
                                                </table>
                                            )}
                                        </div>

                                        {/* SDN Summary Info */}
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-4">
                                            <h3 className="font-semibold mb-3 flex items-center gap-2">
                                                <Icons.Info className="w-5 h-5 text-blue-400" />
                                                {t('sdnInfo') || 'SDN Information'}
                                            </h3>
                                            <div className="grid grid-cols-2 md:grid-cols-6 gap-4 text-sm">
                                                <div>
                                                    <span className="text-gray-400">{t('zones') || 'Zones'}:</span>
                                                    <span className="ml-2 font-medium">{sdnData.zones.length}</span>
                                                </div>
                                                <div>
                                                    <span className="text-gray-400">{t('vnets') || 'VNets'}:</span>
                                                    <span className="ml-2 font-medium">{sdnData.vnets.length}</span>
                                                </div>
                                                <div>
                                                    <span className="text-gray-400">{t('subnets') || 'Subnets'}:</span>
                                                    <span className="ml-2 font-medium">{sdnData.subnets.length}</span>
                                                </div>
                                                <div>
                                                    <span className="text-gray-400">{t('controllers') || 'Controllers'}:</span>
                                                    <span className="ml-2 font-medium">{sdnData.controllers.length}</span>
                                                </div>
                                                <div>
                                                    <span className="text-gray-400">IPAM:</span>
                                                    <span className="ml-2 font-medium">{sdnData.ipams?.length || 0}</span>
                                                </div>
                                                <div>
                                                    <span className="text-gray-400">DNS:</span>
                                                    <span className="ml-2 font-medium">{sdnData.dns?.length || 0}</span>
                                                </div>
                                            </div>
                                        </div>

                                        {/* Controllers */}
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                            <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                                <h3 className="font-semibold flex items-center gap-2">
                                                    <Icons.Cpu className="w-5 h-5 text-blue-400" />
                                                    {t('controllers') || 'Controllers'}
                                                </h3>
                                                <button 
                                                    onClick={() => { setNewController({ controller: '', type: 'evpn' }); setShowAddController(true); }}
                                                    className="flex items-center gap-2 px-3 py-1.5 bg-blue-600 hover:bg-blue-700 rounded-lg text-sm"
                                                >
                                                    <Icons.Plus /> {t('add')}
                                                </button>
                                            </div>
                                            {sdnData.controllers.length === 0 ? (
                                                <div className="p-6 text-center text-gray-500 text-sm">
                                                    {t('noControllers') || 'No controllers configured. Controllers are needed for EVPN/VXLAN zones.'}
                                                </div>
                                            ) : (
                                                <table className="w-full">
                                                    <thead className="bg-proxmox-dark">
                                                        <tr>
                                                            <th className="text-left p-3 text-sm text-gray-400">{t('name') || 'Name'}</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">{t('type') || 'Type'}</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">ASN</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">Peers</th>
                                                            <th className="text-right p-3 text-sm text-gray-400">{t('actions')}</th>
                                                        </tr>
                                                    </thead>
                                                    <tbody>
                                                        {sdnData.controllers.map(ctrl => (
                                                            <tr key={ctrl.controller} className="border-t border-proxmox-border hover:bg-proxmox-hover">
                                                                <td className="p-3 font-medium text-white">{ctrl.controller}</td>
                                                                <td className="p-3">
                                                                    <span className={`px-2 py-1 rounded text-xs ${
                                                                        ctrl.type === 'evpn' ? 'bg-purple-500/20 text-purple-400' :
                                                                        ctrl.type === 'bgp' ? 'bg-blue-500/20 text-blue-400' :
                                                                        ctrl.type === 'isis' ? 'bg-orange-500/20 text-orange-400' :
                                                                        'bg-gray-500/20 text-gray-400'
                                                                    }`}>
                                                                        {ctrl.type?.toUpperCase()}
                                                                    </span>
                                                                </td>
                                                                <td className="p-3 text-gray-400">{ctrl.asn || '-'}</td>
                                                                <td className="p-3 text-gray-400">{ctrl.peers || '-'}</td>
                                                                <td className="p-3 text-right">
                                                                    <button
                                                                        onClick={async () => {
                                                                            if (confirm(`Delete controller "${ctrl.controller}"?`)) {
                                                                                try {
                                                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/controllers/${ctrl.controller}`, { method: 'DELETE' });
                                                                                    if (res.ok) {
                                                                                        addToast('Controller deleted - Click Apply to activate', 'success');
                                                                                        addToast('💡 Click "Apply / Reload" to deploy', 'info');
                                                                                        fetchAllData();
                                                                                    } else {
                                                                                        const err = await res.json();
                                                                                        addToast(err.error || 'Failed', 'error');
                                                                                    }
                                                                                } catch (e) { addToast('Failed', 'error'); }
                                                                            }
                                                                        }}
                                                                        className="p-1.5 hover:bg-red-500/20 rounded text-red-400"
                                                                    >
                                                                        <Icons.Trash2 className="w-4 h-4" />
                                                                    </button>
                                                                </td>
                                                            </tr>
                                                        ))}
                                                    </tbody>
                                                </table>
                                            )}
                                        </div>

                                        {/* IPAM */}
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                            <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                                <h3 className="font-semibold flex items-center gap-2">
                                                    <Icons.Database className="w-5 h-5 text-green-400" />
                                                    IPAM
                                                </h3>
                                                <button 
                                                    onClick={() => { setNewIpam({ ipam: '', type: 'pve' }); setShowAddIpam(true); }}
                                                    className="flex items-center gap-2 px-3 py-1.5 bg-green-600 hover:bg-green-700 rounded-lg text-sm"
                                                >
                                                    <Icons.Plus /> {t('add')}
                                                </button>
                                            </div>
                                            {(sdnData.ipams?.length || 0) === 0 ? (
                                                <div className="p-6 text-center text-gray-500 text-sm">
                                                    {t('noIpam') || 'No IPAM configured. IPAM provides IP address management for subnets.'}
                                                </div>
                                            ) : (
                                                <table className="w-full">
                                                    <thead className="bg-proxmox-dark">
                                                        <tr>
                                                            <th className="text-left p-3 text-sm text-gray-400">{t('name') || 'Name'}</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">{t('type') || 'Type'}</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">URL</th>
                                                            <th className="text-right p-3 text-sm text-gray-400">{t('actions')}</th>
                                                        </tr>
                                                    </thead>
                                                    <tbody>
                                                        {sdnData.ipams?.map(ipam => (
                                                            <tr key={ipam.ipam} className="border-t border-proxmox-border hover:bg-proxmox-hover">
                                                                <td className="p-3 font-medium text-white">{ipam.ipam}</td>
                                                                <td className="p-3">
                                                                    <span className={`px-2 py-1 rounded text-xs ${
                                                                        ipam.type === 'pve' ? 'bg-orange-500/20 text-orange-400' :
                                                                        ipam.type === 'netbox' ? 'bg-blue-500/20 text-blue-400' :
                                                                        ipam.type === 'phpipam' ? 'bg-purple-500/20 text-purple-400' :
                                                                        'bg-gray-500/20 text-gray-400'
                                                                    }`}>
                                                                        {ipam.type}
                                                                    </span>
                                                                </td>
                                                                <td className="p-3 text-gray-400">{ipam.url || '-'}</td>
                                                                <td className="p-3 text-right">
                                                                    <button
                                                                        onClick={async () => {
                                                                            if (confirm(`Delete IPAM "${ipam.ipam}"?`)) {
                                                                                try {
                                                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/ipams/${ipam.ipam}`, { method: 'DELETE' });
                                                                                    if (res.ok) {
                                                                                        addToast('IPAM deleted - Click Apply to activate', 'success');
                                                                                        addToast('💡 Click "Apply / Reload" to deploy', 'info');
                                                                                        fetchAllData();
                                                                                    } else {
                                                                                        const err = await res.json();
                                                                                        addToast(err.error || 'Failed', 'error');
                                                                                    }
                                                                                } catch (e) { addToast('Failed', 'error'); }
                                                                            }
                                                                        }}
                                                                        className="p-1.5 hover:bg-red-500/20 rounded text-red-400"
                                                                    >
                                                                        <Icons.Trash2 className="w-4 h-4" />
                                                                    </button>
                                                                </td>
                                                            </tr>
                                                        ))}
                                                    </tbody>
                                                </table>
                                            )}
                                        </div>

                                        {/* DNS */}
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                            <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                                <h3 className="font-semibold flex items-center gap-2">
                                                    <Icons.Globe className="w-5 h-5 text-cyan-400" />
                                                    DNS
                                                </h3>
                                                <button 
                                                    onClick={() => { setNewDns({ dns: '', type: 'powerdns', url: '', key: '', reversev6mask: 64 }); setShowAddDns(true); }}
                                                    className="flex items-center gap-2 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-700 rounded-lg text-sm"
                                                >
                                                    <Icons.Plus /> {t('add')}
                                                </button>
                                            </div>
                                            {(sdnData.dns?.length || 0) === 0 ? (
                                                <div className="p-6 text-center text-gray-500 text-sm">
                                                    {t('noDns') || 'No DNS configured. DNS integration enables automatic DNS registration for VMs.'}
                                                </div>
                                            ) : (
                                                <table className="w-full">
                                                    <thead className="bg-proxmox-dark">
                                                        <tr>
                                                            <th className="text-left p-3 text-sm text-gray-400">{t('name') || 'Name'}</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">{t('type') || 'Type'}</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">URL</th>
                                                            <th className="text-right p-3 text-sm text-gray-400">{t('actions')}</th>
                                                        </tr>
                                                    </thead>
                                                    <tbody>
                                                        {sdnData.dns?.map(dns => (
                                                            <tr key={dns.dns} className="border-t border-proxmox-border hover:bg-proxmox-hover">
                                                                <td className="p-3 font-medium text-white">{dns.dns}</td>
                                                                <td className="p-3">
                                                                    <span className="px-2 py-1 rounded text-xs bg-cyan-500/20 text-cyan-400">
                                                                        {dns.type}
                                                                    </span>
                                                                </td>
                                                                <td className="p-3 text-gray-400">{dns.url || '-'}</td>
                                                                <td className="p-3 text-right">
                                                                    <button
                                                                        onClick={async () => {
                                                                            if (confirm(`Delete DNS "${dns.dns}"?`)) {
                                                                                try {
                                                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/dns/${dns.dns}`, { method: 'DELETE' });
                                                                                    if (res.ok) {
                                                                                        addToast('DNS deleted - Click Apply to activate', 'success');
                                                                                        addToast('💡 Click "Apply / Reload" to deploy', 'info');
                                                                                        fetchAllData();
                                                                                    } else {
                                                                                        const err = await res.json();
                                                                                        addToast(err.error || 'Failed', 'error');
                                                                                    }
                                                                                } catch (e) { addToast('Failed', 'error'); }
                                                                            }
                                                                        }}
                                                                        className="p-1.5 hover:bg-red-500/20 rounded text-red-400"
                                                                    >
                                                                        <Icons.Trash2 className="w-4 h-4" />
                                                                    </button>
                                                                </td>
                                                            </tr>
                                                        ))}
                                                    </tbody>
                                                </table>
                                            )}
                                        </div>
                                    </>
                                )}

                                {/* Add Zone Modal */}
                                {showAddZone && (
                                    <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4">
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-2xl p-6 max-h-[90vh] overflow-y-auto">
                                            <h3 className="text-lg font-semibold mb-4">{t('addZone') || 'Add Zone'}</h3>
                                            <div className="space-y-4">
                                                {/* Basic Settings */}
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('zoneName') || 'Zone Name'} *</label>
                                                        <input
                                                            type="text"
                                                            value={newZone.zone}
                                                            onChange={e => setNewZone({...newZone, zone: e.target.value})}
                                                            placeholder="myzone"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('type') || 'Type'} *</label>
                                                        <select
                                                            value={newZone.type}
                                                            onChange={e => setNewZone({...newZone, type: e.target.value})}
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        >
                                                            <option value="simple">Simple</option>
                                                            <option value="vlan">VLAN</option>
                                                            <option value="qinq">QinQ</option>
                                                            <option value="vxlan">VXLAN</option>
                                                            <option value="evpn">EVPN</option>
                                                        </select>
                                                    </div>
                                                </div>
                                                <p className="text-xs text-gray-500 -mt-2">
                                                    {newZone.type === 'simple' && (t('simpleZoneDesc') || 'Isolated zone with simple bridging - each node has its own bridge')}
                                                    {newZone.type === 'vlan' && (t('vlanZoneDesc') || 'VLAN-based zone using 802.1q tagging on a shared bridge')}
                                                    {newZone.type === 'qinq' && 'QinQ (802.1ad) - VLAN stacking for service provider networks'}
                                                    {newZone.type === 'vxlan' && (t('vxlanZoneDesc') || 'VXLAN overlay network - Layer 2 over Layer 3 using UDP encapsulation')}
                                                    {newZone.type === 'evpn' && (t('evpnZoneDesc') || 'BGP EVPN with VXLAN - advanced datacenter fabric with BGP control plane')}
                                                </p>

                                                {/* Bridge (for VLAN/QinQ) */}
                                                {(newZone.type === 'vlan' || newZone.type === 'qinq') && (
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Bridge *</label>
                                                        <input
                                                            type="text"
                                                            value={newZone.bridge || ''}
                                                            onChange={e => setNewZone({...newZone, bridge: e.target.value})}
                                                            placeholder="vmbr0"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                        <p className="text-xs text-gray-500 mt-1">Physical bridge to use for VLAN tagging</p>
                                                    </div>
                                                )}

                                                {/* VXLAN/EVPN specific */}
                                                {(newZone.type === 'vxlan' || newZone.type === 'evpn') && (
                                                    <>
                                                        <div className="grid grid-cols-2 gap-4">
                                                            <div>
                                                                <label className="block text-sm text-gray-400 mb-1">Peers (multicast/unicast)</label>
                                                                <input
                                                                    type="text"
                                                                    value={newZone.peers || ''}
                                                                    onChange={e => setNewZone({...newZone, peers: e.target.value})}
                                                                    placeholder="10.0.0.1,10.0.0.2"
                                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                                />
                                                            </div>
                                                            {newZone.type === 'evpn' && (
                                                                <div>
                                                                    <label className="block text-sm text-gray-400 mb-1">Controller</label>
                                                                    <select
                                                                        value={newZone.controller || ''}
                                                                        onChange={e => setNewZone({...newZone, controller: e.target.value})}
                                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                                    >
                                                                        <option value="">-- Select --</option>
                                                                        {sdnData.controllers.map(c => (
                                                                            <option key={c.controller} value={c.controller}>{c.controller} ({c.type})</option>
                                                                        ))}
                                                                    </select>
                                                                </div>
                                                            )}
                                                        </div>
                                                        {newZone.type === 'evpn' && (
                                                            <div className="grid grid-cols-2 gap-4">
                                                                <div>
                                                                    <label className="block text-sm text-gray-400 mb-1">VRF VXLAN ID</label>
                                                                    <input
                                                                        type="number"
                                                                        value={newZone['vrf-vxlan'] || ''}
                                                                        onChange={e => setNewZone({...newZone, 'vrf-vxlan': e.target.value})}
                                                                        placeholder="Auto"
                                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                                    />
                                                                </div>
                                                                <div>
                                                                    <label className="block text-sm text-gray-400 mb-1">Exit Nodes</label>
                                                                    <input
                                                                        type="text"
                                                                        value={newZone['exitnodes'] || ''}
                                                                        onChange={e => setNewZone({...newZone, 'exitnodes': e.target.value})}
                                                                        placeholder="node1,node2"
                                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                                    />
                                                                </div>
                                                            </div>
                                                        )}
                                                    </>
                                                )}

                                                {/* Common options */}
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">MTU</label>
                                                        <input
                                                            type="number"
                                                            value={newZone.mtu || ''}
                                                            onChange={e => setNewZone({...newZone, mtu: e.target.value})}
                                                            placeholder="auto"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Nodes</label>
                                                        <input
                                                            type="text"
                                                            value={newZone.nodes || ''}
                                                            onChange={e => setNewZone({...newZone, nodes: e.target.value})}
                                                            placeholder="all (or: node1,node2)"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                    </div>
                                                </div>

                                                {/* IPAM & DNS */}
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">IPAM</label>
                                                        <select
                                                            value={newZone.ipam || ''}
                                                            onChange={e => setNewZone({...newZone, ipam: e.target.value})}
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        >
                                                            <option value="">-- None --</option>
                                                            {sdnData.ipams?.map(i => (
                                                                <option key={i.ipam} value={i.ipam}>{i.ipam} ({i.type})</option>
                                                            ))}
                                                        </select>
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">DNS Server</label>
                                                        <select
                                                            value={newZone.dns || ''}
                                                            onChange={e => setNewZone({...newZone, dns: e.target.value})}
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        >
                                                            <option value="">-- None --</option>
                                                            {sdnData.dns?.map(d => (
                                                                <option key={d.dns} value={d.dns}>{d.dns} ({d.type})</option>
                                                            ))}
                                                        </select>
                                                    </div>
                                                </div>

                                                {newZone.dns && (
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">DNS Zone</label>
                                                            <input
                                                                type="text"
                                                                value={newZone.dnszone || ''}
                                                                onChange={e => setNewZone({...newZone, dnszone: e.target.value})}
                                                                placeholder="example.com"
                                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                            />
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Reverse DNS Zone</label>
                                                            <input
                                                                type="text"
                                                                value={newZone.reversedns || ''}
                                                                onChange={e => setNewZone({...newZone, reversedns: e.target.value})}
                                                                placeholder="10.in-addr.arpa"
                                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                            />
                                                        </div>
                                                    </div>
                                                )}
                                            </div>
                                            <div className="flex justify-end gap-3 mt-6">
                                                <button
                                                    onClick={() => setShowAddZone(false)}
                                                    className="px-4 py-2 bg-proxmox-border hover:bg-proxmox-hover rounded-lg"
                                                >
                                                    {t('cancel')}
                                                </button>
                                                <button
                                                    onClick={async () => {
                                                        if (!newZone.zone) {
                                                            addToast(t('zoneNameRequired') || 'Zone name is required', 'error');
                                                            return;
                                                        }
                                                        if ((newZone.type === 'vlan' || newZone.type === 'qinq') && !newZone.bridge) {
                                                            addToast('Bridge is required for VLAN/QinQ zones', 'error');
                                                            return;
                                                        }
                                                        try {
                                                            // Build payload with only non-empty values
                                                            const payload = { zone: newZone.zone, type: newZone.type };
                                                            ['bridge', 'mtu', 'nodes', 'ipam', 'dns', 'dnszone', 'reversedns', 'peers', 'controller', 'vrf-vxlan', 'exitnodes'].forEach(key => {
                                                                if (newZone[key]) payload[key] = newZone[key];
                                                            });
                                                            if (payload.mtu) payload.mtu = parseInt(payload.mtu);
                                                            
                                                            const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/zones`, {
                                                                method: 'POST',
                                                                headers: { 'Content-Type': 'application/json' },
                                                                body: JSON.stringify(payload)
                                                            });
                                                            if (res.ok) {
                                                                addToast(t('zoneCreated') || 'Zone created', 'success');
                                                                addToast(t('sdnApplyReminder') || '💡 Remember to click "Apply / Reload" to deploy changes', 'info');
                                                                setShowAddZone(false);
                                                                setNewZone({ zone: '', type: 'simple', bridge: '', mtu: '', nodes: '', ipam: '', dns: '', dnszone: '', reversedns: '' });
                                                                fetchAllData();
                                                            } else {
                                                                const err = await res.json();
                                                                addToast(err.error || 'Failed to create zone', 'error');
                                                            }
                                                        } catch (e) {
                                                            addToast('Failed to create zone', 'error');
                                                        }
                                                    }}
                                                    className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 rounded-lg"
                                                >
                                                    {t('create')}
                                                </button>
                                            </div>
                                        </div>
                                    </div>
                                )}

                                {/* Add VNet Modal */}
                                {showAddVnet && (
                                    <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4">
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-md p-6">
                                            <h3 className="text-lg font-semibold mb-4">{t('addVnet') || 'Add VNet'}</h3>
                                            <div className="space-y-4">
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">{t('vnetName') || 'VNet Name'}</label>
                                                    <input
                                                        type="text"
                                                        value={newVnet.vnet}
                                                        onChange={e => setNewVnet({...newVnet, vnet: e.target.value})}
                                                        placeholder="myvnet"
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                    />
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">{t('zone') || 'Zone'}</label>
                                                    <select
                                                        value={newVnet.zone}
                                                        onChange={e => setNewVnet({...newVnet, zone: e.target.value})}
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                    >
                                                        {sdnData.zones.map(z => (
                                                            <option key={z.zone} value={z.zone}>{z.zone} ({z.type})</option>
                                                        ))}
                                                    </select>
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">{t('alias') || 'Alias'} ({t('optional')})</label>
                                                    <input
                                                        type="text"
                                                        value={newVnet.alias}
                                                        onChange={e => setNewVnet({...newVnet, alias: e.target.value})}
                                                        placeholder="My Network"
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                    />
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">VLAN Tag ({t('optional')})</label>
                                                    <input
                                                        type="number"
                                                        value={newVnet.tag}
                                                        onChange={e => setNewVnet({...newVnet, tag: e.target.value})}
                                                        placeholder="100"
                                                        min="1"
                                                        max="4094"
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                    />
                                                </div>
                                            </div>
                                            <div className="flex justify-end gap-3 mt-6">
                                                <button
                                                    onClick={() => setShowAddVnet(false)}
                                                    className="px-4 py-2 bg-proxmox-border hover:bg-proxmox-hover rounded-lg"
                                                >
                                                    {t('cancel')}
                                                </button>
                                                <button
                                                    onClick={async () => {
                                                        if (!newVnet.vnet || !newVnet.zone) {
                                                            addToast(t('vnetNameZoneRequired') || 'VNet name and zone are required', 'error');
                                                            return;
                                                        }
                                                        try {
                                                            const payload = { vnet: newVnet.vnet, zone: newVnet.zone };
                                                            if (newVnet.alias) payload.alias = newVnet.alias;
                                                            if (newVnet.tag) payload.tag = parseInt(newVnet.tag);
                                                            
                                                            const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/vnets`, {
                                                                method: 'POST',
                                                                headers: { 'Content-Type': 'application/json' },
                                                                body: JSON.stringify(payload)
                                                            });
                                                            if (res.ok) {
                                                                addToast(t('vnetCreated') || 'VNet created', 'success');
                                                                addToast(t('sdnApplyReminder') || '💡 Click "Apply / Reload" to deploy', 'info');
                                                                setShowAddVnet(false);
                                                                fetchAllData();
                                                            } else {
                                                                const err = await res.json();
                                                                addToast(err.error || 'Failed to create VNet', 'error');
                                                            }
                                                        } catch (e) {
                                                            addToast('Failed to create VNet', 'error');
                                                        }
                                                    }}
                                                    className="px-4 py-2 bg-purple-600 hover:bg-purple-700 rounded-lg"
                                                >
                                                    {t('create')}
                                                </button>
                                            </div>
                                        </div>
                                    </div>
                                )}

                                {/* Add Subnet Modal */}
                                {showAddSubnet && (
                                    <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4">
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-lg p-6">
                                            <h3 className="text-lg font-semibold mb-4">{t('addSubnet') || 'Add Subnet'} - {showAddSubnet}</h3>
                                            <div className="space-y-4">
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Subnet (CIDR) *</label>
                                                    <input
                                                        type="text"
                                                        value={newSubnet.subnet}
                                                        onChange={e => setNewSubnet({...newSubnet, subnet: e.target.value})}
                                                        placeholder="10.0.0.0/24"
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                    />
                                                </div>
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('gateway') || 'Gateway'}</label>
                                                        <input
                                                            type="text"
                                                            value={newSubnet.gateway}
                                                            onChange={e => setNewSubnet({...newSubnet, gateway: e.target.value})}
                                                            placeholder="10.0.0.1"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">DNS Server</label>
                                                        <input
                                                            type="text"
                                                            value={newSubnet.dnszoneprefix || ''}
                                                            onChange={e => setNewSubnet({...newSubnet, dnszoneprefix: e.target.value})}
                                                            placeholder="10.0.0.1"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                    </div>
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">DHCP Range</label>
                                                    <input
                                                        type="text"
                                                        value={newSubnet['dhcp-range'] || ''}
                                                        onChange={e => setNewSubnet({...newSubnet, 'dhcp-range': e.target.value})}
                                                        placeholder="start-address=10.0.0.100,end-address=10.0.0.200"
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                    />
                                                    <p className="text-xs text-gray-500 mt-1">Format: start-address=IP,end-address=IP</p>
                                                </div>
                                                <div className="flex flex-wrap gap-4">
                                                    <label className="flex items-center gap-2 cursor-pointer">
                                                        <input
                                                            type="checkbox"
                                                            checked={newSubnet.snat === 1}
                                                            onChange={e => setNewSubnet({...newSubnet, snat: e.target.checked ? 1 : 0})}
                                                            className="w-4 h-4 rounded"
                                                        />
                                                        <span className="text-sm">SNAT ({t('sourceNat') || 'Source NAT'})</span>
                                                    </label>
                                                </div>
                                            </div>
                                            <div className="flex justify-end gap-3 mt-6">
                                                <button
                                                    onClick={() => setShowAddSubnet(null)}
                                                    className="px-4 py-2 bg-proxmox-border hover:bg-proxmox-hover rounded-lg"
                                                >
                                                    {t('cancel')}
                                                </button>
                                                <button
                                                    onClick={async () => {
                                                        if (!newSubnet.subnet) {
                                                            addToast(t('subnetRequired') || 'Subnet is required', 'error');
                                                            return;
                                                        }
                                                        try {
                                                            const payload = { subnet: newSubnet.subnet };
                                                            if (newSubnet.gateway) payload.gateway = newSubnet.gateway;
                                                            if (newSubnet.snat) payload.snat = 1;
                                                            if (newSubnet['dhcp-range']) payload['dhcp-range'] = newSubnet['dhcp-range'];
                                                            if (newSubnet.dnszoneprefix) payload.dnszoneprefix = newSubnet.dnszoneprefix;
                                                            
                                                            const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/vnets/${showAddSubnet}/subnets`, {
                                                                method: 'POST',
                                                                headers: { 'Content-Type': 'application/json' },
                                                                body: JSON.stringify(payload)
                                                            });
                                                            if (res.ok) {
                                                                addToast(t('subnetCreated') || 'Subnet created', 'success');
                                                                addToast(t('sdnApplyReminder') || '💡 Click "Apply / Reload" to deploy', 'info');
                                                                setShowAddSubnet(null);
                                                                setNewSubnet({ subnet: '', gateway: '', snat: 0, dhcp: 'none', 'dhcp-range': '' });
                                                                fetchAllData();
                                                            } else {
                                                                const err = await res.json();
                                                                addToast(err.error || 'Failed to create subnet', 'error');
                                                            }
                                                        } catch (e) {
                                                            addToast('Failed to create subnet', 'error');
                                                        }
                                                    }}
                                                    className="px-4 py-2 bg-green-600 hover:bg-green-700 rounded-lg"
                                                >
                                                    {t('create')}
                                                </button>
                                            </div>
                                        </div>
                                    </div>
                                )}

                                {/* Add Controller Modal */}
                                {showAddController && (
                                    <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4">
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-lg p-6">
                                            <h3 className="text-lg font-semibold mb-4">{t('addController') || 'Add Controller'}</h3>
                                            <div className="space-y-4">
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('name') || 'Name'}</label>
                                                        <input
                                                            type="text"
                                                            value={newController.controller}
                                                            onChange={e => setNewController({...newController, controller: e.target.value})}
                                                            placeholder="mycontroller"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('type') || 'Type'}</label>
                                                        <select
                                                            value={newController.type}
                                                            onChange={e => setNewController({...newController, type: e.target.value})}
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        >
                                                            <option value="evpn">EVPN</option>
                                                            <option value="bgp">BGP</option>
                                                            <option value="isis">ISIS</option>
                                                        </select>
                                                    </div>
                                                </div>
                                                {(newController.type === 'evpn' || newController.type === 'bgp') && (
                                                    <>
                                                        <div className="grid grid-cols-2 gap-4">
                                                            <div>
                                                                <label className="block text-sm text-gray-400 mb-1">ASN</label>
                                                                <input
                                                                    type="number"
                                                                    value={newController.asn}
                                                                    onChange={e => setNewController({...newController, asn: e.target.value})}
                                                                    placeholder="65000"
                                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                                />
                                                            </div>
                                                            <div>
                                                                <label className="block text-sm text-gray-400 mb-1">Peers</label>
                                                                <input
                                                                    type="text"
                                                                    value={newController.peers}
                                                                    onChange={e => setNewController({...newController, peers: e.target.value})}
                                                                    placeholder="10.0.0.1,10.0.0.2"
                                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                                />
                                                            </div>
                                                        </div>
                                                        <div className="flex flex-wrap gap-4">
                                                            <label className="flex items-center gap-2 cursor-pointer">
                                                                <input
                                                                    type="checkbox"
                                                                    checked={newController.ebgp === 1}
                                                                    onChange={e => setNewController({...newController, ebgp: e.target.checked ? 1 : 0})}
                                                                    className="w-4 h-4 rounded"
                                                                />
                                                                <span className="text-sm">eBGP</span>
                                                            </label>
                                                            <label className="flex items-center gap-2 cursor-pointer">
                                                                <input
                                                                    type="checkbox"
                                                                    checked={newController['ebgp-multihop'] === 1}
                                                                    onChange={e => setNewController({...newController, 'ebgp-multihop': e.target.checked ? 1 : 0})}
                                                                    className="w-4 h-4 rounded"
                                                                />
                                                                <span className="text-sm">eBGP Multihop</span>
                                                            </label>
                                                            <label className="flex items-center gap-2 cursor-pointer">
                                                                <input
                                                                    type="checkbox"
                                                                    checked={newController['bgp-multipath-as-path-relax'] === 1}
                                                                    onChange={e => setNewController({...newController, 'bgp-multipath-as-path-relax': e.target.checked ? 1 : 0})}
                                                                    className="w-4 h-4 rounded"
                                                                />
                                                                <span className="text-sm">Multipath AS-Path Relax</span>
                                                            </label>
                                                        </div>
                                                    </>
                                                )}
                                                {newController.type === 'isis' && (
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">ISIS Domain</label>
                                                        <input
                                                            type="text"
                                                            value={newController['isis-domain'] || ''}
                                                            onChange={e => setNewController({...newController, 'isis-domain': e.target.value})}
                                                            placeholder="49.0001"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                    </div>
                                                )}
                                            </div>
                                            <div className="flex justify-end gap-3 mt-6">
                                                <button onClick={() => setShowAddController(false)} className="px-4 py-2 bg-proxmox-border hover:bg-proxmox-hover rounded-lg">
                                                    {t('cancel')}
                                                </button>
                                                <button
                                                    onClick={async () => {
                                                        if (!newController.controller) {
                                                            addToast('Controller name is required', 'error');
                                                            return;
                                                        }
                                                        try {
                                                            const payload = { controller: newController.controller, type: newController.type };
                                                            if (newController.asn) payload.asn = parseInt(newController.asn);
                                                            if (newController.peers) payload.peers = newController.peers;
                                                            if (newController.ebgp) payload.ebgp = 1;
                                                            if (newController['ebgp-multihop']) payload['ebgp-multihop'] = 1;
                                                            if (newController['bgp-multipath-as-path-relax']) payload['bgp-multipath-as-path-relax'] = 1;
                                                            if (newController['isis-domain']) payload['isis-domain'] = newController['isis-domain'];
                                                            
                                                            const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/controllers`, {
                                                                method: 'POST',
                                                                headers: { 'Content-Type': 'application/json' },
                                                                body: JSON.stringify(payload)
                                                            });
                                                            if (res.ok) {
                                                                addToast('Controller created - Click Apply to activate', 'success');
                                                                addToast('💡 Click "Apply / Reload" to deploy', 'info');
                                                                setShowAddController(false);
                                                                fetchAllData();
                                                            } else {
                                                                const err = await res.json();
                                                                addToast(err.error || 'Failed', 'error');
                                                            }
                                                        } catch (e) { addToast('Failed to create controller', 'error'); }
                                                    }}
                                                    className="px-4 py-2 bg-blue-600 hover:bg-blue-700 rounded-lg"
                                                >
                                                    {t('create')}
                                                </button>
                                            </div>
                                        </div>
                                    </div>
                                )}

                                {/* Add IPAM Modal */}
                                {showAddIpam && (
                                    <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4">
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-lg p-6">
                                            <h3 className="text-lg font-semibold mb-4">{t('addIpam') || 'Add IPAM'}</h3>
                                            <div className="space-y-4">
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('name') || 'Name'}</label>
                                                        <input
                                                            type="text"
                                                            value={newIpam.ipam}
                                                            onChange={e => setNewIpam({...newIpam, ipam: e.target.value})}
                                                            placeholder="myipam"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('type') || 'Type'}</label>
                                                        <select
                                                            value={newIpam.type}
                                                            onChange={e => setNewIpam({...newIpam, type: e.target.value})}
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        >
                                                            <option value="pve">PVE (built-in)</option>
                                                            <option value="netbox">Netbox</option>
                                                            <option value="phpipam">phpIPAM</option>
                                                        </select>
                                                    </div>
                                                </div>
                                                {newIpam.type !== 'pve' && (
                                                    <>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">URL</label>
                                                            <input
                                                                type="text"
                                                                value={newIpam.url}
                                                                onChange={e => setNewIpam({...newIpam, url: e.target.value})}
                                                                placeholder="https://netbox.example.com/api"
                                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                            />
                                                        </div>
                                                        <div>
                                                            <label className="block text-sm text-gray-400 mb-1">Token / API Key</label>
                                                            <input
                                                                type="password"
                                                                value={newIpam.token}
                                                                onChange={e => setNewIpam({...newIpam, token: e.target.value})}
                                                                placeholder="API token"
                                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                            />
                                                        </div>
                                                        {newIpam.type === 'phpipam' && (
                                                            <div>
                                                                <label className="block text-sm text-gray-400 mb-1">Section</label>
                                                                <input
                                                                    type="number"
                                                                    value={newIpam.section}
                                                                    onChange={e => setNewIpam({...newIpam, section: e.target.value})}
                                                                    placeholder="1"
                                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                                />
                                                            </div>
                                                        )}
                                                    </>
                                                )}
                                                <p className="text-xs text-gray-500">
                                                    {newIpam.type === 'pve' && 'Built-in PVE IPAM stores IP assignments locally in the cluster.'}
                                                    {newIpam.type === 'netbox' && 'Netbox is an open source IPAM and DCIM tool.'}
                                                    {newIpam.type === 'phpipam' && 'phpIPAM is an open source IP address management application.'}
                                                </p>
                                            </div>
                                            <div className="flex justify-end gap-3 mt-6">
                                                <button onClick={() => setShowAddIpam(false)} className="px-4 py-2 bg-proxmox-border hover:bg-proxmox-hover rounded-lg">
                                                    {t('cancel')}
                                                </button>
                                                <button
                                                    onClick={async () => {
                                                        if (!newIpam.ipam) {
                                                            addToast('IPAM name is required', 'error');
                                                            return;
                                                        }
                                                        try {
                                                            const payload = { ipam: newIpam.ipam, type: newIpam.type };
                                                            if (newIpam.url) payload.url = newIpam.url;
                                                            if (newIpam.token) payload.token = newIpam.token;
                                                            if (newIpam.section) payload.section = parseInt(newIpam.section);
                                                            
                                                            const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/ipams`, {
                                                                method: 'POST',
                                                                headers: { 'Content-Type': 'application/json' },
                                                                body: JSON.stringify(payload)
                                                            });
                                                            if (res.ok) {
                                                                addToast('IPAM created - Click Apply to activate', 'success');
                                                                addToast('💡 Click "Apply / Reload" to deploy', 'info');
                                                                setShowAddIpam(false);
                                                                fetchAllData();
                                                            } else {
                                                                const err = await res.json();
                                                                addToast(err.error || 'Failed', 'error');
                                                            }
                                                        } catch (e) { addToast('Failed to create IPAM', 'error'); }
                                                    }}
                                                    className="px-4 py-2 bg-green-600 hover:bg-green-700 rounded-lg"
                                                >
                                                    {t('create')}
                                                </button>
                                            </div>
                                        </div>
                                    </div>
                                )}

                                {/* Add DNS Modal */}
                                {showAddDns && (
                                    <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4">
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-lg p-6">
                                            <h3 className="text-lg font-semibold mb-4">{t('addDns') || 'Add DNS'}</h3>
                                            <div className="space-y-4">
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('name') || 'Name'}</label>
                                                        <input
                                                            type="text"
                                                            value={newDns.dns}
                                                            onChange={e => setNewDns({...newDns, dns: e.target.value})}
                                                            placeholder="mydns"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('type') || 'Type'}</label>
                                                        <select
                                                            value={newDns.type}
                                                            onChange={e => setNewDns({...newDns, type: e.target.value})}
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        >
                                                            <option value="powerdns">PowerDNS</option>
                                                        </select>
                                                    </div>
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">URL</label>
                                                    <input
                                                        type="text"
                                                        value={newDns.url}
                                                        onChange={e => setNewDns({...newDns, url: e.target.value})}
                                                        placeholder="http://powerdns.example.com:8081/api/v1/servers/localhost"
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                    />
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">API Key</label>
                                                    <input
                                                        type="password"
                                                        value={newDns.key}
                                                        onChange={e => setNewDns({...newDns, key: e.target.value})}
                                                        placeholder="PowerDNS API key"
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                    />
                                                </div>
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">TTL ({t('seconds')})</label>
                                                        <input
                                                            type="number"
                                                            value={newDns.ttl}
                                                            onChange={e => setNewDns({...newDns, ttl: e.target.value})}
                                                            placeholder="3600"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Reverse IPv6 Mask</label>
                                                        <input
                                                            type="number"
                                                            value={newDns.reversemaskv6}
                                                            onChange={e => setNewDns({...newDns, reversemaskv6: e.target.value})}
                                                            placeholder="64"
                                                            min="1"
                                                            max="128"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                    </div>
                                                </div>
                                                <p className="text-xs text-gray-500">
                                                    PowerDNS integration enables automatic DNS registration for VMs with static IPs.
                                                </p>
                                            </div>
                                            <div className="flex justify-end gap-3 mt-6">
                                                <button onClick={() => setShowAddDns(false)} className="px-4 py-2 bg-proxmox-border hover:bg-proxmox-hover rounded-lg">
                                                    {t('cancel')}
                                                </button>
                                                <button
                                                    onClick={async () => {
                                                        if (!newDns.dns || !newDns.url || !newDns.key) {
                                                            addToast('DNS name, URL and API key are required', 'error');
                                                            return;
                                                        }
                                                        try {
                                                            const payload = { 
                                                                dns: newDns.dns, 
                                                                type: newDns.type,
                                                                url: newDns.url,
                                                                key: newDns.key
                                                            };
                                                            if (newDns.ttl) payload.ttl = parseInt(newDns.ttl);
                                                            if (newDns.reversemaskv6) payload.reversemaskv6 = parseInt(newDns.reversemaskv6);
                                                            
                                                            const res = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/dns`, {
                                                                method: 'POST',
                                                                headers: { 'Content-Type': 'application/json' },
                                                                body: JSON.stringify(payload)
                                                            });
                                                            if (res.ok) {
                                                                addToast('DNS created - Click Apply to activate', 'success');
                                                                addToast('💡 Click "Apply / Reload" to deploy', 'info');
                                                                setShowAddDns(false);
                                                                fetchAllData();
                                                            } else {
                                                                const err = await res.json();
                                                                addToast(err.error || 'Failed', 'error');
                                                            }
                                                        } catch (e) { addToast('Failed to create DNS', 'error'); }
                                                    }}
                                                    className="px-4 py-2 bg-cyan-600 hover:bg-cyan-700 rounded-lg"
                                                >
                                                    {t('create')}
                                                </button>
                                            </div>
                                        </div>
                                    </div>
                                )}
                            </div>
                        )}

                        {/* Backup */}
                        {activeSection === 'backup' && (
                            <div className="space-y-4">
                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                    <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                        <h3 className="font-semibold">{t('backupJobs')}</h3>
                                        <button 
                                            onClick={() => setShowAddBackupJob(true)}
                                            className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm"
                                        >
                                            <Icons.Plus /> {t('add')}
                                        </button>
                                    </div>
                                    <table className="w-full">
                                        <thead className="bg-proxmox-dark">
                                            <tr>
                                                <th className="text-left p-3 text-sm text-gray-400">{t('enabled')}</th>
                                                <th className="text-left p-3 text-sm text-gray-400">Node</th>
                                                <th className="text-left p-3 text-sm text-gray-400">{t('schedule')}</th>
                                                <th className="text-left p-3 text-sm text-gray-400">Storage</th>
                                                <th className="text-left p-3 text-sm text-gray-400">Mode</th>
                                                <th className="text-left p-3 text-sm text-gray-400">VMs</th>
                                                <th className="text-left p-3 text-sm text-gray-400"></th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {backupJobs.length === 0 ? (
                                                <tr><td colSpan="7" className="p-8 text-center text-gray-500">{t('noBackupJobs')}</td></tr>
                                            ) : backupJobs.map((job, idx) => (
                                                <tr key={job.id || idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                    <td className="p-3">{job.enabled !== 0 ? <span className="text-green-400">✓</span> : <span className="text-gray-500">✗</span>}</td>
                                                    <td className="p-3">{job.node || t('all')}</td>
                                                    <td className="p-3 font-mono text-sm">{job.schedule || '-'}</td>
                                                    <td className="p-3">{job.storage || '-'}</td>
                                                    <td className="p-3">
                                                        <span className={`px-2 py-0.5 rounded text-xs ${
                                                            job.mode === 'snapshot' ? 'bg-green-500/20 text-green-400' :
                                                            job.mode === 'suspend' ? 'bg-yellow-500/20 text-yellow-400' :
                                                            'bg-blue-500/20 text-blue-400'
                                                        }`}>
                                                            {job.mode || 'snapshot'}
                                                        </span>
                                                    </td>
                                                    <td className="p-3 text-sm">{job.vmid || t('all')}</td>
                                                    <td className="p-3">
                                                        <div className="flex gap-1">
                                                            {/* NS May 2026 — Run-Now: triggers vzdump immediately */}
                                                            <button
                                                                onClick={async () => {
                                                                    try {
                                                                        const r = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/backup/${job.id}/run`, {
                                                                            method: 'POST',
                                                                            headers: { 'Content-Type': 'application/json' },
                                                                        });
                                                                        const j = await r.json();
                                                                        if (r.ok && j.upid && j.upid !== 'OK') {
                                                                            addToast?.(t('backupRunning') || 'Backup started', 'success');
                                                                            window.dispatchEvent(new CustomEvent('pegaprox-show-backup-progress', {
                                                                                detail: { upid: j.upid, node: j.node },
                                                                            }));
                                                                        } else if (r.ok) {
                                                                            addToast?.(t('backupRunning') || 'Backup started', 'success');
                                                                        } else {
                                                                            addToast?.(j.error || `HTTP ${r.status}`, 'error');
                                                                        }
                                                                    } catch (e) {
                                                                        addToast?.(String(e), 'error');
                                                                    }
                                                                }}
                                                                className="p-1 hover:bg-green-500/20 rounded text-green-400" title={t('runNow') || 'Run now'}>
                                                                {Icons.Play ? <Icons.Play className="w-4 h-4" /> : <span>▶</span>}
                                                            </button>
                                                            {/* LW Oct 2026 - what its runs did, read only */}
                                                            <button onClick={() => setBackupJobRuns(job)} className="p-1 hover:bg-blue-500/20 rounded text-gray-400 hover:text-blue-400"
                                                                title={t('bkpRunsHistory')} data-bkp-history={job.id}>
                                                                <Icons.Clock />
                                                            </button>
                                                            <button onClick={() => setEditBackupJob({...job})} className="p-1 hover:bg-blue-500/20 rounded text-blue-400" title="Edit"><Icons.Edit className="w-4 h-4" /></button>
                                                            <button onClick={() => deleteBackupJob(job.id)} className="p-1 hover:bg-red-500/20 rounded text-red-400" title="Delete"><Icons.Trash /></button>
                                                        </div>
                                                    </td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>

                                {backupJobRuns && <BackupJobRunsModal clusterId={clusterId} job={backupJobRuns} onClose={() => setBackupJobRuns(null)} />}

                                {/* Edit Backup Job Modal - #207 */}
                                {editBackupJob && (<div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70" onClick={() => setEditBackupJob(null)}><div className="w-full max-w-2xl bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden" onClick={e => e.stopPropagation()}><div className="p-4 border-b border-proxmox-border bg-proxmox-dark"><h3 className="font-semibold text-white flex items-center gap-2"><Icons.Edit className="w-4 h-4" />{t('editBackupJob') || 'Edit Backup Job'}</h3></div><div className="p-6 space-y-4"><div className="grid grid-cols-2 gap-4"><div><label className="block text-sm text-gray-400 mb-1">Storage *</label><select value={editBackupJob.storage || ''} onChange={e => setEditBackupJob({...editBackupJob, storage: e.target.value})} className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"><option value="">{t('selectStorage') || 'Select Storage'}</option>{(storage || []).filter(s => s.content?.includes('backup')).map(s => (<option key={s.storage} value={s.storage}>{s.storage}</option>))}</select></div><div><label className="block text-sm text-gray-400 mb-1">{t('schedule')}</label><input type="text" value={editBackupJob.schedule || ''} onChange={e => setEditBackupJob({...editBackupJob, schedule: e.target.value})} placeholder="e.g. 02:00, sat 03:00" className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" /></div></div><div className="grid grid-cols-2 gap-4"><div><label className="block text-sm text-gray-400 mb-1">Node</label><select value={editBackupJob.node || ''} onChange={e => setEditBackupJob({...editBackupJob, node: e.target.value})} className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"><option value="">{t('allNodes') || 'All Nodes'}</option>{(clusterNodes || []).map(n => (<option key={n.node} value={n.node}>{n.node}</option>))}</select></div><div><label className="block text-sm text-gray-400 mb-1">Mode</label><select value={editBackupJob.mode || 'snapshot'} onChange={e => setEditBackupJob({...editBackupJob, mode: e.target.value})} className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"><option value="snapshot">Snapshot</option><option value="suspend">Suspend</option><option value="stop">Stop</option></select></div></div><div className="grid grid-cols-2 gap-4"><div><label className="block text-sm text-gray-400 mb-1">{t('compression') || 'Compression'}</label><select value={editBackupJob.compress || 'zstd'} onChange={e => setEditBackupJob({...editBackupJob, compress: e.target.value})} className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"><option value="0">None</option><option value="gzip">GZIP</option><option value="lzo">LZO</option><option value="zstd">ZSTD</option></select></div><div><label className="block text-sm text-gray-400 mb-1">VM IDs ({t('optional')})</label><input type="text" value={editBackupJob.vmid || ''} onChange={e => setEditBackupJob({...editBackupJob, vmid: e.target.value})} placeholder="100,101,102 or empty for all" className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white" /></div></div><div className="grid grid-cols-2 gap-4"><div><label className="block text-sm text-gray-400 mb-1">{t('notification') || 'Notification'}</label><select value={editBackupJob.mailnotification || 'always'} onChange={e => setEditBackupJob({...editBackupJob, mailnotification: e.target.value})} className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"><option value="always">{t('always') || 'Always'}</option><option value="failure">{t('onFailure') || 'On Failure'}</option><option value="never">{t('never') || 'Never'}</option></select></div><div><label className="block text-sm text-gray-400 mb-1">Email ({t('optional')})</label><input type="email" value={editBackupJob.mailto || ''} onChange={e => setEditBackupJob({...editBackupJob, mailto: e.target.value})} placeholder="admin@example.com" className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white" /></div></div><div className="flex items-center gap-2"><input type="checkbox" checked={editBackupJob.enabled !== 0} onChange={e => setEditBackupJob({...editBackupJob, enabled: e.target.checked ? 1 : 0})} className="rounded" /><label className="text-sm text-gray-300">{t('enabled')}</label></div></div><div className="p-4 border-t border-proxmox-border bg-proxmox-dark flex justify-end gap-3"><button onClick={() => setEditBackupJob(null)} className="px-4 py-2 text-gray-400 hover:text-white">{t('cancel')}</button><button onClick={updateBackupJob} disabled={!editBackupJob.storage} className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 rounded-lg disabled:opacity-50">{t('save') || 'Save'}</button></div></div></div>)}

                                {/* Add Backup Job Modal */}
                                {showAddBackupJob && (
                                    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70" onClick={() => setShowAddBackupJob(false)}>
                                        <div className="w-full max-w-2xl bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden" onClick={e => e.stopPropagation()}>
                                            <div className="p-4 border-b border-proxmox-border bg-proxmox-dark">
                                                <h3 className="font-semibold text-white flex items-center gap-2">
                                                    <Icons.Clock />
                                                    {t('createBackupJob') || 'Create Backup Job'}
                                                </h3>
                                            </div>
                                            <div className="p-6 space-y-4">
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Storage *</label>
                                                        <select
                                                            value={newBackupJob.storage}
                                                            onChange={e => setNewBackupJob({...newBackupJob, storage: e.target.value})}
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        >
                                                            <option value="">{t('selectStorage') || 'Select Storage'}</option>
                                                            {(storage || []).filter(s => s.content?.includes('backup')).map(s => (
                                                                <option key={s.storage} value={s.storage}>{s.storage}</option>
                                                            ))}
                                                        </select>
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('schedule')}</label>
                                                        <select
                                                            value={['hourly', 'daily', 'weekly', 'monthly'].includes(newBackupJob.schedule) ? newBackupJob.schedule : 'custom'}
                                                            onChange={e => {
                                                                if(e.target.value === 'custom') {
                                                                    setNewBackupJob({...newBackupJob, schedule: '02:00'});
                                                                } else {
                                                                    setNewBackupJob({...newBackupJob, schedule: e.target.value});
                                                                }
                                                            }}
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        >
                                                            <option value="hourly">{t('hourly') || 'Hourly'}</option>
                                                            <option value="daily">{t('daily') || 'Daily'} (02:00)</option>
                                                            <option value="weekly">{t('weekly') || 'Weekly'} (Sun 02:00)</option>
                                                            <option value="monthly">{t('monthly') || 'Monthly'} (1st 02:00)</option>
                                                            <option value="custom">{t('custom') || 'Custom'}</option>
                                                        </select>
                                                        {!['hourly', 'daily', 'weekly', 'monthly'].includes(newBackupJob.schedule) && (
                                                            <input
                                                                type="text"
                                                                value={newBackupJob.schedule}
                                                                onChange={e => setNewBackupJob({...newBackupJob, schedule: e.target.value})}
                                                                placeholder="e.g. 02:00, sat 03:00, *-*-01 04:00"
                                                                className="w-full mt-2 px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm"
                                                            />
                                                        )}
                                                    </div>
                                                </div>
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Node</label>
                                                        <select
                                                            value={newBackupJob.node}
                                                            onChange={e => setNewBackupJob({...newBackupJob, node: e.target.value})}
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        >
                                                            <option value="">{t('allNodes') || 'All Nodes'}</option>
                                                            {(clusterNodes || []).map(n => (
                                                                <option key={n.node} value={n.node}>{n.node}</option>
                                                            ))}
                                                        </select>
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Mode</label>
                                                        <select
                                                            value={newBackupJob.mode}
                                                            onChange={e => setNewBackupJob({...newBackupJob, mode: e.target.value})}
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        >
                                                            <option value="snapshot">Snapshot</option>
                                                            <option value="suspend">Suspend</option>
                                                            <option value="stop">Stop</option>
                                                        </select>
                                                    </div>
                                                </div>
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('compression') || 'Compression'}</label>
                                                        <select
                                                            value={newBackupJob.compress}
                                                            onChange={e => setNewBackupJob({...newBackupJob, compress: e.target.value})}
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        >
                                                            <option value="0">None</option>
                                                            <option value="gzip">GZIP</option>
                                                            <option value="lzo">LZO</option>
                                                            <option value="zstd">ZSTD (recommended)</option>
                                                        </select>
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">VM IDs ({t('optional')})</label>
                                                        <input
                                                            type="text"
                                                            value={newBackupJob.vmid}
                                                            onChange={e => setNewBackupJob({...newBackupJob, vmid: e.target.value})}
                                                            placeholder="100,101,102 or empty for all"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                    </div>
                                                </div>
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('notification') || 'Notification'}</label>
                                                        <select
                                                            value={newBackupJob.mailnotification}
                                                            onChange={e => setNewBackupJob({...newBackupJob, mailnotification: e.target.value})}
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        >
                                                            <option value="always">{t('always') || 'Always'}</option>
                                                            <option value="failure">{t('onFailure') || 'On Failure'}</option>
                                                            <option value="never">{t('never') || 'Never'}</option>
                                                        </select>
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Email ({t('optional')})</label>
                                                        <input
                                                            type="email"
                                                            value={newBackupJob.mailto}
                                                            onChange={e => setNewBackupJob({...newBackupJob, mailto: e.target.value})}
                                                            placeholder="admin@example.com"
                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                        />
                                                    </div>
                                                </div>
                                                <div className="flex items-center gap-2">
                                                    <input
                                                        type="checkbox"
                                                        checked={newBackupJob.enabled === 1}
                                                        onChange={e => setNewBackupJob({...newBackupJob, enabled: e.target.checked ? 1 : 0})}
                                                        className="rounded"
                                                    />
                                                    <label className="text-sm text-gray-300">{t('enabled')}</label>
                                                </div>
                                            </div>
                                            <div className="p-4 border-t border-proxmox-border bg-proxmox-dark flex justify-end gap-3">
                                                <button
                                                    onClick={() => setShowAddBackupJob(false)}
                                                    className="px-4 py-2 text-gray-400 hover:text-white"
                                                >
                                                    {t('cancel')}
                                                </button>
                                                <button
                                                    onClick={createBackupJob}
                                                    disabled={!newBackupJob.storage}
                                                    className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 rounded-lg disabled:opacity-50 disabled:cursor-not-allowed"
                                                >
                                                    {t('create')}
                                                </button>
                                            </div>
                                        </div>
                                    </div>
                                )}

                                {/* LW May 2026 — PVE 9.2 SDN extras: fabrics + route-maps + prefix-lists.
                                    Lazy-loaded so we don't 404-spam pre-9.2 clusters on every render. */}
                                {sdnData.available && (
                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-4 mt-4">
                                        <div className="flex items-center justify-between mb-3">
                                            <h3 className="text-sm font-medium text-white flex items-center gap-2">
                                                <Icons.Layers className="w-4 h-4 text-orange-400" />
                                                PVE 9.2 SDN extras
                                                <span className="text-[10px] text-gray-500">(fabrics · route-maps · prefix-lists)</span>
                                            </h3>
                                            <button
                                                onClick={async () => {
                                                    try {
                                                        const [fr, rmr, plr] = await Promise.all([
                                                            authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/fabrics`),
                                                            authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/routemaps`),
                                                            authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/prefixlists`),
                                                        ]);
                                                        setSdn92Fabrics(fr.ok ? (await fr.json()) || [] : []);
                                                        setSdn92RouteMaps(rmr.ok ? (await rmr.json()) || [] : []);
                                                        setSdn92PrefixLists(plr.ok ? (await plr.json()) || [] : []);
                                                        setSdn92Loaded(true);
                                                    } catch (e) {
                                                        addToast('Failed to load PVE 9.2 SDN extras: ' + e, 'error');
                                                    }
                                                }}
                                                className="px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-border border border-proxmox-border rounded text-xs text-gray-300 hover:text-white flex items-center gap-1.5">
                                                <Icons.RefreshCw className="w-3 h-3" />
                                                {sdn92Loaded ? 'Refresh' : 'Load'}
                                            </button>
                                        </div>

                                        {!sdn92Loaded ? (
                                            <p className="text-xs text-gray-500">
                                                Click Load to fetch fabrics + route-maps + prefix-lists. Pre-PVE-9.2 clusters will show empty lists (endpoints don't exist).
                                            </p>
                                        ) : (
                                            <div className="grid grid-cols-3 gap-3">
                                                {/* Fabrics */}
                                                <div className="bg-proxmox-dark/50 rounded-lg p-3 border border-proxmox-border">
                                                    <div className="flex items-center justify-between mb-2">
                                                        <div className="text-xs font-medium text-gray-300">Fabrics <span className="text-gray-500">({sdn92Fabrics.length})</span></div>
                                                        <button onClick={() => { setSdn92AddType('fabric'); setSdn92Form({ name: '', protocol: 'openfabric', comment: '' }); }}
                                                            className="text-xs text-orange-400 hover:text-orange-300">+ add</button>
                                                    </div>
                                                    {sdn92Fabrics.length === 0 ? (
                                                        <p className="text-[11px] text-gray-500">none</p>
                                                    ) : (
                                                        <ul className="space-y-1">
                                                            {sdn92Fabrics.map(f => (
                                                                <li key={f.fabric} className="flex items-center justify-between text-xs">
                                                                    <span className="font-mono text-gray-300">{f.fabric} <span className="text-gray-500">[{f.protocol}]</span></span>
                                                                    <button onClick={async () => {
                                                                        if (!confirm(`Delete fabric '${f.fabric}'?`)) return;
                                                                        const r = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/fabrics/${f.fabric}`, {method:'DELETE'});
                                                                        if (r.ok) { setSdn92Fabrics(sdn92Fabrics.filter(x => x.fabric !== f.fabric)); addToast('Fabric deleted', 'success'); }
                                                                        else { addToast('Delete failed: ' + (await r.text()), 'error'); }
                                                                    }} className="text-red-400 hover:text-red-300">×</button>
                                                                </li>
                                                            ))}
                                                        </ul>
                                                    )}
                                                </div>
                                                {/* Route-Maps */}
                                                <div className="bg-proxmox-dark/50 rounded-lg p-3 border border-proxmox-border">
                                                    <div className="flex items-center justify-between mb-2">
                                                        <div className="text-xs font-medium text-gray-300">Route-Maps <span className="text-gray-500">({sdn92RouteMaps.length})</span></div>
                                                        <button onClick={() => { setSdn92AddType('routemap'); setSdn92Form({ name: '', protocol: '', comment: '' }); }}
                                                            className="text-xs text-orange-400 hover:text-orange-300">+ add</button>
                                                    </div>
                                                    {sdn92RouteMaps.length === 0 ? (
                                                        <p className="text-[11px] text-gray-500">none</p>
                                                    ) : (
                                                        <ul className="space-y-1">
                                                            {sdn92RouteMaps.map(rm => {
                                                                const key = rm.routemap || rm.name || JSON.stringify(rm).slice(0,16);
                                                                return (
                                                                    <li key={key} className="flex items-center justify-between text-xs">
                                                                        <span className="font-mono text-gray-300">{key}</span>
                                                                        <button onClick={async () => {
                                                                            if (!confirm(`Delete route-map '${key}'?`)) return;
                                                                            const r = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/routemaps/${key}`, {method:'DELETE'});
                                                                            if (r.ok) { setSdn92RouteMaps(sdn92RouteMaps.filter(x => (x.routemap||x.name) !== key)); addToast('Route-map deleted','success'); }
                                                                            else { addToast('Delete failed: ' + (await r.text()),'error'); }
                                                                        }} className="text-red-400 hover:text-red-300">×</button>
                                                                    </li>
                                                                );
                                                            })}
                                                        </ul>
                                                    )}
                                                </div>
                                                {/* Prefix-Lists */}
                                                <div className="bg-proxmox-dark/50 rounded-lg p-3 border border-proxmox-border">
                                                    <div className="flex items-center justify-between mb-2">
                                                        <div className="text-xs font-medium text-gray-300">Prefix-Lists <span className="text-gray-500">({sdn92PrefixLists.length})</span></div>
                                                        <button onClick={() => { setSdn92AddType('prefixlist'); setSdn92Form({ name: '', protocol: '', comment: '' }); }}
                                                            className="text-xs text-orange-400 hover:text-orange-300">+ add</button>
                                                    </div>
                                                    {sdn92PrefixLists.length === 0 ? (
                                                        <p className="text-[11px] text-gray-500">none</p>
                                                    ) : (
                                                        <ul className="space-y-1">
                                                            {sdn92PrefixLists.map(pl => {
                                                                const key = pl.prefixlist || pl.name || JSON.stringify(pl).slice(0,16);
                                                                return (
                                                                    <li key={key} className="flex items-center justify-between text-xs">
                                                                        <span className="font-mono text-gray-300">{key}</span>
                                                                        <button onClick={async () => {
                                                                            if (!confirm(`Delete prefix-list '${key}'?`)) return;
                                                                            const r = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/prefixlists/${key}`, {method:'DELETE'});
                                                                            if (r.ok) { setSdn92PrefixLists(sdn92PrefixLists.filter(x => (x.prefixlist||x.name) !== key)); addToast('Prefix-list deleted','success'); }
                                                                            else { addToast('Delete failed: ' + (await r.text()),'error'); }
                                                                        }} className="text-red-400 hover:text-red-300">×</button>
                                                                    </li>
                                                                );
                                                            })}
                                                        </ul>
                                                    )}
                                                </div>
                                            </div>
                                        )}

                                        {/* Add modal — minimal shared form for all 3 types */}
                                        {sdn92AddType && (
                                            <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
                                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-5 max-w-md w-full mx-4">
                                                    <h4 className="text-sm font-medium text-white mb-3">
                                                        Add {sdn92AddType}
                                                    </h4>
                                                    <div className="space-y-3">
                                                        <div>
                                                            <label className="block text-xs text-gray-400 mb-1">Name</label>
                                                            <input type="text" value={sdn92Form.name}
                                                                onChange={e => setSdn92Form({...sdn92Form, name: e.target.value})}
                                                                placeholder={sdn92AddType === 'fabric' ? 'fabric1' : (sdn92AddType === 'routemap' ? 'rmap1' : 'plist1')}
                                                                className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                                        </div>
                                                        {sdn92AddType === 'fabric' && (
                                                            <div>
                                                                <label className="block text-xs text-gray-400 mb-1">Protocol</label>
                                                                <select value={sdn92Form.protocol}
                                                                    onChange={e => setSdn92Form({...sdn92Form, protocol: e.target.value})}
                                                                    className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                                    <option value="openfabric">openfabric</option>
                                                                    <option value="ospf">ospf</option>
                                                                    <option value="wireguard">wireguard (PVE 9.2+)</option>
                                                                    <option value="bgp">bgp (PVE 9.2+)</option>
                                                                </select>
                                                            </div>
                                                        )}
                                                        <div>
                                                            <label className="block text-xs text-gray-400 mb-1">Comment (optional)</label>
                                                            <input type="text" value={sdn92Form.comment}
                                                                onChange={e => setSdn92Form({...sdn92Form, comment: e.target.value})}
                                                                className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                        <p className="text-[11px] text-gray-500">
                                                            Per-protocol details (wireguard endpoints, BGP ASN, OSPF area etc.) need to be set via the PVE web UI — PegaProx exposes the basic create here for inventory, you'll finish the config in PVE.
                                                        </p>
                                                    </div>
                                                    <div className="flex justify-end gap-2 mt-4">
                                                        <button onClick={() => setSdn92AddType(null)}
                                                            className="px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-border rounded text-xs">Cancel</button>
                                                        <button
                                                            disabled={!sdn92Form.name.trim()}
                                                            onClick={async () => {
                                                                const name = sdn92Form.name.trim();
                                                                if (!name) return;
                                                                let path, body;
                                                                if (sdn92AddType === 'fabric') {
                                                                    path = 'fabrics';
                                                                    body = { fabric: name, protocol: sdn92Form.protocol };
                                                                } else if (sdn92AddType === 'routemap') {
                                                                    path = 'routemaps';
                                                                    body = { routemap: name };
                                                                } else {
                                                                    path = 'prefixlists';
                                                                    body = { prefixlist: name };
                                                                }
                                                                if (sdn92Form.comment) body.comment = sdn92Form.comment;
                                                                const r = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/sdn/${path}`, {
                                                                    method: 'POST',
                                                                    headers: {'Content-Type': 'application/json'},
                                                                    body: JSON.stringify(body),
                                                                });
                                                                if (r.ok) {
                                                                    addToast('Created — reload list to see', 'success');
                                                                    setSdn92AddType(null);
                                                                    setSdn92Loaded(false);
                                                                } else {
                                                                    addToast('Create failed: ' + (await r.text()), 'error');
                                                                }
                                                            }}
                                                            className="px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 disabled:opacity-50 rounded text-xs">
                                                            Create
                                                        </button>
                                                    </div>
                                                </div>
                                            </div>
                                        )}
                                    </div>
                                )}
                            </div>
                        )}

                        {/* Replication - NS: Mar 2026 expanded for Issue #103 */}
                        {activeSection === 'replication' && (
                            <div className="space-y-4">
                                {/* Info banner */}
                                <div className="bg-blue-500/10 border border-blue-500/30 rounded-xl p-4">
                                    <div className="flex items-start gap-3">
                                        <Icons.Info className="w-5 h-5 text-blue-400 mt-0.5 flex-shrink-0" />
                                        <div>
                                            <h4 className="text-blue-400 font-medium mb-1">{t('replicationInfoTitle') || 'VM Replication'}</h4>
                                            <p className="text-sm text-gray-300">
                                                {t('replicationInfoDesc') || 'Keep VM data synchronized between nodes for failover and disaster recovery. Two modes available:'}
                                            </p>
                                            <ul className="text-sm text-gray-400 mt-2 space-y-1">
                                                <li><span className="text-purple-400 font-medium">ZFS Native</span> — {t('zfsNativeDesc') || 'Incremental ZFS send/recv. Fast and efficient, requires ZFS on both nodes.'}</li>
                                                <li><span className="text-blue-400 font-medium">Snapshot</span> — {t('snapshotDesc') || 'Clone + migrate approach. Works with any storage (LVM, dir, etc).'}</li>
                                            </ul>
                                        </div>
                                    </div>
                                </div>

                                {/* ZFS Native Replication */}
                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                    <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                        <h3 className="font-semibold flex items-center gap-2">
                                            <Icons.RefreshCw className="w-4 h-4 text-purple-400" />
                                            <span>ZFS {t('replication') || 'Replication'}</span>
                                            <span className="text-xs text-purple-400 bg-purple-500/10 px-1.5 py-0.5 rounded">native</span>
                                        </h3>
                                        <div className="flex items-center gap-2">
                                            <button onClick={refreshReplication} className="p-1.5 text-gray-400 hover:text-white rounded-lg hover:bg-proxmox-dark transition-colors" title={t('refresh')}>
                                                <Icons.RefreshCw className="w-4 h-4" />
                                            </button>
                                            <button onClick={async () => {
                                                try {
                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/resources`);
                                                    if (res?.ok) {
                                                        const all = await res.json();
                                                        setReplVms(all.filter(r => r.type === 'qemu' || r.type === 'lxc'));
                                                    }
                                                } catch(e) { console.error('Failed to load VMs:', e); }
                                                setReplType('zfs');
                                                setNewReplication({ vmid: '', target: '', schedule: '*/15', rate: '', comment: '', target_storage: '', target_vmid: '' });
                                                setShowAddReplication(true);
                                            }} className="flex items-center gap-1.5 px-3 py-1.5 bg-purple-600 hover:bg-purple-700 rounded-lg text-sm transition-colors">
                                                <Icons.Plus className="w-4 h-4" />
                                                {t('addReplication') || 'Add'}
                                            </button>
                                        </div>
                                    </div>
                                    <div className="overflow-x-auto">
                                        <table className="w-full">
                                            <thead className="bg-proxmox-dark">
                                                <tr>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('status')}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">VM/CT</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Job ID</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('source') || 'Source'}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('target') || 'Target'}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('replicationSchedule') || 'Schedule'}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('lastSync') || 'Last Sync'}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('duration') || 'Duration'}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('actions')}</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {replicationJobs.length === 0 ? (
                                                    <tr><td colSpan="9" className="p-6 text-center text-gray-500 text-sm">
                                                        {t('noReplicationJobs') || 'No Replication Jobs'}
                                                        {clusterNodes.length < 2 && <span className="block text-xs text-yellow-600 mt-1">{t('replicationNeedsTwoNodes')}</span>}
                                                    </td></tr>
                                                ) : replicationJobs.map((job, idx) => {
                                                    const hasError = job.fail_count > 0 || job.error;
                                                    const lastSync = job.last_sync ? new Date(job.last_sync * 1000).toLocaleString() : '-';
                                                    const dur = job.duration != null ? `${job.duration.toFixed(1)}s` : '-';
                                                    return (
                                                        <tr key={job.id || idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                            <td className="p-3">
                                                                {job.disable ? (
                                                                    <span className="text-gray-500 text-xs px-1.5 py-0.5 bg-gray-700/50 rounded">{t('disabled')}</span>
                                                                ) : hasError ? (
                                                                    <span className="text-red-400 text-xs px-1.5 py-0.5 bg-red-500/10 rounded flex items-center gap-1 w-fit" title={job.error || ''}>
                                                                        <Icons.AlertTriangle className="w-3 h-3" /> {t('error')}
                                                                    </span>
                                                                ) : (
                                                                    <span className="text-green-400 text-xs px-1.5 py-0.5 bg-green-500/10 rounded">OK</span>
                                                                )}
                                                            </td>
                                                            <td className="p-3 font-mono">{job.guest}</td>
                                                            <td className="p-3 text-sm text-gray-400">{job.id}</td>
                                                            <td className="p-3">{job.source || '-'}</td>
                                                            <td className="p-3">{job.target}</td>
                                                            <td className="p-3 font-mono text-sm">{job.schedule}</td>
                                                            <td className="p-3 text-sm">{lastSync}</td>
                                                            <td className="p-3 text-sm font-mono">{dur}</td>
                                                            <td className="p-3">
                                                                <div className="flex items-center gap-1">
                                                                    <button onClick={() => runReplicationNow(job.id)} className="p-1 text-gray-400 hover:text-blue-400 transition-colors" title={t('runNow') || 'Run Now'}>
                                                                        <Icons.Play className="w-4 h-4" />
                                                                    </button>
                                                                    <button onClick={() => deleteReplicationJob(job.id)} className="p-1 text-gray-400 hover:text-red-400 transition-colors" title={t('delete')}>
                                                                        <Icons.Trash2 className="w-4 h-4" />
                                                                    </button>
                                                                </div>
                                                            </td>
                                                        </tr>
                                                    );
                                                })}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>

                                {/* Snapshot-based Replication - works with any storage */}
                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                    <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                        <h3 className="font-semibold flex items-center gap-2">
                                            <Icons.Copy className="w-4 h-4 text-blue-400" />
                                            <span>Snapshot {t('replication') || 'Replication'}</span>
                                            <span className="text-xs text-blue-400 bg-blue-500/10 px-1.5 py-0.5 rounded">{t('anyStorage') || 'any storage'}</span>
                                            <span className="text-xs text-orange-400 bg-orange-500/10 px-1.5 py-0.5 rounded">+ Cross-Cluster</span>
                                        </h3>
                                        <div className="flex items-center gap-2">
                                            <button onClick={refreshReplication} className="p-1.5 text-gray-400 hover:text-white rounded-lg hover:bg-proxmox-dark transition-colors" title={t('refresh')}>
                                                <Icons.RefreshCw className="w-4 h-4" />
                                            </button>
                                            <button onClick={async () => {
                                                try {
                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/resources`);
                                                    if (res?.ok) {
                                                        const all = await res.json();
                                                        setReplVms(all.filter(r => r.type === 'qemu' || r.type === 'lxc'));
                                                    }
                                                } catch(e) { console.error('Failed to load VMs:', e); }
                                                setReplType('snapshot');
                                                setNewReplication({ vmid: '', target: '', schedule: '0 */6 * * *', rate: '', comment: '', target_storage: '' });
                                                setShowAddReplication(true);
                                            }} className="flex items-center gap-1.5 px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm transition-colors">
                                                <Icons.Plus className="w-4 h-4" />
                                                {t('addReplication') || 'Add'}
                                            </button>
                                        </div>
                                    </div>
                                    <div className="overflow-x-auto">
                                        <table className="w-full">
                                            <thead className="bg-proxmox-dark">
                                                <tr>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('status')}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('type') || 'Type'}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">VM/CT</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('target') || 'Target'}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('storage') || 'Storage'}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('replicationSchedule') || 'Schedule'}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('lastSync') || 'Last Run'}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('actions')}</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {snapshotReplJobs.length === 0 ? (
                                                    <tr><td colSpan="8" className="p-6 text-center text-gray-500 text-sm">
                                                        {t('noSnapshotReplJobs') || 'No snapshot replication jobs'}
                                                    </td></tr>
                                                ) : snapshotReplJobs.map((job) => {
                                                    const st = job.last_status;
                                                    const isCrossCluster = job.source_cluster !== job.target_cluster;
                                                    return (
                                                        <tr key={job.id} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                            <td className="p-3">
                                                                {!job.enabled ? (
                                                                    <span className="text-gray-500 text-xs px-1.5 py-0.5 bg-gray-700/50 rounded">{t('disabled')}</span>
                                                                ) : st === 'error' ? (
                                                                    <span className="text-red-400 text-xs px-1.5 py-0.5 bg-red-500/10 rounded flex items-center gap-1 w-fit" title={job.last_error || ''}>
                                                                        <Icons.AlertTriangle className="w-3 h-3" /> {t('error')}
                                                                    </span>
                                                                ) : st === 'ok' ? (
                                                                    <span className="text-green-400 text-xs px-1.5 py-0.5 bg-green-500/10 rounded">OK</span>
                                                                ) : (
                                                                    <span className="text-gray-400 text-xs px-1.5 py-0.5 bg-gray-700/50 rounded">{t('pending') || 'Pending'}</span>
                                                                )}
                                                            </td>
                                                            <td className="p-3">
                                                                {isCrossCluster ? (
                                                                    <span className="text-xs px-1.5 py-0.5 bg-orange-500/10 text-orange-400 rounded">Cross-Cluster</span>
                                                                ) : (
                                                                    <span className="text-xs px-1.5 py-0.5 bg-blue-500/10 text-blue-400 rounded">{t('local') || 'Local'}</span>
                                                                )}
                                                            </td>
                                                            <td className="p-3 font-mono">{job.vmid}</td>
                                                            <td className="p-3">
                                                                {isCrossCluster ? (
                                                                    <span className="flex items-center gap-1">
                                                                        <Icons.Globe className="w-3 h-3 text-orange-400" />
                                                                        {job.target_cluster}
                                                                    </span>
                                                                ) : (
                                                                    <span>{job.target_node || '-'}</span>
                                                                )}
                                                            </td>
                                                            <td className="p-3 text-sm text-gray-400">{job.target_storage || 'local-lvm'}</td>
                                                            <td className="p-3 font-mono text-sm">{job.schedule}</td>
                                                            <td className="p-3 text-sm">{job.last_run ? new Date(job.last_run).toLocaleString() : '-'}</td>
                                                            <td className="p-3">
                                                                <div className="flex items-center gap-1">
                                                                    <button onClick={() => runSnapshotReplNow(job.id)} className="p-1 text-gray-400 hover:text-blue-400 transition-colors" title={t('runNow') || 'Run Now'}>
                                                                        <Icons.Play className="w-4 h-4" />
                                                                    </button>
                                                                    <button onClick={() => deleteSnapshotReplJob(job.id)} className="p-1 text-gray-400 hover:text-red-400 transition-colors" title={t('delete')}>
                                                                        <Icons.Trash2 className="w-4 h-4" />
                                                                    </button>
                                                                </div>
                                                            </td>
                                                        </tr>
                                                    );
                                                })}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>

                                {/* Create Replication Modal */}
                                {showAddReplication && (
                                    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={e => e.target === e.currentTarget && setShowAddReplication(false)}>
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-md shadow-xl">
                                            <div className="p-4 border-b border-proxmox-border">
                                                <h3 className="font-semibold flex items-center gap-2">
                                                    <Icons.RefreshCw className="w-4 h-4" />
                                                    {t('createReplicationJob') || 'Create Replication Job'}
                                                    <span className={`text-xs px-1.5 py-0.5 rounded ${replType === 'zfs' ? 'text-purple-400 bg-purple-500/10' : 'text-blue-400 bg-blue-500/10'}`}>
                                                        {replType === 'zfs' ? 'ZFS Native' : 'Snapshot'}
                                                    </span>
                                                </h3>
                                            </div>
                                            <div className="p-4 space-y-4">
                                                {/* MK Apr 2026 (#320) — make it explicit up-front that this dialog
                                                    only does intra-cluster replication. The previous wording
                                                    only fired AFTER you'd selected a VM and the dropdown happened to
                                                    be empty; users with multi-node clusters who actually wanted
                                                    cross-cluster replication never saw it. */}
                                                <div className="bg-blue-500/10 border border-blue-500/30 text-blue-200 text-xs p-2 rounded">
                                                    {t('intraClusterReplOnlyHint') ||
                                                        'This dialog creates replication within the current cluster. For replication across clusters, open the VM → Configure → Replication → Cross-Cluster tab.'}
                                                </div>
                                                {/* VM select */}
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">VM / CT</label>
                                                    <select
                                                        value={newReplication.vmid}
                                                        onChange={e => setNewReplication({...newReplication, vmid: e.target.value})}
                                                        className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg px-3 py-2 text-sm"
                                                    >
                                                        <option value="">{t('selectVm') || '-- Select VM --'}</option>
                                                        {replVms.map(vm => (
                                                            <option key={vm.vmid} value={vm.vmid}>
                                                                {vm.vmid} - {vm.name || 'unnamed'} ({vm.type === 'qemu' ? 'VM' : 'CT'}) [{vm.node}]
                                                            </option>
                                                        ))}
                                                    </select>
                                                </div>
                                                {/* Target node */}
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">{t('targetNode') || 'Target Node'}</label>
                                                    {(() => {
                                                        const selectedVm = replVms.find(v => String(v.vmid) === String(newReplication.vmid));
                                                        const otherNodes = clusterNodes.filter(n => selectedVm ? n.name !== selectedVm.node : true);
                                                        // LW Apr 2026 - #320: if the only node is the source node, user probably
                                                        // wants cross-cluster replication — point them at the right UI
                                                        if (newReplication.vmid && otherNodes.length === 0) {
                                                            return (
                                                                <div className="bg-yellow-500/10 border border-yellow-500/30 text-yellow-300 text-xs p-2 rounded">
                                                                    {t('noOtherNodeForRepl') || 'No other node available in this cluster. For replication across clusters, open the VM → Configure → Replication → Cross-Cluster tab.'}
                                                                </div>
                                                            );
                                                        }
                                                        return (
                                                            <select
                                                                value={newReplication.target}
                                                                onChange={e => setNewReplication({...newReplication, target: e.target.value})}
                                                                className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg px-3 py-2 text-sm"
                                                            >
                                                                <option value="">{t('selectNode') || '-- Select Node --'}</option>
                                                                {otherNodes.map(n => (
                                                                    <option key={n.name} value={n.name}>{n.name}</option>
                                                                ))}
                                                            </select>
                                                        );
                                                    })()}
                                                </div>
                                                {/* Target storage - only for snapshot mode */}
                                                {replType === 'snapshot' && (
                                                    <>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('targetStorage') || 'Target Storage'}</label>
                                                        <select
                                                            value={newReplication.target_storage}
                                                            onChange={e => setNewReplication({...newReplication, target_storage: e.target.value})}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg px-3 py-2 text-sm"
                                                        >
                                                            <option value="">local-lvm ({t('default')})</option>
                                                            {storage.map(s => (
                                                                <option key={s.storage} value={s.storage}>{s.storage} ({s.type})</option>
                                                            ))}
                                                        </select>
                                                    </div>
                                                    {/* #174 aderumier — replication transfer mode */}
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('replMode') || 'Transfer mode'}</label>
                                                        <select
                                                            value={newReplication.mode || 'full'}
                                                            onChange={e => setNewReplication({...newReplication, mode: e.target.value})}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg px-3 py-2 text-sm"
                                                        >
                                                            <option value="full">{t('replModeFull') || 'Full (clone + migrate every run)'}</option>
                                                            <option value="incremental">{t('replModeIncremental') || 'Incremental (RBD/ZFS delta — scales for big VMs)'}</option>
                                                        </select>
                                                        <p className="text-xs text-gray-500 mt-1">
                                                            {t('replModeHint') || 'Incremental ships only the changed blocks since the last snapshot when the VM\'s disks are Ceph RBD (or ZFS) on both clusters; otherwise it falls back to full.'}
                                                        </p>
                                                    </div>
                                                    </>
                                                )}
                                                {/* Target VMID - snapshot mode only (#552) */}
                                                {replType === 'snapshot' && (
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('targetVmidOptional') || 'Target VMID (optional)'}</label>
                                                        <input
                                                            type="number"
                                                            min="100"
                                                            value={newReplication.target_vmid || ''}
                                                            onChange={e => setNewReplication({...newReplication, target_vmid: e.target.value})}
                                                            placeholder={t('autoNextId') || 'auto'}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg px-3 py-2 text-sm"
                                                        />
                                                    </div>
                                                )}
                                                {/* Schedule */}
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">{t('replicationSchedule') || 'Schedule'}</label>
                                                    <select
                                                        value={replType === 'zfs'
                                                            ? (['*/1', '*/5', '*/15', '*/30', '0 */1 * * *', '0 */6 * * *', '0 0 * * *'].includes(newReplication.schedule) ? newReplication.schedule : 'custom')
                                                            : (['*/15', '*/30', '0 */1 * * *', '0 */6 * * *', '0 0 * * *'].includes(newReplication.schedule) ? newReplication.schedule : 'custom')
                                                        }
                                                        onChange={e => {
                                                            if (e.target.value === 'custom') return;
                                                            setNewReplication({...newReplication, schedule: e.target.value});
                                                        }}
                                                        className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg px-3 py-2 text-sm"
                                                    >
                                                        {replType === 'zfs' && <option value="*/1">{t('everyMinute') || 'Every minute'}</option>}
                                                        {replType === 'zfs' && <option value="*/5">{t('every5Min') || 'Every 5 minutes'}</option>}
                                                        <option value="*/15">{t('every15Min') || 'Every 15 minutes'}{replType === 'zfs' ? ` (${t('default')})` : ''}</option>
                                                        <option value="*/30">{t('every30Min') || 'Every 30 minutes'}</option>
                                                        <option value="0 */1 * * *">{t('everyHour') || 'Every hour'}</option>
                                                        <option value="0 */6 * * *">{t('every6Hours') || 'Every 6 hours'}{replType === 'snapshot' ? ` (${t('default')})` : ''}</option>
                                                        <option value="0 0 * * *">{t('daily') || 'Daily'}</option>
                                                        <option value="custom">{t('custom') || 'Custom'}</option>
                                                    </select>
                                                    {!['*/1', '*/5', '*/15', '*/30', '0 */1 * * *', '0 */6 * * *', '0 0 * * *'].includes(newReplication.schedule) && (
                                                        <input
                                                            type="text"
                                                            value={newReplication.schedule}
                                                            onChange={e => setNewReplication({...newReplication, schedule: e.target.value})}
                                                            placeholder="*/15"
                                                            className="w-full mt-2 bg-proxmox-dark border border-proxmox-border rounded-lg px-3 py-2 text-sm font-mono"
                                                        />
                                                    )}
                                                </div>
                                                {/* Rate limit - ZFS only */}
                                                {replType === 'zfs' && (
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('rateLimit') || 'Rate Limit (MB/s)'}</label>
                                                        <input
                                                            type="number"
                                                            value={newReplication.rate}
                                                            onChange={e => setNewReplication({...newReplication, rate: e.target.value})}
                                                            placeholder={t('unlimited') || 'Unlimited'}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg px-3 py-2 text-sm"
                                                            min="1"
                                                        />
                                                    </div>
                                                )}
                                                {/* Comment - ZFS only */}
                                                {replType === 'zfs' && (
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('comment') || 'Comment'}</label>
                                                        <input
                                                            type="text"
                                                            value={newReplication.comment}
                                                            onChange={e => setNewReplication({...newReplication, comment: e.target.value})}
                                                            placeholder={t('commentPlaceholder') || 'e.g. DR replication'}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg px-3 py-2 text-sm"
                                                        />
                                                    </div>
                                                )}
                                                {/* Info note per type */}
                                                <div className={`p-3 rounded-lg text-xs ${replType === 'zfs' ? 'bg-purple-500/10 border border-purple-500/20 text-purple-300' : 'bg-blue-500/10 border border-blue-500/20 text-blue-300'}`}>
                                                    <Icons.Info className="w-3 h-3 inline mr-1" />
                                                    {replType === 'zfs'
                                                        ? (t('zfsRequired') || 'Both source and target node must use ZFS storage for the replicated VM disk.')
                                                        : (t('snapshotReplNote') || 'Creates a full clone of the VM and migrates it to the target node. The previous replica is replaced on each run.')
                                                    }
                                                </div>
                                            </div>
                                            <div className="p-4 border-t border-proxmox-border bg-proxmox-dark flex justify-end gap-3">
                                                <button onClick={() => setShowAddReplication(false)} className="px-4 py-2 text-gray-400 hover:text-white">
                                                    {t('cancel')}
                                                </button>
                                                <button
                                                    onClick={createReplicationJob}
                                                    disabled={!newReplication.vmid || !newReplication.target || replLoading}
                                                    className={`px-4 py-2 rounded-lg disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-2 ${replType === 'zfs' ? 'bg-purple-600 hover:bg-purple-700' : 'bg-proxmox-orange hover:bg-orange-600'}`}
                                                >
                                                    {replLoading && <Icons.RefreshCw className="w-4 h-4 animate-spin" />}
                                                    {t('create')}
                                                </button>
                                            </div>
                                        </div>
                                    </div>
                                )}
                            </div>
                        )}

                        {/* CPU Compatibility Mode (similar to VMware EVC) */}
                        {activeSection === 'cpucompat' && (
                            <div className="space-y-6">
                                {/* Auto-detected recommendation */}
                                {recommendedCpu && cpuInfo.length > 0 && (
                                    <div className="bg-gradient-to-r from-purple-500/20 to-blue-500/20 border border-purple-500/30 rounded-xl p-6">
                                        <div className="flex items-center gap-4">
                                            <div className="p-4 bg-purple-500/20 rounded-xl">
                                                <Icons.Cpu className="w-8 h-8 text-purple-400" />
                                            </div>
                                            <div className="flex-1">
                                                <h3 className="text-lg font-semibold text-white mb-1">{t('autoDetectedRecommendation') || 'Auto-Detected Recommendation'}</h3>
                                                <p className="text-sm text-gray-300 mb-3">
                                                    {t('basedOnClusterCpus') || 'Based on the CPUs detected in your cluster, we recommend:'}
                                                </p>
                                                <div className="flex items-center gap-3">
                                                    <code className="text-xl font-bold text-purple-400 bg-proxmox-dark px-4 py-2 rounded-lg">
                                                        cpu: {recommendedCpu}
                                                    </code>
                                                    <button
                                                        onClick={() => {
                                                            navigator.clipboard.writeText(`cpu: ${recommendedCpu}`);
                                                        }}
                                                        className="px-3 py-2 bg-purple-500/20 hover:bg-purple-500/30 text-purple-400 rounded-lg text-sm transition-colors"
                                                    >
                                                        {t('copy') || 'Copy'}
                                                    </button>
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                )}

                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-6">
                                    <div className="flex items-center gap-3 mb-4">
                                        <div className="p-3 bg-purple-500/10 rounded-lg">
                                            <Icons.Cpu className="text-purple-400" />
                                        </div>
                                        <div>
                                            <h3 className="font-semibold text-white">{t('cpuCompatibilityMode') || 'CPU Compatibility Mode'}</h3>
                                            <p className="text-sm text-gray-400">{t('cpuCompatibilityDesc') || 'Ensure live migration compatibility across different CPU generations'}</p>
                                        </div>
                                    </div>
                                    
                                    <div className="p-4 bg-blue-500/10 border border-blue-500/30 rounded-lg mb-6">
                                        <h4 className="text-blue-400 font-medium mb-2 flex items-center gap-2">
                                            <Icons.AlertTriangle className="w-4 h-4" />
                                            {t('whatIsCpuCompat') || 'What is CPU Compatibility Mode?'}
                                        </h4>
                                        <p className="text-sm text-gray-300 mb-2">
                                            {t('cpuCompatExplain') || 'When you have nodes with different CPU generations (e.g., Haswell and Skylake), live migration may fail because newer CPUs expose features that older CPUs don\'t support.'}
                                        </p>
                                        <p className="text-sm text-gray-300">
                                            {t('cpuCompatSolution') || 'By setting all VMs to use a common CPU type, you ensure they can migrate between any node in the cluster.'}
                                        </p>
                                    </div>

                                    <div className="space-y-4">
                                        <h4 className="font-medium text-white">{t('availableLevels') || 'Available Compatibility Levels'}</h4>
                                        
                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                            {[
                                                { id: 'x86-64-v2-AES', label: 'x86-64-v2-AES', color: 'green', tag: t('safest') || 'Safest', desc: t('broadCompatibility') || 'Broad compatibility - works with most CPUs from 2008+' },
                                                { id: 'x86-64-v3', label: 'x86-64-v3', color: 'blue', tag: t('modern') || 'Modern', desc: t('haswell') || 'Haswell and newer (2013+)' },
                                                { id: 'x86-64-v4', label: 'x86-64-v4', color: 'yellow', tag: t('newest') || 'Newest', desc: t('skylakeAvx') || 'Skylake-X with AVX-512 (2017+)' },
                                                { id: 'host', label: 'host', color: 'red', tag: t('noMigration') || 'No Migration', desc: t('hostDesc') || 'Pass-through host CPU - best performance, no migration' }
                                            ].map(level => (
                                                <div 
                                                    key={level.id}
                                                    onClick={() => navigator.clipboard.writeText(`cpu: ${level.label}`)}
                                                    className={`p-4 bg-proxmox-dark rounded-lg border transition-all cursor-pointer ${
                                                        recommendedCpu === level.id 
                                                            ? 'border-purple-500 ring-2 ring-purple-500/30' 
                                                            : 'border-proxmox-border hover:border-purple-500/50'
                                                    }`}
                                                >
                                                    <div className="flex items-center justify-between mb-2">
                                                        <span className="font-medium text-white">{level.label}</span>
                                                        <div className="flex items-center gap-2">
                                                            {recommendedCpu === level.id && (
                                                                <span className="text-xs px-2 py-1 bg-purple-500/20 text-purple-400 rounded">
                                                                    {t('recommended') || 'Recommended'}
                                                                </span>
                                                            )}
                                                            <span className={`text-xs px-2 py-1 rounded bg-${level.color}-500/20 text-${level.color}-400`}>
                                                                {level.tag}
                                                            </span>
                                                        </div>
                                                    </div>
                                                    <p className="text-xs text-gray-400 mb-2">{level.desc}</p>
                                                    <code className="text-xs bg-proxmox-darker px-2 py-1 rounded font-mono text-purple-400">cpu: {level.label}</code>
                                                </div>
                                            ))}
                                        </div>
                                    </div>

                                    {/* Detected Node CPUs */}
                                    <div className="mt-6 pt-6 border-t border-proxmox-border">
                                        <h4 className="font-medium text-white mb-4 flex items-center gap-2">
                                            <Icons.Server className="w-4 h-4" />
                                            {t('detectedClusterCpus') || 'Detected Cluster CPUs'}
                                        </h4>
                                        {cpuInfo.length > 0 ? (
                                            <div className="space-y-2">
                                                {cpuInfo.map(info => (
                                                    <div key={info.node} className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                        <div className="flex items-center justify-between">
                                                            <div className="flex items-center gap-3">
                                                                <div className="w-2 h-2 rounded-full bg-green-500" />
                                                                <span className="font-medium text-white">{info.node}</span>
                                                            </div>
                                                            <span className={`text-xs px-2 py-1 rounded ${
                                                                info.detectedLevel === 'v4' ? 'bg-yellow-500/20 text-yellow-400' :
                                                                info.detectedLevel === 'v3' ? 'bg-blue-500/20 text-blue-400' :
                                                                'bg-green-500/20 text-green-400'
                                                            }`}>
                                                                x86-64-{info.detectedLevel}
                                                            </span>
                                                        </div>
                                                        <div className="mt-2 flex items-center justify-between text-sm">
                                                            <span className="text-gray-400 font-mono truncate max-w-md">{info.model}</span>
                                                            <span className="text-gray-500">{info.generation} • {info.sockets}x{info.cores} Cores</span>
                                                        </div>
                                                    </div>
                                                ))}
                                            </div>
                                        ) : (
                                            <div className="text-center py-6 text-gray-500">
                                                <Icons.Cpu className="w-8 h-8 mx-auto mb-2 opacity-50" />
                                                {t('loadingCpuInfo') || 'Loading CPU information...'}
                                            </div>
                                        )}
                                    </div>

                                    <div className="mt-6 p-4 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                                        <h4 className="text-yellow-400 font-medium mb-2 flex items-center gap-2">
                                            <Icons.AlertTriangle className="w-4 h-4" />
                                            {t('howToApply') || 'How to Apply'}
                                        </h4>
                                        <ol className="text-sm text-gray-300 space-y-1 list-decimal list-inside">
                                            <li>{t('cpuStep1') || 'Go to each VM\'s Hardware tab'}</li>
                                            <li>{t('cpuStep2') || 'Edit the CPU setting'}</li>
                                            <li>{t('cpuStep3') || 'Change "Type" to your chosen compatibility level'}</li>
                                            <li>{t('cpuStep4') || 'Restart the VM for changes to take effect'}</li>
                                        </ol>
                                    </div>
                                </div>
                            </div>
                        )}

                        {/* HA - High Availability (Proxmox Native HA) */}
                        {activeSection === 'ha' && (
                            <div className="space-y-6">
                                {/* LW May 2026 — mirror the CRS / Auto-Rebalance settings card here
                                    so admins managing HA find it without bouncing back to Options.
                                    Same editingOptions state as the Options panel — edits in either
                                    place are visible in both; saveOptions is the single submit path. */}
                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-4">
                                    <div className="flex items-center justify-between mb-2">
                                        <h3 className="font-semibold flex items-center gap-2">
                                            <Icons.Activity className="w-4 h-4" />
                                            {t('crsCardTitle') || 'CRS & Auto-Rebalance'}
                                            <span className="text-[11px] text-gray-500 font-normal">{t('crsCardSubtitle') || '(same config as Datacenter → Options)'}</span>
                                        </h3>
                                        <div className="flex gap-2">
                                            <button onClick={() => setEditingOptions(parseOptionsForEdit(dcOptions))}
                                                className="px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-border border border-proxmox-border rounded text-xs">
                                                {t('revert') || 'Revert'}
                                            </button>
                                            <button onClick={saveOptions}
                                                className="px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded text-xs text-white">
                                                {t('save') || 'Save'}
                                            </button>
                                        </div>
                                    </div>
                                    {crsBlock}
                                </div>

                                {/* HA Status */}
                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                    <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                        <h3 className="font-semibold flex items-center gap-2">
                                            <Icons.Activity />
                                            Status
                                        </h3>
                                        <button onClick={fetchAllData} className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-border rounded-lg text-sm">
                                            <Icons.RefreshCw className="w-4 h-4" />
                                        </button>
                                    </div>
                                    <div className="p-4 space-y-4">
                                        {haManagerStatus && typeof haManagerStatus === 'object' ? (
                                            <>
                                                {/* Quorum */}
                                                {haManagerStatus.quorum && (
                                                    <div className="flex items-center gap-3 p-3 bg-proxmox-dark/50 rounded-lg">
                                                        <div className={`w-3 h-3 rounded-full ${haManagerStatus.quorum.quorate === '1' || haManagerStatus.quorum.quorate === 1 ? 'bg-green-500' : 'bg-red-500'}`}></div>
                                                        <div>
                                                            <div className="font-medium">Quorum</div>
                                                            <div className="text-sm text-gray-400">
                                                                {haManagerStatus.quorum.quorate === '1' || haManagerStatus.quorum.quorate === 1 ? 'OK' : 'NOT OK'} 
                                                                {haManagerStatus.quorum.node && ` - Node: ${haManagerStatus.quorum.node}`}
                                                            </div>
                                                        </div>
                                                    </div>
                                                )}
                                                
                                                {/* Manager Status */}
                                                {haManagerStatus.manager_status && (
                                                    <div className="p-3 bg-proxmox-dark/50 rounded-lg">
                                                        <div className="font-medium mb-2">Manager Status</div>
                                                        <div className="grid grid-cols-2 gap-2 text-sm">
                                                            <div className="text-gray-400">Master Node:</div>
                                                            <div className="text-green-400 font-mono">{String(haManagerStatus.manager_status.master_node || '-')}</div>
                                                        </div>
                                                        {haManagerStatus.manager_status.node_status && (
                                                            <div className="mt-2">
                                                                <div className="text-gray-400 text-sm mb-1">Node Status:</div>
                                                                <div className="flex flex-wrap gap-2">
                                                                    {Object.entries(haManagerStatus.manager_status.node_status).filter(([k]) => k !== '').map(([node, status]) => (
                                                                        <span key={node} className={`px-2 py-1 rounded text-xs ${status === 'online' ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'}`}>
                                                                            {node}: {String(status)}
                                                                        </span>
                                                                    ))}
                                                                </div>
                                                            </div>
                                                        )}
                                                    </div>
                                                )}
                                                
                                                {/* LRM Status */}
                                                {haManagerStatus.lrm_status && (
                                                    <div className="p-3 bg-proxmox-dark/50 rounded-lg">
                                                        <div className="font-medium mb-2">LRM Status (Local Resource Manager)</div>
                                                        <div className="space-y-2">
                                                            {Object.entries(haManagerStatus.lrm_status).filter(([k]) => k !== '').map(([node, data]) => (
                                                                <div key={node} className="flex items-center justify-between text-sm p-2 bg-proxmox-dark rounded">
                                                                    <span className="font-mono">{node}</span>
                                                                    <span className={`px-2 py-0.5 rounded text-xs ${data && data.mode === 'active' ? 'bg-green-500/20 text-green-400' : 'bg-yellow-500/20 text-yellow-400'}`}>
                                                                        {data ? String(data.mode || 'unknown') : 'unknown'}
                                                                    </span>
                                                                </div>
                                                            ))}
                                                        </div>
                                                    </div>
                                                )}
                                            </>
                                        ) : (
                                            <p className="text-gray-500 text-center py-4">No HA status available</p>
                                        )}
                                    </div>
                                </div>

                                {/* HA Resources */}
                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                    <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                        <h3 className="font-semibold flex items-center gap-2">
                                            <Icons.Server />
                                            Resources
                                        </h3>
                                        <button onClick={async () => {
                                            // Fetch available VMs/CTs when opening modal
                                            try {
                                                var res = await authFetch(API_URL + '/clusters/' + clusterId + '/resources');
                                                if (res && res.ok) {
                                                    var allResources = await res.json();
                                                    // Filter to VMs and CTs not already in HA
                                                    var haIds = (haResources || []).map(function(r) { return r.sid; });
                                                    var available = (allResources || []).filter(function(r) {
                                                        var sid = (r.type === 'qemu' ? 'vm:' : 'ct:') + r.vmid;
                                                        return (r.type === 'qemu' || r.type === 'lxc') && !haIds.includes(sid);
                                                    });
                                                    setAvailableVmsForHa(available);
                                                }
                                            } catch(e) { console.error('Failed to fetch VMs:', e); }
                                            setNewHaResource({ sid: '', state: 'started', group: '', max_restart: 1, max_relocate: 1, comment: '' });
                                            setShowAddHaResource(true);
                                        }} className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm">
                                            <Icons.Plus className="w-4 h-4" /> Add
                                        </button>
                                    </div>
                                    <div className="overflow-x-auto">
                                        <table className="w-full">
                                            <thead>
                                                <tr className="text-left text-gray-400 text-sm bg-proxmox-dark/50">
                                                    <th className="p-3">ID</th>
                                                    <th className="p-3">State</th>
                                                    <th className="p-3">Node</th>
                                                    <th className="p-3">Max Restart</th>
                                                    <th className="p-3">Max Relocate</th>
                                                    <th className="p-3">Group</th>
                                                    <th className="p-3">Comment</th>
                                                    <th className="p-3">Actions</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {haResources && Array.isArray(haResources) && haResources.length > 0 ? (
                                                    haResources.map((res, idx) => (
                                                        <tr key={idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/30">
                                                            <td className="p-3 font-mono text-sm">{String(res.sid || '')}</td>
                                                            <td className="p-3">
                                                                <span className={`px-2 py-1 rounded text-xs ${
                                                                    res.state === 'started' ? 'bg-green-500/20 text-green-400' :
                                                                    res.state === 'stopped' ? 'bg-gray-500/20 text-gray-400' :
                                                                    res.state === 'error' ? 'bg-red-500/20 text-red-400' :
                                                                    'bg-yellow-500/20 text-yellow-400'
                                                                }`}>
                                                                    {String(res.state || 'unknown')}
                                                                </span>
                                                            </td>
                                                            <td className="p-3">{String(res.node || '-')}</td>
                                                            {/* a limit the resource leaves out is PVE's default, not a number we know (haLimit, vm_modals.js) */}
                                                            <td className="p-3">{haLimit(res.max_restart, t('default'))}</td>
                                                            <td className="p-3">{haLimit(res.max_relocate, t('default'))}</td>
                                                            <td className="p-3">{String(res.group || '-')}</td>
                                                            <td className="p-3 text-gray-400 text-sm max-w-xs truncate">{String(res.comment || '-')}</td>
                                                            <td className="p-3">
                                                                <button 
                                                                    onClick={async () => {
                                                                        if (confirm('Remove ' + res.sid + ' from HA?')) {
                                                                            try {
                                                                                var r = await authFetch(API_URL + '/clusters/' + clusterId + '/proxmox-ha/resources/' + res.sid, { method: 'DELETE' });
                                                                                if (r && r.ok) { addToast('Removed', 'success'); fetchAllData(); }
                                                                                else { addToast('Failed', 'error'); }
                                                                            } catch(e) { addToast('Error', 'error'); }
                                                                        }
                                                                    }}
                                                                    className="p-1.5 hover:bg-red-500/20 rounded text-gray-400 hover:text-red-400"
                                                                    title="Remove from HA"
                                                                >
                                                                    <Icons.Trash2 className="w-4 h-4" />
                                                                </button>
                                                            </td>
                                                        </tr>
                                                    ))
                                                ) : (
                                                    <tr>
                                                        <td colSpan="8" className="p-8 text-center text-gray-500">
                                                            No HA resources configured
                                                        </td>
                                                    </tr>
                                                )}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>

                                {/* HA Groups */}
                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                    <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                        <h3 className="font-semibold flex items-center gap-2">
                                            <Icons.Users />
                                            Groups
                                        </h3>
                                        <button onClick={() => setShowAddHaGroup(true)} className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm">
                                            <Icons.Plus className="w-4 h-4" /> Add
                                        </button>
                                    </div>
                                    <div className="overflow-x-auto">
                                        <table className="w-full">
                                            <thead>
                                                <tr className="text-left text-gray-400 text-sm bg-proxmox-dark/50">
                                                    <th className="p-3">Group</th>
                                                    <th className="p-3">Nodes</th>
                                                    <th className="p-3">Restricted</th>
                                                    <th className="p-3">No Failback</th>
                                                    <th className="p-3">Actions</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {haGroups && Array.isArray(haGroups) && haGroups.length > 0 ? (
                                                    haGroups.map((grp, idx) => (
                                                        <tr key={idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/30">
                                                            <td className="p-3 font-medium">{String(grp.group || '')}</td>
                                                            <td className="p-3 font-mono text-sm" data-ha-group-nodes={grp.affinity === 'negative' ? 'negative' : 'positive'}>
                                                                {grp.affinity === 'negative' ? t('haNotOnNodes').replace('{nodes}', String(grp.nodes || '-')) : String(grp.nodes || '-')}
                                                            </td>
                                                            <td className="p-3">
                                                                <span className={grp.restricted ? 'text-yellow-400' : 'text-gray-500'}>
                                                                    {grp.restricted ? 'Yes' : 'No'}
                                                                </span>
                                                            </td>
                                                            <td className="p-3">
                                                                <span className={grp.nofailback ? 'text-yellow-400' : 'text-gray-500'}>
                                                                    {grp.nofailback ? 'Yes' : 'No'}
                                                                </span>
                                                            </td>
                                                            <td className="p-3">
                                                                <button 
                                                                    onClick={async () => {
                                                                        if (confirm('Delete group ' + grp.group + '?')) {
                                                                            try {
                                                                                var r = await authFetch(API_URL + '/clusters/' + clusterId + '/proxmox-ha/groups/' + grp.group, { method: 'DELETE' });
                                                                                if (r && r.ok) { addToast('Deleted', 'success'); fetchAllData(); }
                                                                                else { addToast('Failed', 'error'); }
                                                                            } catch(e) { addToast('Error', 'error'); }
                                                                        }
                                                                    }}
                                                                    className="p-1.5 hover:bg-red-500/20 rounded text-gray-400 hover:text-red-400"
                                                                    title="Delete group"
                                                                >
                                                                    <Icons.Trash2 className="w-4 h-4" />
                                                                </button>
                                                            </td>
                                                        </tr>
                                                    ))
                                                ) : (
                                                    <tr>
                                                        <td colSpan="5" className="p-8 text-center text-gray-500">
                                                            No HA groups configured
                                                        </td>
                                                    </tr>
                                                )}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>

                                {/* Add Resource Modal - Full Options like Proxmox */}
                                {showAddHaResource && (
                                    <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50" onClick={() => setShowAddHaResource(false)}>
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-6 w-full max-w-lg" onClick={e => e.stopPropagation()}>
                                            <h3 className="text-lg font-semibold mb-4">Add: Resource: Container/Virtual Machine</h3>
                                            <div className="grid grid-cols-2 gap-4">
                                                {/* Left Column */}
                                                <div className="space-y-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">VM:</label>
                                                        <select 
                                                            value={newHaResource.sid || ''} 
                                                            onChange={e => setNewHaResource({...newHaResource, sid: e.target.value})}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                                        >
                                                            <option value="">-- Select VM/CT --</option>
                                                            {availableVmsForHa && availableVmsForHa.map(vm => (
                                                                <option key={vm.vmid} value={(vm.type === 'qemu' ? 'vm:' : 'ct:') + vm.vmid}>
                                                                    {vm.vmid} - {vm.name || 'unnamed'} ({vm.type === 'qemu' ? 'VM' : 'CT'})
                                                                </option>
                                                            ))}
                                                        </select>
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Max. Restart:</label>
                                                        <input 
                                                            type="number" 
                                                            min="0" 
                                                            max="10" 
                                                            value={newHaResource.max_restart ?? 1} 
                                                            onChange={e => setNewHaResource({...newHaResource, max_restart: parseInt(e.target.value) || 0})} 
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" 
                                                        />
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Max. Relocate:</label>
                                                        <input 
                                                            type="number" 
                                                            min="0" 
                                                            max="10" 
                                                            value={newHaResource.max_relocate ?? 1} 
                                                            onChange={e => setNewHaResource({...newHaResource, max_relocate: parseInt(e.target.value) || 0})} 
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" 
                                                        />
                                                    </div>
                                                </div>
                                                
                                                {/* Right Column */}
                                                <div className="space-y-4">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Group:</label>
                                                        <select 
                                                            value={newHaResource.group || ''} 
                                                            onChange={e => setNewHaResource({...newHaResource, group: e.target.value})}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                                        >
                                                            <option value="">-- None --</option>
                                                            {haGroups && Array.isArray(haGroups) && haGroups.map(g => (
                                                                <option key={g.group} value={g.group}>{g.group}{g.affinity === 'negative' ? ` (${t('haNotOnNodes').replace('{nodes}', g.nodes || '-')})` : ''}</option>
                                                            ))}
                                                        </select>
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Request State:</label>
                                                        <select
                                                            value={newHaResource.state || 'started'}
                                                            onChange={e => setNewHaResource({...newHaResource, state: e.target.value})}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                                        >
                                                            <option value="started">started</option>
                                                            <option value="stopped">stopped</option>
                                                            <option value="ignored">ignored</option>
                                                            <option value="disabled">disabled</option>
                                                        </select>
                                                    </div>
                                                    {/* LW May 2026 — PVE 9.2 per-resource dynamic CRS opt-in/-out.
                                                        Default state "unset" lets the cluster default win; admin
                                                        explicitly enables/disables auto-rebalance per VM. Pre-9.2
                                                        clusters ignore the field (backend version-gates). */}
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">
                                                            {t('crsAutoRebalance') || 'Auto-Rebalance'} <span className="text-xs text-gray-500">PVE 9.2+</span>
                                                        </label>
                                                        <select
                                                            value={newHaResource.auto_rebalance === null ? '' :
                                                                   (newHaResource.auto_rebalance ? '1' : '0')}
                                                            onChange={e => {
                                                                const v = e.target.value;
                                                                setNewHaResource({...newHaResource,
                                                                    auto_rebalance: v === '' ? null : v === '1'});
                                                            }}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                                        >
                                                            <option value="">{t('autoRebalanceClusterDefault') || '-- cluster default --'}</option>
                                                            <option value="1">{t('autoRebalanceVmOn') || 'Enabled — CRS may move this VM'}</option>
                                                            <option value="0">{t('autoRebalanceVmOff') || 'Disabled — pin to assigned node'}</option>
                                                        </select>
                                                    </div>
                                                </div>
                                                
                                                {/* Comment - Full Width */}
                                                <div className="col-span-2">
                                                    <label className="block text-sm text-gray-400 mb-1">Comment:</label>
                                                    <input 
                                                        type="text"
                                                        value={newHaResource.comment || ''} 
                                                        onChange={e => setNewHaResource({...newHaResource, comment: e.target.value})}
                                                        className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                                        placeholder="Optional comment"
                                                    />
                                                </div>
                                            </div>
                                            
                                            <div className="flex justify-end gap-2 mt-6">
                                                <button onClick={() => setShowAddHaResource(false)} className="px-4 py-2 bg-proxmox-dark hover:bg-proxmox-border rounded-lg text-sm">Cancel</button>
                                                <button onClick={async function() {
                                                    var sidVal = (newHaResource.sid || '').trim();
                                                    if (!sidVal) { 
                                                        addToast('Please select a VM/CT', 'error'); 
                                                        return; 
                                                    }
                                                    
                                                    try {
                                                        var payload = { 
                                                            sid: sidVal, 
                                                            state: newHaResource.state || 'started', 
                                                            // 0 is a limit PVE takes as it is, so only a missing value falls back to 1
                                                            max_restart: newHaResource.max_restart ?? 1,
                                                            max_relocate: newHaResource.max_relocate ?? 1 
                                                        };
                                                        if (newHaResource.group) payload.group = newHaResource.group;
                                                        if (newHaResource.comment) payload.comment = newHaResource.comment;
                                                        // MK May 2026 — PVE 9.2 introduced per-resource auto-rebalance
                                                        // on /cluster/ha/resources. Only send the field if admin
                                                        // explicitly chose; null = let the cluster CRS default win.
                                                        if (newHaResource.auto_rebalance !== null && newHaResource.auto_rebalance !== undefined) {
                                                            payload.auto_rebalance = newHaResource.auto_rebalance;
                                                        }

                                                        var res = await authFetch(API_URL + '/clusters/' + clusterId + '/proxmox-ha/resources', {
                                                            method: 'POST', 
                                                            headers: { 'Content-Type': 'application/json' }, 
                                                            body: JSON.stringify(payload) 
                                                        });
                                                        
                                                        if (res && res.ok) { 
                                                            addToast('Resource added to HA', 'success'); 
                                                            setShowAddHaResource(false); 
                                                            setNewHaResource({ sid: '', state: 'started', group: '', max_restart: 1, max_relocate: 1, comment: '', auto_rebalance: null });
                                                            fetchAllData(); 
                                                        } else { 
                                                            var errData = await res.json().catch(function() { return {}; }); 
                                                            addToast(errData.error || 'Failed to add resource', 'error'); 
                                                        }
                                                    } catch(e) { 
                                                        addToast('Error: ' + e.message, 'error'); 
                                                    }
                                                }} className="px-4 py-2 bg-blue-600 hover:bg-blue-700 rounded-lg text-sm">Add</button>
                                            </div>
                                        </div>
                                    </div>
                                )}

                                {/* Add Group Modal */}
                                {showAddHaGroup && (
                                    <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50" onClick={() => setShowAddHaGroup(false)}>
                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-6 w-full max-w-md" onClick={e => e.stopPropagation()}>
                                            <h3 className="text-lg font-semibold mb-4">Add HA Group</h3>
                                            <div className="space-y-4">
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Group Name</label>
                                                    <input value={newHaGroup.group || ''} onChange={e => setNewHaGroup({...newHaGroup, group: e.target.value})} placeholder="e.g. production" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">{t('haAffinity')}</label>
                                                    <select value={newHaGroup.affinity || 'positive'} onChange={e => setNewHaGroup({...newHaGroup, affinity: e.target.value})}
                                                        className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" data-ha-affinity>
                                                        <option value="positive">{t('haAffinityPositive')}</option>
                                                        <option value="negative">{t('haAffinityNegative')}</option>
                                                    </select>
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">{newHaGroup.affinity === 'negative' ? t('nodes') : 'Nodes (with priority)'}</label>
                                                    <input value={newHaGroup.nodes || ''} onChange={e => setNewHaGroup({...newHaGroup, nodes: e.target.value})} placeholder={newHaGroup.affinity === 'negative' ? 'node3' : 'node1:1,node2:2,node3:1'} className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm font-mono" />
                                                    <span className="text-xs text-gray-500">{newHaGroup.affinity === 'negative' ? t('haAffinityNegativeHint') : 'Lower priority = preferred'}</span>
                                                </div>
                                                <div className="flex gap-6">
                                                    <label className="flex items-center gap-2 cursor-pointer">
                                                        <input type="checkbox" checked={newHaGroup.restricted === 1} onChange={e => setNewHaGroup({...newHaGroup, restricted: e.target.checked ? 1 : 0})} className="rounded" />
                                                        <span className="text-sm">Restricted</span>
                                                    </label>
                                                    <label className="flex items-center gap-2 cursor-pointer">
                                                        <input type="checkbox" checked={newHaGroup.nofailback === 1} onChange={e => setNewHaGroup({...newHaGroup, nofailback: e.target.checked ? 1 : 0})} className="rounded" />
                                                        <span className="text-sm">No Failback</span>
                                                    </label>
                                                </div>
                                            </div>
                                            <div className="flex justify-end gap-2 mt-6">
                                                <button onClick={() => setShowAddHaGroup(false)} className="px-4 py-2 bg-proxmox-dark hover:bg-proxmox-border rounded-lg text-sm">Cancel</button>
                                                <button onClick={async () => {
                                                    if (!newHaGroup.group || !newHaGroup.nodes) { addToast('Enter group name and nodes', 'error'); return; }
                                                    // positive is PVE's default: only a negative rule names its affinity, so older clusters get what they always got
                                                    const { affinity, ...groupBody } = newHaGroup;
                                                    try {
                                                        var res = await authFetch(API_URL + '/clusters/' + clusterId + '/proxmox-ha/groups', { 
                                                            method: 'POST', 
                                                            headers: { 'Content-Type': 'application/json' }, 
                                                            body: JSON.stringify(affinity === 'negative' ? { ...groupBody, affinity } : groupBody) 
                                                        });
                                                        if (res && res.ok) { 
                                                            addToast('Group created', 'success'); 
                                                            setShowAddHaGroup(false); 
                                                            setNewHaGroup({ group: '', nodes: '', restricted: 0, nofailback: 0 });
                                                            fetchAllData(); 
                                                        } else { 
                                                            var err = await res.json().catch(function() { return {}; }); 
                                                            addToast(err.error || 'Failed to create group', 'error'); 
                                                        }
                                                    } catch(e) { addToast('Error: ' + e.message, 'error'); }
                                                }} className="px-4 py-2 bg-blue-600 hover:bg-blue-700 rounded-lg text-sm">Create</button>
                                            </div>
                                        </div>
                                    </div>
                                )}
                            </div>
                        )}

                        {/* Firewall */}
                        {activeSection === 'firewall' && (
                            <div className="space-y-6">
                                {/* Firewall Options Card */}
                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-6">
                                    <div className="flex items-center justify-between mb-4">
                                        <h3 className="font-semibold flex items-center gap-2">
                                            <Icons.Shield />
                                            {t('firewallOptions')}
                                        </h3>
                                        <button
                                            onClick={async () => {
                                                const newState = !firewallOptions.enable;
                                                try {
                                                    const res = await fetch(`${API_URL}/clusters/${clusterId}/datacenter/firewall/options`, {
                                                        method: 'PUT',
                                                        headers: { ...authHeaders, 'Content-Type': 'application/json' },
                                                        credentials: 'include',
                                                        body: JSON.stringify({ enable: newState ? 1 : 0 })
                                                    });
                                                    if(res.ok) {
                                                        setFirewallOptions(prev => ({ ...prev, enable: newState }));
                                                    }
                                                } catch(e) {
                                                    console.error('updating firewall:', e);
                                                }
                                            }}
                                            className={`px-4 py-2 rounded-lg font-medium transition-colors ${
                                                firewallOptions.enable 
                                                    ? 'bg-green-500/20 text-green-400 hover:bg-green-500/30' 
                                                    : 'bg-red-500/20 text-red-400 hover:bg-red-500/30'
                                            }`}
                                        >
                                            {firewallOptions.enable ? t('enabled') : t('disabled')}
                                        </button>
                                    </div>
                                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                                        <div className="bg-proxmox-dark rounded-lg p-4">
                                            <div className="text-sm text-gray-400 mb-1">Policy In</div>
                                            <select 
                                                value={firewallOptions.policy_in || 'DROP'}
                                                onChange={async (e) => {
                                                    try {
                                                        const res = await fetch(`${API_URL}/clusters/${clusterId}/datacenter/firewall/options`, {
                                                            method: 'PUT',
                                                            headers: { ...authHeaders, 'Content-Type': 'application/json' },
                                                            credentials: 'include',
                                                            body: JSON.stringify({ policy_in: e.target.value })
                                                        });
                                                        if(res.ok) setFirewallOptions(prev => ({ ...prev, policy_in: e.target.value }));
                                                    } catch(e) {}
                                                }}
                                                className="w-full bg-proxmox-darker border border-proxmox-border rounded-lg p-2 text-white"
                                            >
                                                <option value="ACCEPT">ACCEPT</option>
                                                <option value="DROP">DROP</option>
                                                <option value="REJECT">REJECT</option>
                                            </select>
                                        </div>
                                        <div className="bg-proxmox-dark rounded-lg p-4">
                                            <div className="text-sm text-gray-400 mb-1">Policy Out</div>
                                            <select 
                                                value={firewallOptions.policy_out || 'ACCEPT'}
                                                onChange={async (e) => {
                                                    try {
                                                        const res = await fetch(`${API_URL}/clusters/${clusterId}/datacenter/firewall/options`, {
                                                            method: 'PUT',
                                                            headers: { ...authHeaders, 'Content-Type': 'application/json' },
                                                            credentials: 'include',
                                                            body: JSON.stringify({ policy_out: e.target.value })
                                                        });
                                                        if(res.ok) setFirewallOptions(prev => ({ ...prev, policy_out: e.target.value }));
                                                    } catch(e) {}
                                                }}
                                                className="w-full bg-proxmox-darker border border-proxmox-border rounded-lg p-2 text-white"
                                            >
                                                <option value="ACCEPT">ACCEPT</option>
                                                <option value="DROP">DROP</option>
                                                <option value="REJECT">REJECT</option>
                                            </select>
                                        </div>
                                        <div className="bg-proxmox-dark rounded-lg p-4">
                                            <div className="text-sm text-gray-400 mb-1">Log Level</div>
                                            <select 
                                                value={firewallOptions.log_level_in || 'nolog'}
                                                onChange={async (e) => {
                                                    try {
                                                        const res = await fetch(`${API_URL}/clusters/${clusterId}/datacenter/firewall/options`, {
                                                            method: 'PUT',
                                                            headers: { ...authHeaders, 'Content-Type': 'application/json' },
                                                            credentials: 'include',
                                                            body: JSON.stringify({ log_level_in: e.target.value })
                                                        });
                                                        if(res.ok) setFirewallOptions(prev => ({ ...prev, log_level_in: e.target.value }));
                                                    } catch(e) {}
                                                }}
                                                className="w-full bg-proxmox-darker border border-proxmox-border rounded-lg p-2 text-white"
                                            >
                                                <option value="nolog">No Log</option>
                                                <option value="emerg">Emergency</option>
                                                <option value="alert">Alert</option>
                                                <option value="crit">Critical</option>
                                                <option value="err">Error</option>
                                                <option value="warning">Warning</option>
                                                <option value="notice">Notice</option>
                                                <option value="info">Info</option>
                                                <option value="debug">Debug</option>
                                            </select>
                                        </div>
                                    </div>
                                </div>

                                {/* Firewall Rules Card */}
                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                    <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                        <h3 className="font-semibold">{t('firewallRules')}</h3>
                                        <button 
                                            onClick={() => setShowAddRuleModal(true)}
                                            className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm text-white transition-colors"
                                        >
                                            <Icons.Plus /> {t('add')}
                                        </button>
                                    </div>
                                    <div className="overflow-x-auto">
                                        <table className="w-full">
                                            <thead className="bg-proxmox-dark">
                                                <tr>
                                                    <th className="text-left p-3 text-sm text-gray-400">#</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('type')}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('action')}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Macro</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('source')}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Dest</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Proto</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Port</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('enabled')}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">{t('comment')}</th>
                                                    <th className="text-left p-3 text-sm text-gray-400"></th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {(!firewallRules || firewallRules.length === 0) ? (
                                                    <tr><td colSpan="11" className="p-8 text-center text-gray-500">{t('noFirewallRules')}</td></tr>
                                                ) : (Array.isArray(firewallRules) ? firewallRules : []).map((rule, idx) => { const problems = fwRuleProblems(rule); return (
                                                    <React.Fragment key={idx}>
                                                    <tr className="border-t border-proxmox-border hover:bg-proxmox-dark/50" data-fw-rule={rule.pos}>
                                                        <td className="p-3 text-gray-400">{rule.pos}</td>
                                                        <td className="p-3">
                                                            <span className={`px-2 py-0.5 rounded text-xs ${
                                                                rule.type === 'in' ? 'bg-blue-500/20 text-blue-400' : 'bg-purple-500/20 text-purple-400'
                                                            }`}>
                                                                {rule.type || 'in'}
                                                            </span>
                                                        </td>
                                                        <td className="p-3">
                                                            <span className={`px-2 py-0.5 rounded text-xs font-medium ${
                                                                rule.action === 'ACCEPT' ? 'bg-green-500/20 text-green-400' : 
                                                                rule.action === 'DROP' ? 'bg-red-500/20 text-red-400' :
                                                                'bg-yellow-500/20 text-yellow-400'
                                                            }`}>
                                                                {rule.action}
                                                            </span>
                                                        </td>
                                                        <td className="p-3 text-gray-300">{rule.macro || '-'}</td>
                                                        <td className="p-3 font-mono text-xs text-gray-300">{rule.source || '-'}</td>
                                                        <td className="p-3 font-mono text-xs text-gray-300">{rule.dest || '-'}</td>
                                                        <td className="p-3 text-gray-300">{rule.proto || '-'}</td>
                                                        <td className="p-3 font-mono text-xs text-gray-300">{rule.dport || rule['icmp-type'] || '-'}</td>
                                                        <td className="p-3">
                                                            <button
                                                                onClick={async () => {
                                                                    try {
                                                                        const res = await fetch(`${API_URL}/clusters/${clusterId}/datacenter/firewall/rules/${rule.pos}`, {
                                                                            method: 'PUT',
                                                                            credentials: 'include',
                                                                            headers: { ...authHeaders, 'Content-Type': 'application/json' },
                                                                            body: JSON.stringify({ enable: rule.enable ? 0 : 1 })
                                                                        });
                                                                        if(res.ok) {
                                                                            setFirewallRules(prev => prev.map(r => 
                                                                                r.pos === rule.pos ? { ...r, enable: rule.enable ? 0 : 1 } : r
                                                                            ));
                                                                        } else {
                                                                            const err = await res.json().catch(() => ({}));
                                                                            addToast(PegaProxApiErrors.said(err, `${t('operationFailed')} (HTTP ${res.status})`), 'error');
                                                                        }
                                                                    } catch(e) { addToast(t('connectionError'), 'error'); }
                                                                }}
                                                                className={`w-8 h-5 rounded-full transition-colors ${problems.length ? 'bg-red-500/80' : rule.enable ? 'bg-green-500' : 'bg-gray-600'}`}
                                                            >
                                                                <div className={`w-4 h-4 rounded-full bg-white transition-transform ${rule.enable ? 'translate-x-3.5' : 'translate-x-0.5'}`}></div>
                                                            </button>
                                                            {problems.length > 0 && <div className="mt-1"><FwRuleInvalidBadge problems={problems} /></div>}
                                                        </td>
                                                        <td className="p-3 text-gray-500 text-xs max-w-32 truncate">{rule.comment || ''}</td>
                                                        <td className="p-3">
                                                            <button 
                                                                onClick={() => deleteFirewallRule(rule.pos)} 
                                                                className="p-1.5 hover:bg-red-500/20 rounded text-red-400 transition-colors"
                                                            >
                                                                <Icons.Trash />
                                                            </button>
                                                        </td>
                                                    </tr>
                                                    {problems.length > 0 && (
                                                        <tr className="bg-red-500/5" data-fw-invalid-why={rule.pos}>
                                                            <td colSpan="11" className="px-3 pb-2 text-xs text-red-400">{t('fwRuleSkipped')} {problems.join('; ')}
                                                                <div className="text-gray-400" data-fw-invalid-fix="">{t('fwRuleInvalidFix')}</div>
                                                            </td>
                                                        </tr>
                                                    )}
                                                    </React.Fragment>
                                                ); })}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>

                                {/* Add Rule Modal */}
                                {showAddRuleModal && (
                                    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowAddRuleModal(false)}>
                                        <div className="w-full max-w-lg bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl overflow-hidden" onClick={e => e.stopPropagation()}>
                                            <div className="p-4 border-b border-proxmox-border">
                                                <h3 className="font-semibold">Add Firewall Rule</h3>
                                            </div>
                                            <div className="p-4 space-y-4">
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="text-sm text-gray-400 mb-1 block">Direction</label>
                                                        <select 
                                                            value={newRule.type || 'in'}
                                                            onChange={e => setNewRule(p => ({...p, type: e.target.value}))}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2"
                                                        >
                                                            <option value="in">IN</option>
                                                            <option value="out">OUT</option>
                                                        </select>
                                                    </div>
                                                    <div>
                                                        <label className="text-sm text-gray-400 mb-1 block">Action</label>
                                                        <select 
                                                            value={newRule.action || 'ACCEPT'}
                                                            onChange={e => setNewRule(p => ({...p, action: e.target.value}))}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2"
                                                        >
                                                            <option value="ACCEPT">ACCEPT</option>
                                                            <option value="DROP">DROP</option>
                                                            <option value="REJECT">REJECT</option>
                                                        </select>
                                                    </div>
                                                </div>
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="text-sm text-gray-400 mb-1 block">Macro</label>
                                                        <select
                                                            value={newRule.macro || ''}
                                                            onChange={e => setNewRule(p => ({...p, macro: e.target.value || undefined}))}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2"
                                                        >
                                                            <option value="">None</option>
                                                            {['Amanda','Auth','BGP','BitTorrent','Ceph','CephMon','CephOSD','CephMGR','CephMDS',
                                                              'DHCPfwd','DHCPv6','DNS','Dropbox','FTP','GNUnet','GRE','HKP',
                                                              'HTTP','HTTPS','ICMP','ICMPv6','IMAP','IMAPS','IPsec-ah','IPsec-esp',
                                                              'IRC','Jabber','JetDirect','L2TP','LDAP','LDAPS','MDNS','MSSQL',
                                                              'MySQL','NFS','NTP','OSPF','OpenVPN','PCA','PMG','POP3','POP3S',
                                                              'PPtP','Ping','PostgreSQL','Printer','RDP','RIP','RNDC',
                                                              'Razor','Rsh','SANE','SMB','SMBv2','SMTP','SMTPS','SNMP','SPAMD',
                                                              'SSH','SVN','SixXS','Squid','Submission','Syslog','TFTP','Telnet',
                                                              'Tinc','Traceroute','VNC','VXLAN','Webmin'
                                                            ].map(name => (
                                                                <option key={name} value={name}>{name}</option>
                                                            ))}
                                                        </select>
                                                    </div>
                                                    <div>
                                                        <label className="text-sm text-gray-400 mb-1 block">Interface</label>
                                                        <input
                                                            type="text"
                                                            value={newRule.iface || ''}
                                                            onChange={e => setNewRule(p => ({...p, iface: e.target.value}))}
                                                            placeholder="e.g. vmbr0"
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2"
                                                        />
                                                    </div>
                                                </div>
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="text-sm text-gray-400 mb-1 block">Protocol</label>
                                                        <select
                                                            value={newRule.proto || ''}
                                                            onChange={e => setNewRule(p => ({...p, proto: e.target.value}))}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2"
                                                        >
                                                            <option value="">Any</option>
                                                            <option value="tcp">TCP</option>
                                                            <option value="udp">UDP</option>
                                                            <option value="icmp">ICMP</option>
                                                            <option value="icmpv6">ICMPv6</option>
                                                        </select>
                                                    </div>
                                                    <div>
                                                        <label className="text-sm text-gray-400 mb-1 block">{fwIcmpTypes(newRule.proto) ? t('fwIcmpType') : 'Dest. Port'}</label>
                                                        <input 
                                                            type="text"
                                                            value={newRule.dport || ''}
                                                            onChange={e => setNewRule(p => ({...p, dport: e.target.value}))}
                                                            placeholder={fwIcmpTypes(newRule.proto) ? t('fwIcmpTypePlaceholder') : 'e.g. 22, 80, 443'}
                                                            list={fwIcmpTypes(newRule.proto) ? 'dc-fw-icmp-types' : undefined}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2"
                                                        />
                                                        <FwIcmpTypeHint proto={newRule.proto} dport={newRule.dport} listId="dc-fw-icmp-types" />
                                                    </div>
                                                </div>
                                                <div className="grid grid-cols-2 gap-4">
                                                    <div>
                                                        <label className="text-sm text-gray-400 mb-1 block">Source</label>
                                                        <input 
                                                            type="text"
                                                            value={newRule.source || ''}
                                                            onChange={e => setNewRule(p => ({...p, source: e.target.value}))}
                                                            placeholder="e.g. 10.0.0.0/24"
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2"
                                                        />
                                                    </div>
                                                    <div>
                                                        <label className="text-sm text-gray-400 mb-1 block">Destination</label>
                                                        <input 
                                                            type="text"
                                                            value={newRule.dest || ''}
                                                            onChange={e => setNewRule(p => ({...p, dest: e.target.value}))}
                                                            placeholder="e.g. 192.168.1.0/24"
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2"
                                                        />
                                                    </div>
                                                </div>
                                                <div>
                                                    <label className="text-sm text-gray-400 mb-1 block">Comment</label>
                                                    <input 
                                                        type="text"
                                                        value={newRule.comment || ''}
                                                        onChange={e => setNewRule(p => ({...p, comment: e.target.value}))}
                                                        placeholder="Optional description"
                                                        className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2"
                                                    />
                                                </div>
                                                <label className="flex items-center gap-2">
                                                    <input 
                                                        type="checkbox"
                                                        checked={newRule.enable !== 0}
                                                        onChange={e => setNewRule(p => ({...p, enable: e.target.checked ? 1 : 0}))}
                                                        className="w-4 h-4 rounded"
                                                    />
                                                    <span>Enable rule</span>
                                                </label>
                                            </div>
                                            <div className="p-4 border-t border-proxmox-border flex gap-3 justify-end">
                                                <button
                                                    onClick={() => setShowAddRuleModal(false)}
                                                    className="px-4 py-2 bg-proxmox-dark rounded-lg hover:bg-proxmox-hover transition-colors"
                                                >
                                                    {t('cancel')}
                                                </button>
                                                <button
                                                    onClick={async () => {
                                                        try {
                                                            const res = await fetch(`${API_URL}/clusters/${clusterId}/datacenter/firewall/rules`, {
                                                                method: 'POST',
                                                                credentials: 'include',
                                                                headers: { ...authHeaders, 'Content-Type': 'application/json' },
                                                                body: JSON.stringify(fwIcmpTypeInBody(newRule))
                                                            });
                                                            if(res.ok) {
                                                                // Refresh rules
                                                                const rulesRes = await authFetch(`${API_URL}/clusters/${clusterId}/datacenter/firewall/rules`);
                                                                if(rulesRes.ok) setFirewallRules(await rulesRes.json());
                                                                setShowAddRuleModal(false);
                                                                setNewRule({ type: 'in', action: 'ACCEPT', enable: 1 });
                                                            } else {
                                                                const err = await res.json().catch(() => ({}));
                                                                addToast(PegaProxApiErrors.said(err, `${t('operationFailed')} (HTTP ${res.status})`), 'error');
                                                            }
                                                        } catch(e) { addToast(t('connectionError'), 'error'); }
                                                    }}
                                                    disabled={!!fwIcmpTypeProblem(newRule.proto, newRule.dport)}
                                                    className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600 transition-colors disabled:opacity-50"
                                                >
                                                    {t('add')}
                                                </button>
                                            </div>
                                        </div>
                                    </div>
                                )}
                            </div>
                        )}

                        {activeSection === 'subscriptions' && (
                            <div className="space-y-6">
                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                    <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                        <h3 className="font-semibold flex items-center gap-2">
                                            <Icons.FileKey />
                                            {t('subscriptions') || 'Subscriptions'}
                                        </h3>
                                        <div className="flex items-center gap-2">
                                            <button
                                                onClick={exportSubscriptionsCsv}
                                                disabled={subscriptionsExporting}
                                                className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-border disabled:opacity-50 rounded-lg text-sm transition-colors"
                                                title={t('exportCsv') || 'Export CSV'}
                                            >
                                                <Icons.Download className="w-4 h-4" />
                                                {subscriptionsExporting ? (t('exporting') || 'Exporting...') : (t('export') || 'Export')}
                                            </button>
                                            <button
                                                onClick={loadSubscriptions}
                                                className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-border rounded-lg text-sm transition-colors"
                                            >
                                                <Icons.RefreshCw className={`w-4 h-4 ${subscriptionsLoading ? 'animate-spin' : ''}`} />
                                                {t('refresh') || 'Refresh'}
                                            </button>
                                        </div>
                                    </div>
                                    <div className="overflow-x-auto">
                                        <table className="w-full">
                                            <thead className="bg-proxmox-dark">
                                                <tr>
                                                    <th className="text-left p-3 text-sm text-gray-400">Node</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Status</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Server ID</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Subscription ID</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Next Due Date</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Product</th>
                                                    <th className="text-left p-3 text-sm text-gray-400">Set Key</th>
                                                    <th className="text-left p-3 text-sm text-gray-400"></th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {subscriptionsLoading && (!subscriptions || subscriptions.length === 0) ? (
                                                    <tr><td colSpan="8" className="p-8 text-center text-gray-500">{t('loading') || 'Loading'}...</td></tr>
                                                ) : (!subscriptions || subscriptions.length === 0) ? (
                                                    <tr><td colSpan="8" className="p-8 text-center text-gray-500">No subscription data available</td></tr>
                                                ) : subscriptions.map((sub) => {
                                                    const status = (sub.status || 'unknown').toLowerCase();
                                                    const isActive = status === 'active';
                                                    const isBusy = !!subscriptionBusy[sub.node];
                                                    return (
                                                        <tr key={sub.node} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                            <td className="p-3 font-medium">{sub.node}</td>
                                                            <td className="p-3">
                                                                <span className={`px-2 py-0.5 rounded text-xs font-medium ${
                                                                    isActive ? 'bg-green-500/20 text-green-400' :
                                                                    status === 'notfound' || status === 'unknown' ? 'bg-gray-500/20 text-gray-400' :
                                                                    'bg-red-500/20 text-red-400'
                                                                }`}>
                                                                    {sub.status || '-'}
                                                                </span>
                                                            </td>
                                                            <td className="p-3 font-mono text-xs text-gray-300">{sub.serverid || '-'}</td>
                                                            <td className="p-3 font-mono text-xs text-gray-300">{sub.key || '-'}</td>
                                                            <td className="p-3 text-gray-300">{sub.nextduedate || '-'}</td>
                                                            <td className="p-3 text-gray-300">{sub.productname || sub.level || '-'}</td>
                                                            <td className="p-3 min-w-72">
                                                                <div className="flex items-center gap-2">
                                                                    <input
                                                                        type="text"
                                                                        value={subscriptionKeys[sub.node] || ''}
                                                                        onChange={e => setSubscriptionKeys(prev => ({ ...prev, [sub.node]: e.target.value }))}
                                                                        placeholder="pve..."
                                                                        className="w-44 bg-proxmox-dark border border-proxmox-border rounded px-3 py-1.5 text-sm font-mono"
                                                                        disabled={isBusy}
                                                                    />
                                                                    <button
                                                                        onClick={() => saveSubscriptionKey(sub.node)}
                                                                        disabled={isBusy}
                                                                        className="p-2 bg-proxmox-orange hover:bg-orange-600 disabled:opacity-50 rounded text-white transition-colors"
                                                                        title={t('activateLicense') || 'Set subscription key'}
                                                                    >
                                                                        <Icons.Check className="w-4 h-4" />
                                                                    </button>
                                                                </div>
                                                            </td>
                                                            <td className="p-3">
                                                                <div className="flex items-center gap-1">
                                                                    <button
                                                                        onClick={() => checkSubscription(sub.node)}
                                                                        disabled={isBusy}
                                                                        className="p-2 hover:bg-proxmox-border disabled:opacity-50 rounded transition-colors"
                                                                        title={t('refreshStatus') || 'Refresh Status'}
                                                                    >
                                                                        <Icons.RefreshCw className={`w-4 h-4 ${isBusy ? 'animate-spin' : ''}`} />
                                                                    </button>
                                                                    <button
                                                                        onClick={() => deleteSubscriptionKey(sub.node)}
                                                                        disabled={isBusy}
                                                                        className="p-2 hover:bg-red-500/20 disabled:opacity-50 rounded text-red-400 transition-colors"
                                                                        title={t('delete') || 'Delete'}
                                                                    >
                                                                        <Icons.Trash className="w-4 h-4" />
                                                                    </button>
                                                                </div>
                                                            </td>
                                                        </tr>
                                                    );
                                                })}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>
                            </div>
                        )}

                        {activeSection === 'ceph' && (
                            <div className="space-y-6">
                                {cephLoading ? (
                                    <div className="flex items-center justify-center py-12">
                                        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-proxmox-orange"></div>
                                    </div>
                                ) : cephData?.denied ? (
                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-8 text-center" data-ceph-denied="">
                                        <Icons.Lock className="w-12 h-12 mx-auto text-gray-600 mb-4" />
                                        <h3 className="text-lg font-semibold mb-2">{t('cephNoAccess')}</h3>
                                        <p className="text-gray-400">{t('cephNoAccessDesc')}</p>
                                    </div>
                                ) : cephData?.read_failed ? (
                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-8 text-center">
                                        <Icons.Database className="w-12 h-12 mx-auto text-yellow-500 mb-4" />
                                        <h3 className="text-lg font-semibold mb-2">{t('cephReadFailed')}</h3>
                                        <p className="text-gray-400">{t('cephReadFailedDesc')}</p>
                                    </div>
                                ) : !cephData || !cephData.available ? (
                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-8 text-center">
                                        <Icons.Database className="w-12 h-12 mx-auto text-gray-600 mb-4" />
                                        <h3 className="text-lg font-semibold mb-2">{t('cephNotInstalled') || 'Ceph Not Installed'}</h3>
                                        <p className="text-gray-400 mb-4">{t('cephNotInstalledDesc') || 'No Ceph cluster has been configured on this Proxmox cluster.'}</p>
                                        <p className="text-gray-500 text-sm">{t('cephInstallHint') || 'To set up Ceph, open a node and use the Ceph tab to initialize.'}</p>
                                    </div>
                                ) : (
                                    <>
                                        {/* Ceph Sub-tabs */}
                                        <div className="flex gap-1 border-b border-proxmox-border pb-2">
                                            {['status', 'osds', 'monitors', 'pools', 'fs', 'mirroring'].map(st => (
                                                <button
                                                    key={st}
                                                    onClick={() => {
                                                        setCephSubTab(st);
                                                        if (st === 'mirroring' && !mirrorData) fetchMirrorData();
                                                    }}
                                                    className={`px-4 py-2 rounded-lg text-sm transition-colors ${
                                                        cephSubTab === st
                                                            ? 'bg-proxmox-orange text-white'
                                                            : 'text-gray-400 hover:text-white hover:bg-proxmox-dark'
                                                    }`}
                                                >
                                                    {st === 'status' ? t('cephStatus') || 'Status' :
                                                     st === 'osds' ? 'OSDs' :
                                                     st === 'monitors' ? t('cephMons') || 'Monitors' :
                                                     st === 'pools' ? t('cephPools') || 'Pools' :
                                                     st === 'fs' ? 'CephFS' :
                                                     t('cephMirroring') || 'Mirroring'}
                                                </button>
                                            ))}
                                        </div>

                                        {/* Status Tab */}
                                        {cephSubTab === 'status' && (
                                            <div className="space-y-6">
                                                {/* Health Card */}
                                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-6">
                                                    <h3 className="font-semibold mb-4 flex items-center gap-2">
                                                        <Icons.Activity />
                                                        {t('cephHealth') || 'Cluster Health'}
                                                    </h3>
                                                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                                                        <div className="bg-proxmox-dark rounded-lg p-4">
                                                            <div className="text-sm text-gray-400 mb-1">{t('status')}</div>
                                                            <div className={`text-xl font-bold ${
                                                                cephData.status?.health?.status === 'HEALTH_OK' ? 'text-green-400' :
                                                                cephData.status?.health?.status === 'HEALTH_WARN' ? 'text-yellow-400' :
                                                                'text-red-400'
                                                            }`}>
                                                                {cephData.status?.health?.status || 'Unknown'}
                                                            </div>
                                                            {cephData.status?.health?.checks && Object.entries(cephData.status.health.checks).map(([k, v]) => (
                                                                <div key={k} className="mt-2 text-xs text-gray-400">
                                                                    <span className={v.severity === 'HEALTH_WARN' ? 'text-yellow-400' : 'text-red-400'}>{k}</span>: {v.summary?.message || ''}
                                                                </div>
                                                            ))}
                                                        </div>
                                                        <div className="bg-proxmox-dark rounded-lg p-4">
                                                            <div className="text-sm text-gray-400 mb-1">PG Status</div>
                                                            <div className="space-y-1 text-sm">
                                                                {cephData.status?.pgmap ? (
                                                                    <>
                                                                        <div>{cephData.status.pgmap.num_pgs || 0} PGs</div>
                                                                        {cephData.status.pgmap.pgs_by_state?.map((s, i) => (
                                                                            <div key={i} className="text-xs text-gray-400">{s.count} {s.state_name}</div>
                                                                        ))}
                                                                    </>
                                                                ) : <div className="text-gray-500">-</div>}
                                                            </div>
                                                        </div>
                                                        <div className="bg-proxmox-dark rounded-lg p-4">
                                                            <div className="text-sm text-gray-400 mb-1">{t('cephCapacity') || 'Capacity'}</div>
                                                            {(() => {
                                                                const total = cephData.status?.pgmap?.bytes_total || 0;
                                                                const used = cephData.status?.pgmap?.bytes_used || 0;
                                                                const pct = total > 0 ? ((used / total) * 100).toFixed(1) : 0;
                                                                const fmt = (b) => { if(!b)return'0 B';const k=1024,s=['B','KB','MB','GB','TB','PB'],i=Math.floor(Math.log(b)/Math.log(k));return(b/Math.pow(k,i)).toFixed(1)+' '+s[i]; };
                                                                return (
                                                                    <>
                                                                        <div className="text-lg font-bold">{pct}%</div>
                                                                        <div className="w-full bg-gray-700 rounded-full h-2 mt-2">
                                                                            <div className={`h-2 rounded-full ${pct > 80 ? 'bg-red-500' : pct > 60 ? 'bg-yellow-500' : 'bg-green-500'}`} style={{width: `${Math.min(pct, 100)}%`}}></div>
                                                                        </div>
                                                                        <div className="text-xs text-gray-400 mt-1">{fmt(used)} / {fmt(total)}</div>
                                                                    </>
                                                                );
                                                            })()}
                                                        </div>
                                                    </div>
                                                </div>

                                                {/* Quick Overview */}
                                                <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
                                                    {[
                                                        { label: 'OSDs', value: cephData.osd?.length || 0, color: 'blue' },
                                                        { label: 'Monitors', value: cephData.mon?.length || 0, color: 'purple' },
                                                        { label: 'Pools', value: cephData.pools?.length || 0, color: 'green' },
                                                        { label: 'MDS', value: cephData.mds?.data?.length || 0, color: 'yellow' },
                                                        { label: 'MGR', value: cephData.mgr?.length || 0, color: 'cyan' },
                                                    ].map(item => (
                                                        <div key={item.label} className="bg-proxmox-card border border-proxmox-border rounded-xl p-4 text-center">
                                                            <div className={`text-2xl font-bold text-${item.color}-400`}>{item.value}</div>
                                                            <div className="text-sm text-gray-400">{item.label}</div>
                                                        </div>
                                                    ))}
                                                </div>
                                            </div>
                                        )}

                                        {/* OSDs Tab */}
                                        {cephSubTab === 'osds' && (
                                            <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                                    <h3 className="font-semibold">OSDs ({(cephData.osd || []).length})</h3>
                                                    <div className="flex gap-2">
                                                        <button
                                                            onClick={() => {
                                                                const n = cephNode || (clusterNodes || []).filter(nn => nn.online !== 0)[0]?.name || '';
                                                                setOsdForm({ node: n, dev: '' });
                                                                setShowCreateOsd(true);
                                                                loadNodeDisks(n);
                                                            }}
                                                            className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm text-white transition-colors"
                                                        >
                                                            <Icons.Plus /> {t('cephCreateOsd') || 'Create OSD'}
                                                        </button>
                                                        <button onClick={fetchCephData} className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover rounded-lg text-sm transition-colors">
                                                            <Icons.RefreshCw className="w-4 h-4" /> {t('refresh') || 'Refresh'}
                                                        </button>
                                                    </div>
                                                </div>
                                                <div className="overflow-x-auto">
                                                    <table className="w-full">
                                                        <thead className="bg-proxmox-dark">
                                                            <tr>
                                                                <th className="text-left p-3 text-sm text-gray-400">ID</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">{t('name')}</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">{t('host')}</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">{t('status')}</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">In/Out</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">Class</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">{t('actions')}</th>
                                                            </tr>
                                                        </thead>
                                                        <tbody>
                                                            {(!cephData.osd || cephData.osd.length === 0) ? (
                                                                <tr><td colSpan="7" className="p-8 text-center text-gray-500">No OSDs found</td></tr>
                                                            ) : cephData.osd.map((osd) => (
                                                                <tr key={osd.id} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                                    <td className="p-3">{osd.id}</td>
                                                                    <td className="p-3 font-medium">{osd.name || `osd.${osd.id}`}</td>
                                                                    <td className="p-3 text-gray-300">{osd.host || '-'}</td>
                                                                    <td className="p-3">
                                                                        <span className={`px-2 py-0.5 rounded text-xs ${
                                                                            osd.status === 'up' ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'
                                                                        }`}>
                                                                            {osd.status || 'unknown'}
                                                                        </span>
                                                                    </td>
                                                                    <td className="p-3">
                                                                        <span className={`px-2 py-0.5 rounded text-xs ${
                                                                            osd.in ? 'bg-blue-500/20 text-blue-400' : 'bg-yellow-500/20 text-yellow-400'
                                                                        }`}>
                                                                            {osd.in ? 'In' : 'Out'}
                                                                        </span>
                                                                    </td>
                                                                    <td className="p-3 text-gray-300">{osd.device_class || osd.class || '-'}</td>
                                                                    <td className="p-3">
                                                                        <div className="flex gap-1">
                                                                            <button
                                                                                onClick={async () => {
                                                                                    const action = osd.in ? 'out' : 'in';
                                                                                    const host = osd.host || cephNode;
                                                                                    if (!confirm(`Mark OSD ${osd.id} as ${action.toUpperCase()}?`)) return;
                                                                                    // MK May 2026 (#408 family): destructive POST with silent
                                                                                    // catch — surface success/error.
                                                                                    try {
                                                                                        const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${host}/ceph/osd/${osd.id}/${action}`, { method: 'POST' });
                                                                                        if (res?.ok) {
                                                                                            addToast(`OSD ${osd.id} marked ${action.toUpperCase()}`, 'success');
                                                                                            fetchCephData();
                                                                                        } else {
                                                                                            const err = await res.json().catch(() => ({}));
                                                                                            addToast(err.error || `Failed to mark OSD ${action} (HTTP ${res?.status || '?'})`, 'error');
                                                                                        }
                                                                                    } catch (e) {
                                                                                        addToast(`Failed to mark OSD ${action}: ${e.message || e}`, 'error');
                                                                                    }
                                                                                }}
                                                                                className="px-2 py-1 text-xs bg-proxmox-dark hover:bg-proxmox-hover rounded transition-colors"
                                                                                title={osd.in ? 'Mark Out' : 'Mark In'}
                                                                            >
                                                                                {osd.in ? 'Out' : 'In'}
                                                                            </button>
                                                                            <button
                                                                                onClick={async () => {
                                                                                    const host = osd.host || cephNode;
                                                                                    try {
                                                                                        const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${host}/ceph/osd/${osd.id}/scrub`, { method: 'POST' });
                                                                                        if (res?.ok) {
                                                                                            addToast('Scrub started', 'success');
                                                                                        } else {
                                                                                            const err = await res.json().catch(() => ({}));
                                                                                            addToast(err.error || `Failed to start scrub (HTTP ${res?.status || '?'})`, 'error');
                                                                                        }
                                                                                    } catch (e) { addToast(`Failed to start scrub: ${e.message || e}`, 'error'); }
                                                                                }}
                                                                                className="px-2 py-1 text-xs bg-proxmox-dark hover:bg-proxmox-hover rounded transition-colors"
                                                                                title="Scrub"
                                                                            >
                                                                                Scrub
                                                                            </button>
                                                                        </div>
                                                                    </td>
                                                                </tr>
                                                            ))}
                                                        </tbody>
                                                    </table>
                                                </div>
                                            </div>
                                        )}

                                        {/* Monitors Tab */}
                                        {cephSubTab === 'monitors' && (
                                            <>
                                            <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                                    <h3 className="font-semibold">{t('cephMons') || 'Monitors'} ({(cephData.mon || []).length})</h3>
                                                    <div className="flex gap-2">
                                                        <button
                                                            onClick={() => setShowCreateMon(true)}
                                                            className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm text-white transition-colors"
                                                        >
                                                            <Icons.Plus /> {t('add')}
                                                        </button>
                                                        <button onClick={fetchCephData} className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover rounded-lg text-sm transition-colors">
                                                            <Icons.RefreshCw className="w-4 h-4" />
                                                        </button>
                                                    </div>
                                                </div>
                                                <div className="overflow-x-auto">
                                                    <table className="w-full">
                                                        <thead className="bg-proxmox-dark">
                                                            <tr>
                                                                <th className="text-left p-3 text-sm text-gray-400">{t('name')}</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">{t('host')}</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">{t('status')}</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">Address</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">{t('actions')}</th>
                                                            </tr>
                                                        </thead>
                                                        <tbody>
                                                            {(!cephData.mon || cephData.mon.length === 0) ? (
                                                                <tr><td colSpan="5" className="p-8 text-center text-gray-500">No monitors found</td></tr>
                                                            ) : cephData.mon.map((mon, idx) => (
                                                                <tr key={idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                                    <td className="p-3 font-medium">{mon.name}</td>
                                                                    <td className="p-3 text-gray-300">{mon.host || mon.name}</td>
                                                                    <td className="p-3">
                                                                        <span className={`px-2 py-0.5 rounded text-xs ${
                                                                            mon.quorum !== false ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'
                                                                        }`}>
                                                                            {mon.quorum !== false ? 'In Quorum' : 'Not in Quorum'}
                                                                        </span>
                                                                    </td>
                                                                    <td className="p-3 font-mono text-xs text-gray-300">{mon.addr || '-'}</td>
                                                                    <td className="p-3">
                                                                        <button
                                                                            onClick={async () => {
                                                                                if (!confirm(`Delete monitor "${mon.name}"?`)) return;
                                                                                const host = mon.host || mon.name;
                                                                                // MK May 2026 (#408 sibling): same silent-catch
                                                                                // pattern as the pool-delete; surface outcome.
                                                                                try {
                                                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${host}/ceph/mon/${mon.name}`, { method: 'DELETE' });
                                                                                    if (res?.ok) {
                                                                                        addToast(t('cephMonDeleted') || `Monitor "${mon.name}" deleted`, 'success');
                                                                                        fetchCephData();
                                                                                    } else {
                                                                                        const err = await res.json().catch(() => ({}));
                                                                                        addToast(err.error || `Failed to delete monitor (HTTP ${res?.status || '?'})`, 'error');
                                                                                    }
                                                                                } catch (e) {
                                                                                    addToast(`Failed to delete monitor: ${e.message || e}`, 'error');
                                                                                }
                                                                            }}
                                                                            className="p-1.5 hover:bg-red-500/20 rounded text-red-400 transition-colors"
                                                                        >
                                                                            <Icons.Trash />
                                                                        </button>
                                                                    </td>
                                                                </tr>
                                                            ))}
                                                        </tbody>
                                                    </table>
                                                </div>
                                            </div>
                                            {/* NS 2026-07-17: Managers (mgr) — a Ceph cluster needs >=1 active mgr */}
                                            <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden mt-4">
                                                <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                                    <h3 className="font-semibold">{t('cephMgrs') || 'Managers'} ({(cephData.mgr || []).length})</h3>
                                                    <button
                                                        onClick={() => { const n = cephNode || (clusterNodes || []).filter(nn => nn.online !== 0)[0]?.name || ''; setCephNode(n); setShowCreateMgr(true); }}
                                                        className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm text-white transition-colors"
                                                    >
                                                        <Icons.Plus /> {t('add')}
                                                    </button>
                                                </div>
                                                {(!cephData.mgr || cephData.mgr.length === 0) ? (
                                                    <div className="p-6 text-center text-gray-500 text-sm">{t('cephNoMgr') || 'No managers — a Ceph cluster needs at least one active manager'}</div>
                                                ) : (
                                                    <div className="overflow-x-auto">
                                                        <table className="w-full">
                                                            <thead className="bg-proxmox-dark">
                                                                <tr>
                                                                    <th className="text-left p-3 text-sm text-gray-400">{t('name')}</th>
                                                                    <th className="text-left p-3 text-sm text-gray-400">{t('host')}</th>
                                                                    <th className="text-left p-3 text-sm text-gray-400">{t('status')}</th>
                                                                    <th className="text-left p-3 text-sm text-gray-400">Address</th>
                                                                    <th className="text-left p-3 text-sm text-gray-400">{t('actions')}</th>
                                                                </tr>
                                                            </thead>
                                                            <tbody>
                                                                {cephData.mgr.map((mgr, idx) => (
                                                                    <tr key={idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                                        <td className="p-3 font-medium">{mgr.name}</td>
                                                                        <td className="p-3 text-gray-300">{mgr.host || mgr.name}</td>
                                                                        <td className="p-3">
                                                                            <span className={`px-2 py-0.5 rounded text-xs ${(mgr.state === 'active' || mgr.status === 'active') ? 'bg-green-500/20 text-green-400' : 'bg-gray-600/20 text-gray-400'}`}>
                                                                                {mgr.state || mgr.status || 'standby'}
                                                                            </span>
                                                                        </td>
                                                                        <td className="p-3 font-mono text-xs text-gray-300">{mgr.addr || '-'}</td>
                                                                        <td className="p-3">
                                                                            <button
                                                                                onClick={async () => {
                                                                                    if (!confirm(`Delete manager "${mgr.name}"?`)) return;
                                                                                    const host = mgr.host || mgr.name;
                                                                                    try {
                                                                                        const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${host}/ceph/mgr/${mgr.name}`, { method: 'DELETE' });
                                                                                        if (res?.ok) {
                                                                                            addToast(t('cephMgrDeleted') || `Manager "${mgr.name}" deleted`, 'success');
                                                                                            fetchCephData();
                                                                                        } else {
                                                                                            const err = await res.json().catch(() => ({}));
                                                                                            addToast(err.error || `Failed to delete manager (HTTP ${res?.status || '?'})`, 'error');
                                                                                        }
                                                                                    } catch (e) { addToast(`Failed to delete manager: ${e.message || e}`, 'error'); }
                                                                                }}
                                                                                className="p-1.5 hover:bg-red-500/20 rounded text-red-400 transition-colors"
                                                                            >
                                                                                <Icons.Trash />
                                                                            </button>
                                                                        </td>
                                                                    </tr>
                                                                ))}
                                                            </tbody>
                                                        </table>
                                                    </div>
                                                )}
                                            </div>
                                            </>
                                        )}

                                        {/* Pools Tab */}
                                        {cephSubTab === 'pools' && (
                                            <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                                    <h3 className="font-semibold">{t('cephPools') || 'Pools'} ({(cephData.pools || []).length})</h3>
                                                    <div className="flex gap-2">
                                                        <button
                                                            onClick={() => setShowCreatePool(true)}
                                                            className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm text-white transition-colors"
                                                        >
                                                            <Icons.Plus /> {t('cephCreatePool') || 'Create Pool'}
                                                        </button>
                                                        <button onClick={fetchCephData} className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover rounded-lg text-sm transition-colors">
                                                            <Icons.RefreshCw className="w-4 h-4" />
                                                        </button>
                                                    </div>
                                                </div>
                                                <div className="overflow-x-auto">
                                                    <table className="w-full">
                                                        <thead className="bg-proxmox-dark">
                                                            <tr>
                                                                <th className="text-left p-3 text-sm text-gray-400">{t('name')}</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">Size</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">Min Size</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">PGs</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">CRUSH Rule</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">{t('actions')}</th>
                                                            </tr>
                                                        </thead>
                                                        <tbody>
                                                            {(!cephData.pools || cephData.pools.length === 0) ? (
                                                                <tr><td colSpan="6" className="p-8 text-center text-gray-500">No pools</td></tr>
                                                            ) : cephData.pools.map((pool, idx) => (
                                                                <tr key={idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                                    <td className="p-3 font-medium">{pool.pool_name || pool.name}</td>
                                                                    <td className="p-3 text-gray-300">{pool.size || '-'}</td>
                                                                    <td className="p-3 text-gray-300">{pool.min_size || '-'}</td>
                                                                    <td className="p-3 text-gray-300">{pool.pg_num || '-'}</td>
                                                                    <td className="p-3 text-gray-300">{pool.crush_rule || '-'}</td>
                                                                    <td className="p-3">
                                                                        <button
                                                                            onClick={async () => {
                                                                                const name = pool.pool_name || pool.name;
                                                                                if (!confirm(`Delete pool "${name}"? This cannot be undone!`)) return;
                                                                                // MK May 2026 (#408): silent catch swallowed PVE
                                                                                // permission errors / 404s — reporter saw "no
                                                                                // effect". Now surfaces the actual outcome.
                                                                                // NS 2026-07-17: backend requires confirm_name in the
                                                                                // body (empty DELETE always 400'd) + drop the storage entry.
                                                                                try {
                                                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${cephNode}/ceph/pool/${name}?remove_storages=1`, {
                                                                                        method: 'DELETE',
                                                                                        headers: { 'Content-Type': 'application/json' },
                                                                                        body: JSON.stringify({ confirm_name: name })
                                                                                    });
                                                                                    if (res?.ok) {
                                                                                        addToast(t('cephPoolDeleted') || `Pool "${name}" deleted`, 'success');
                                                                                        fetchCephData();
                                                                                    } else {
                                                                                        const err = await res.json().catch(() => ({}));
                                                                                        addToast(err.error || `Failed to delete pool (HTTP ${res?.status || '?'})`, 'error');
                                                                                    }
                                                                                } catch (e) {
                                                                                    addToast(`Failed to delete pool: ${e.message || e}`, 'error');
                                                                                }
                                                                            }}
                                                                            className="p-1.5 hover:bg-red-500/20 rounded text-red-400 transition-colors"
                                                                        >
                                                                            <Icons.Trash />
                                                                        </button>
                                                                    </td>
                                                                </tr>
                                                            ))}
                                                        </tbody>
                                                    </table>
                                                </div>
                                            </div>
                                        )}

                                        {/* CephFS Tab */}
                                        {cephSubTab === 'fs' && (
                                            <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                                    <h3 className="font-semibold">CephFS ({(cephData.fs || []).length})</h3>
                                                    <div className="flex gap-2">
                                                        <button
                                                            onClick={() => { const n = cephNode || (clusterNodes || []).filter(nn => nn.online !== 0)[0]?.name || ''; setCephNode(n); setShowCreateMds(true); }}
                                                            className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover rounded-lg text-sm transition-colors"
                                                            title={t('cephCreateMdsHint') || 'A CephFS needs at least one running MDS'}
                                                        >
                                                            <Icons.Plus /> {t('cephCreateMds') || 'Create MDS'}
                                                        </button>
                                                        <button
                                                            onClick={() => { const n = cephNode || (clusterNodes || []).filter(nn => nn.online !== 0)[0]?.name || ''; setCephNode(n); setNewFs({ name: '', pg_num: 128, add_storage: true }); setShowCreateFs(true); }}
                                                            className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm text-white transition-colors"
                                                        >
                                                            <Icons.Plus /> {t('cephCreateFs') || 'Create CephFS'}
                                                        </button>
                                                        <button onClick={fetchCephData} className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover rounded-lg text-sm transition-colors">
                                                            <Icons.RefreshCw className="w-4 h-4" /> {t('refresh') || 'Refresh'}
                                                        </button>
                                                    </div>
                                                </div>
                                                {(!cephData.fs || cephData.fs.length === 0) ? (
                                                    <div className="p-8 text-center text-gray-500">No CephFS filesystems configured</div>
                                                ) : (
                                                    <div className="divide-y divide-proxmox-border">
                                                        {cephData.fs.map((fs, idx) => (
                                                            <div key={idx} className="p-4">
                                                                <div className="flex justify-between items-center">
                                                                    <div>
                                                                        <div className="font-medium">{fs.name}</div>
                                                                        <div className="text-sm text-gray-400 mt-1">
                                                                            Metadata Pool: {fs.metadata_pool || '-'} | Data Pools: {(fs.data_pools || []).join(', ') || '-'}
                                                                        </div>
                                                                    </div>
                                                                    <button
                                                                        onClick={async () => {
                                                                            if (!confirm(`Delete CephFS "${fs.name}"? This will destroy all data!`)) return;
                                                                            // MK May 2026 (#408 family): destructive DELETE with silent catch.
                                                                            // NS 2026-07-17: send confirm_name (empty DELETE 400'd) + always
                                                                            // remove the storage entry; ask separately before nuking the
                                                                            // underlying data/metadata pools (otherwise they orphan).
                                                                            const rmPools = confirm(`Also delete the underlying data + metadata pools for "${fs.name}"?\n\nOK = permanently delete all pool data.\nCancel = keep the pools (you can remove them later).`);
                                                                            const q = rmPools ? '?remove_storages=1&remove_pools=1' : '?remove_storages=1';
                                                                            try {
                                                                                const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${cephNode}/ceph/fs/${fs.name}${q}`, {
                                                                                    method: 'DELETE',
                                                                                    headers: { 'Content-Type': 'application/json' },
                                                                                    body: JSON.stringify({ confirm_name: fs.name })
                                                                                });
                                                                                if (res?.ok) {
                                                                                    addToast(`CephFS "${fs.name}" deleted`, 'success');
                                                                                    fetchCephData();
                                                                                } else {
                                                                                    const err = await res.json().catch(() => ({}));
                                                                                    addToast(err.error || `Failed to delete CephFS (HTTP ${res?.status || '?'})`, 'error');
                                                                                }
                                                                            } catch (e) {
                                                                                addToast(`Failed to delete CephFS: ${e.message || e}`, 'error');
                                                                            }
                                                                        }}
                                                                        className="p-1.5 hover:bg-red-500/20 rounded text-red-400 transition-colors"
                                                                    >
                                                                        <Icons.Trash />
                                                                    </button>
                                                                </div>
                                                            </div>
                                                        ))}
                                                    </div>
                                                )}

                                                {/* MDS Daemons */}
                                                {cephData.mds && (
                                                    <div className="border-t border-proxmox-border">
                                                        <div className="p-4 bg-proxmox-dark">
                                                            <h4 className="font-medium text-sm">{t('cephMds') || 'Metadata Servers'}</h4>
                                                        </div>
                                                        <div className="divide-y divide-proxmox-border">
                                                            {(cephData.mds?.data || []).map((mds, idx) => (
                                                                <div key={idx} className="p-4 flex justify-between items-center">
                                                                    <div>
                                                                        <span className="font-medium">{mds.name}</span>
                                                                        <span className="text-gray-400 ml-2">on {mds.host || '-'}</span>
                                                                    </div>
                                                                    <span className={`px-2 py-0.5 rounded text-xs ${
                                                                        mds.state === 'up:active' ? 'bg-green-500/20 text-green-400' :
                                                                        mds.state?.includes('up') ? 'bg-yellow-500/20 text-yellow-400' :
                                                                        'bg-gray-600/20 text-gray-400'
                                                                    }`}>
                                                                        {mds.state || mds.status || 'unknown'}
                                                                    </span>
                                                                </div>
                                                            ))}
                                                            {(!cephData.mds?.data || cephData.mds.data.length === 0) && (
                                                                <div className="p-4 text-center text-gray-500 text-sm">No MDS daemons</div>
                                                            )}
                                                        </div>
                                                    </div>
                                                )}
                                            </div>
                                        )}

                                        {/* LW: Mirroring Tab - Mar 2026 */}
                                        {cephSubTab === 'mirroring' && (
                                            <div className="space-y-4">
                                                {mirrorLoading ? (
                                                    <div className="flex items-center justify-center py-12">
                                                        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-proxmox-orange"></div>
                                                    </div>
                                                ) : mirrorPoolDetail ? (
                                                    /* Image detail view for a specific pool */
                                                    <div className="space-y-4">
                                                        <div className="flex items-center gap-3">
                                                            <button onClick={() => { setMirrorPoolDetail(null); setMirrorImages([]); }} className="px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover rounded-lg text-sm transition-colors flex items-center gap-1">
                                                                <Icons.ChevronLeft className="w-4 h-4" /> {t('cephMirrorBackToOverview') || 'Back'}
                                                            </button>
                                                            <h3 className="font-semibold">{t('cephMirrorImages') || 'Images'}: {mirrorPoolDetail}</h3>
                                                            <button onClick={() => fetchMirrorImages(mirrorPoolDetail)} className="ml-auto px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover rounded-lg text-sm transition-colors">
                                                                <Icons.RefreshCw className="w-4 h-4" />
                                                            </button>
                                                        </div>

                                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                            {mirrorImages.length === 0 ? (
                                                                <div className="p-8 text-center text-gray-500">No images in this pool</div>
                                                            ) : (
                                                                <table className="w-full text-sm">
                                                                    <thead>
                                                                        <tr className="border-b border-proxmox-border text-left text-gray-400">
                                                                            <th className="p-3">Image</th>
                                                                            <th className="p-3">{t('status')}</th>
                                                                            <th className="p-3">{t('cephMirrorMode') || 'Mode'}</th>
                                                                            <th className="p-3">{t('cephMirrorSyncStatus') || 'Sync'}</th>
                                                                            <th className="p-3">{t('actions')}</th>
                                                                        </tr>
                                                                    </thead>
                                                                    <tbody>
                                                                        {mirrorImages.map((img, idx) => {
                                                                            const m = img.mirroring || {};
                                                                            const state = m.state || 'unknown';
                                                                            const isPrimary = state.includes('primary');
                                                                            const desc = m.description || '';
                                                                            // NS: color code sync status
                                                                            const syncColor = desc.includes('replaying') ? 'text-green-400' :
                                                                                desc.includes('syncing') ? 'text-blue-400' :
                                                                                desc.includes('stopped') ? 'text-yellow-400' :
                                                                                desc.includes('error') ? 'text-red-400' : 'text-gray-400';
                                                                            return (
                                                                                <tr key={idx} className="border-b border-proxmox-border hover:bg-proxmox-dark/50">
                                                                                    <td className="p-3 font-medium">{img.name}</td>
                                                                                    <td className="p-3">
                                                                                        <span className={`px-2 py-0.5 rounded text-xs ${isPrimary ? 'bg-blue-500/20 text-blue-400' : 'bg-gray-600/20 text-gray-400'}`}>
                                                                                            {isPrimary ? 'primary' : state}
                                                                                        </span>
                                                                                    </td>
                                                                                    <td className="p-3 text-gray-400">{m.mode || '-'}</td>
                                                                                    <td className={`p-3 ${syncColor}`}>{desc || '-'}</td>
                                                                                    <td className="p-3">
                                                                                        <div className="flex gap-1">
                                                                                            {!m.state ? (
                                                                                                <button
                                                                                                    onClick={async () => {
                                                                                                        try {
                                                                                                            await authFetch(`${API_URL}/clusters/${clusterId}/ceph/mirror/pool/${mirrorPoolDetail}/image/${img.name}/enable`, {
                                                                                                                method: 'POST', headers: {'Content-Type':'application/json'},
                                                                                                                body: JSON.stringify({ mode: 'snapshot' })
                                                                                                            });
                                                                                                            fetchMirrorImages(mirrorPoolDetail);
                                                                                                        } catch(e) {}
                                                                                                    }}
                                                                                                    className="px-2 py-1 text-xs bg-proxmox-dark hover:bg-proxmox-hover rounded transition-colors"
                                                                                                >{t('enable')}</button>
                                                                                            ) : (
                                                                                                <>
                                                                                                    <button
                                                                                                        onClick={() => { setMirrorForm(f => ({...f, image: img.name, force: false})); setShowMirrorModal('promote'); }}
                                                                                                        className="px-2 py-1 text-xs bg-blue-500/20 hover:bg-blue-500/30 rounded text-blue-400 transition-colors"
                                                                                                        title={t('cephMirrorPromote')}
                                                                                                    >{t('cephMirrorPromote') || 'Promote'}</button>
                                                                                                    <button
                                                                                                        onClick={async () => {
                                                                                                            if (!confirm(`Demote ${img.name}?`)) return;
                                                                                                            try {
                                                                                                                await authFetch(`${API_URL}/clusters/${clusterId}/ceph/mirror/pool/${mirrorPoolDetail}/image/${img.name}/demote`, { method: 'POST' });
                                                                                                                fetchMirrorImages(mirrorPoolDetail);
                                                                                                            } catch(e) {}
                                                                                                        }}
                                                                                                        className="px-2 py-1 text-xs bg-yellow-500/20 hover:bg-yellow-500/30 rounded text-yellow-400 transition-colors"
                                                                                                    >{t('cephMirrorDemote') || 'Demote'}</button>
                                                                                                    <button
                                                                                                        onClick={async () => {
                                                                                                            if (!confirm(`Resync ${img.name}? This will re-mirror from remote.`)) return;
                                                                                                            try {
                                                                                                                await authFetch(`${API_URL}/clusters/${clusterId}/ceph/mirror/pool/${mirrorPoolDetail}/image/${img.name}/resync`, { method: 'POST' });
                                                                                                                fetchMirrorImages(mirrorPoolDetail);
                                                                                                            } catch(e) {}
                                                                                                        }}
                                                                                                        className="px-2 py-1 text-xs bg-proxmox-dark hover:bg-proxmox-hover rounded transition-colors"
                                                                                                    >{t('cephMirrorResync') || 'Resync'}</button>
                                                                                                    <button
                                                                                                        onClick={async () => {
                                                                                                            if (!confirm(`Disable mirroring for ${img.name}?`)) return;
                                                                                                            try {
                                                                                                                await authFetch(`${API_URL}/clusters/${clusterId}/ceph/mirror/pool/${mirrorPoolDetail}/image/${img.name}/disable`, { method: 'POST' });
                                                                                                                fetchMirrorImages(mirrorPoolDetail);
                                                                                                            } catch(e) {}
                                                                                                        }}
                                                                                                        className="px-2 py-1 text-xs hover:bg-red-500/20 rounded text-red-400 transition-colors"
                                                                                                    >{t('disable')}</button>
                                                                                                </>
                                                                                            )}
                                                                                        </div>
                                                                                    </td>
                                                                                </tr>
                                                                            );
                                                                        })}
                                                                    </tbody>
                                                                </table>
                                                            )}
                                                        </div>

                                                        {/* NS: Schedules section for this pool */}
                                                        {(() => {
                                                            const poolInfo = (mirrorData?.pools || []).find(p => p.name === mirrorPoolDetail);
                                                            if (!poolInfo || poolInfo.mode === 'disabled') return null;
                                                            return (
                                                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                                    <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                                                        <h4 className="font-semibold text-sm">{t('cephMirrorSchedules') || 'Snapshot Schedules'}</h4>
                                                                        <button onClick={() => { setMirrorForm(f => ({...f, interval: '1h'})); setShowMirrorModal('schedule'); }}
                                                                            className="flex items-center gap-1 px-3 py-1.5 bg-proxmox-orange text-white rounded-lg text-xs hover:bg-orange-600 transition-colors">
                                                                            <Icons.Plus className="w-3 h-3" /> {t('cephMirrorAddSchedule') || 'Add'}
                                                                        </button>
                                                                    </div>
                                                                    <div className="p-4 text-sm text-gray-400">
                                                                        Schedules are managed per pool. Use the button above to add a snapshot schedule.
                                                                    </div>
                                                                </div>
                                                            );
                                                        })()}
                                                    </div>
                                                ) : (
                                                    /* Overview: all pools with mirroring status */
                                                    <div className="space-y-4">
                                                        <div className="flex justify-between items-center">
                                                            <h3 className="font-semibold">{t('cephMirroring') || 'RBD Mirroring'}</h3>
                                                            <button onClick={fetchMirrorData} className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover rounded-lg text-sm transition-colors">
                                                                <Icons.RefreshCw className="w-4 h-4" /> {t('refresh') || 'Refresh'}
                                                            </button>
                                                        </div>

                                                        {mirrorData?.error && (
                                                            <div className="bg-red-500/10 border border-red-500/30 rounded-xl p-4 text-red-400 text-sm">
                                                                {mirrorData.error}
                                                            </div>
                                                        )}

                                                        {/* NS: hint about SSH requirement */}
                                                        <div className="bg-blue-500/10 border border-blue-500/20 rounded-xl p-3 text-blue-300 text-xs">
                                                            {t('cephMirrorSshRequired') || 'RBD Mirroring requires SSH access to the cluster'}
                                                        </div>

                                                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                            {(!mirrorData?.pools || mirrorData.pools.length === 0) ? (
                                                                <div className="p-8 text-center text-gray-500">{t('cephMirrorNoPoolsEnabled') || 'No pools found'}</div>
                                                            ) : (
                                                                <table className="w-full text-sm">
                                                                    <thead>
                                                                        <tr className="border-b border-proxmox-border text-left text-gray-400">
                                                                            <th className="p-3">{t('name')}</th>
                                                                            <th className="p-3">{t('cephMirrorMode') || 'Mode'}</th>
                                                                            <th className="p-3">{t('cephMirrorPeers') || 'Peers'}</th>
                                                                            <th className="p-3">{t('cephMirrorHealth') || 'Health'}</th>
                                                                            <th className="p-3">{t('actions')}</th>
                                                                        </tr>
                                                                    </thead>
                                                                    <tbody>
                                                                        {mirrorData.pools.map((pool, idx) => (
                                                                            <tr key={idx} className="border-b border-proxmox-border hover:bg-proxmox-dark/50">
                                                                                <td className="p-3 font-medium">{pool.name}</td>
                                                                                <td className="p-3">
                                                                                    <span className={`px-2 py-0.5 rounded text-xs ${
                                                                                        pool.mode === 'pool' ? 'bg-blue-500/20 text-blue-400' :
                                                                                        pool.mode === 'image' ? 'bg-purple-500/20 text-purple-400' :
                                                                                        'bg-gray-600/20 text-gray-400'
                                                                                    }`}>{pool.mode}</span>
                                                                                </td>
                                                                                <td className="p-3 text-gray-400">
                                                                                    {(pool.peers || []).length > 0 ? (
                                                                                        <div className="space-y-1">
                                                                                            {pool.peers.map((peer, pi) => (
                                                                                                <div key={pi} className="flex items-center gap-2">
                                                                                                    <span className="text-xs">{peer.site_name || peer.uuid?.slice(0,8) || '?'}</span>
                                                                                                    {pool.mode !== 'disabled' && (
                                                                                                        <button onClick={async () => {
                                                                                                            if (!confirm(`Remove peer ${peer.site_name || peer.uuid}?`)) return;
                                                                                                            try {
                                                                                                                await authFetch(`${API_URL}/clusters/${clusterId}/ceph/mirror/pool/${pool.name}/peer/${peer.uuid}`, { method: 'DELETE' });
                                                                                                                fetchMirrorData();
                                                                                                            } catch(e) {}
                                                                                                        }} className="text-red-400 hover:text-red-300" title={t('cephMirrorRemovePeer')}>
                                                                                                            <Icons.X className="w-3 h-3" />
                                                                                                        </button>
                                                                                                    )}
                                                                                                </div>
                                                                                            ))}
                                                                                        </div>
                                                                                    ) : <span className="text-gray-600">-</span>}
                                                                                </td>
                                                                                <td className="p-3">
                                                                                    {pool.health ? (
                                                                                        <span className={`px-2 py-0.5 rounded text-xs ${
                                                                                            pool.health === 'OK' ? 'bg-green-500/20 text-green-400' :
                                                                                            pool.health === 'WARNING' ? 'bg-yellow-500/20 text-yellow-400' :
                                                                                            pool.health === 'ERROR' ? 'bg-red-500/20 text-red-400' :
                                                                                            'bg-gray-600/20 text-gray-400'
                                                                                        }`}>{pool.health}</span>
                                                                                    ) : <span className="text-gray-600">-</span>}
                                                                                </td>
                                                                                <td className="p-3">
                                                                                    <div className="flex gap-1 flex-wrap">
                                                                                        {pool.mode === 'disabled' ? (
                                                                                            <button onClick={() => { setMirrorForm(f => ({...f, mode: 'image', _pool: pool.name})); setShowMirrorModal('enable'); }}
                                                                                                className="px-2 py-1 text-xs bg-proxmox-orange/20 hover:bg-proxmox-orange/30 rounded text-orange-400 transition-colors">
                                                                                                {t('cephMirrorEnable') || 'Enable'}
                                                                                            </button>
                                                                                        ) : (
                                                                                            <>
                                                                                                <button onClick={() => { setMirrorPoolDetail(pool.name); fetchMirrorImages(pool.name); }}
                                                                                                    className="px-2 py-1 text-xs bg-proxmox-dark hover:bg-proxmox-hover rounded transition-colors">
                                                                                                    {t('cephMirrorImages') || 'Images'}
                                                                                                </button>
                                                                                                <button onClick={() => { setMirrorForm(f => ({...f, _pool: pool.name, client: 'client.admin', site_name: '', mon_host: ''})); setShowMirrorModal('peer'); }}
                                                                                                    className="px-2 py-1 text-xs bg-proxmox-dark hover:bg-proxmox-hover rounded transition-colors">
                                                                                                    {t('cephMirrorAddPeer') || 'Add Peer'}
                                                                                                </button>
                                                                                                <button onClick={async () => {
                                                                                                    if (!confirm(`Disable mirroring on pool "${pool.name}"?`)) return;
                                                                                                    try {
                                                                                                        await authFetch(`${API_URL}/clusters/${clusterId}/ceph/mirror/pool/${pool.name}/disable`, { method: 'POST' });
                                                                                                        fetchMirrorData();
                                                                                                    } catch(e) {}
                                                                                                }} className="px-2 py-1 text-xs hover:bg-red-500/20 rounded text-red-400 transition-colors">
                                                                                                    {t('cephMirrorDisable') || 'Disable'}
                                                                                                </button>
                                                                                            </>
                                                                                        )}
                                                                                    </div>
                                                                                </td>
                                                                            </tr>
                                                                        ))}
                                                                    </tbody>
                                                                </table>
                                                            )}
                                                        </div>
                                                    </div>
                                                )}

                                                {/* Enable Mirroring Modal */}
                                                {showMirrorModal === 'enable' && (
                                                    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowMirrorModal(null)}>
                                                        <div className="w-full max-w-md bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl" onClick={e => e.stopPropagation()}>
                                                            <div className="p-4 border-b border-proxmox-border">
                                                                <h3 className="font-semibold">{t('cephMirrorEnable') || 'Enable Mirroring'}: {mirrorForm._pool}</h3>
                                                            </div>
                                                            <div className="p-4 space-y-4">
                                                                <div>
                                                                    <label className="text-sm text-gray-400 mb-2 block">{t('cephMirrorMode') || 'Mode'}</label>
                                                                    <div className="space-y-2">
                                                                        <label className="flex items-center gap-2 cursor-pointer">
                                                                            <input type="radio" name="mirrorMode" value="image" checked={mirrorForm.mode === 'image'} onChange={() => setMirrorForm(f => ({...f, mode: 'image'}))} className="text-proxmox-orange" />
                                                                            <span className="text-sm">{t('cephMirrorModeImage') || 'Image (individual)'}</span>
                                                                        </label>
                                                                        <label className="flex items-center gap-2 cursor-pointer">
                                                                            <input type="radio" name="mirrorMode" value="pool" checked={mirrorForm.mode === 'pool'} onChange={() => setMirrorForm(f => ({...f, mode: 'pool'}))} className="text-proxmox-orange" />
                                                                            <span className="text-sm">{t('cephMirrorModePool') || 'Pool (all images)'}</span>
                                                                        </label>
                                                                    </div>
                                                                    <p className="text-xs text-gray-500 mt-2">
                                                                        {mirrorForm.mode === 'pool' ? 'All images in the pool will be mirrored automatically.' : 'You can enable mirroring per image after enabling pool-level image mode.'}
                                                                    </p>
                                                                </div>
                                                            </div>
                                                            <div className="p-4 border-t border-proxmox-border flex gap-3 justify-end">
                                                                <button onClick={() => setShowMirrorModal(null)} className="px-4 py-2 bg-proxmox-dark rounded-lg hover:bg-proxmox-hover transition-colors">{t('cancel')}</button>
                                                                <button onClick={async () => {
                                                                    try {
                                                                        const res = await authFetch(`${API_URL}/clusters/${clusterId}/ceph/mirror/pool/${mirrorForm._pool}/enable`, {
                                                                            method: 'POST', headers: {'Content-Type':'application/json'},
                                                                            body: JSON.stringify({ mode: mirrorForm.mode })
                                                                        });
                                                                        if (res?.ok) { setShowMirrorModal(null); fetchMirrorData(); }
                                                                    } catch(e) {}
                                                                }} className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600 transition-colors">
                                                                    {t('enable')}
                                                                </button>
                                                            </div>
                                                        </div>
                                                    </div>
                                                )}

                                                {/* Add Peer Modal */}
                                                {showMirrorModal === 'peer' && (
                                                    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowMirrorModal(null)}>
                                                        <div className="w-full max-w-md bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl" onClick={e => e.stopPropagation()}>
                                                            <div className="p-4 border-b border-proxmox-border">
                                                                <h3 className="font-semibold">{t('cephMirrorAddPeer') || 'Add Peer'}: {mirrorForm._pool}</h3>
                                                            </div>
                                                            <div className="p-4 space-y-4">
                                                                <div>
                                                                    <label className="text-sm text-gray-400 mb-1 block">Client</label>
                                                                    <input type="text" value={mirrorForm.client} onChange={e => setMirrorForm(f => ({...f, client: e.target.value}))}
                                                                        className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2 text-sm" placeholder="client.admin" />
                                                                </div>
                                                                <div>
                                                                    <label className="text-sm text-gray-400 mb-1 block">{t('cephMirrorSiteName') || 'Site Name'}</label>
                                                                    <input type="text" value={mirrorForm.site_name} onChange={e => setMirrorForm(f => ({...f, site_name: e.target.value}))}
                                                                        className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2 text-sm" placeholder="remote-site" />
                                                                </div>
                                                                <div>
                                                                    <label className="text-sm text-gray-400 mb-1 block">Monitor Hosts</label>
                                                                    <input type="text" value={mirrorForm.mon_host} onChange={e => setMirrorForm(f => ({...f, mon_host: e.target.value}))}
                                                                        className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2 text-sm" placeholder="10.0.0.1,10.0.0.2 (optional)" />
                                                                    <p className="text-xs text-gray-500 mt-1">Comma-separated list of monitor addresses</p>
                                                                </div>
                                                            </div>
                                                            <div className="p-4 border-t border-proxmox-border flex gap-3 justify-end">
                                                                <button onClick={() => setShowMirrorModal(null)} className="px-4 py-2 bg-proxmox-dark rounded-lg hover:bg-proxmox-hover transition-colors">{t('cancel')}</button>
                                                                <button onClick={async () => {
                                                                    if (!mirrorForm.site_name) return;
                                                                    try {
                                                                        const res = await authFetch(`${API_URL}/clusters/${clusterId}/ceph/mirror/pool/${mirrorForm._pool}/peer`, {
                                                                            method: 'POST', headers: {'Content-Type':'application/json'},
                                                                            body: JSON.stringify({ client: mirrorForm.client, site_name: mirrorForm.site_name, mon_host: mirrorForm.mon_host })
                                                                        });
                                                                        if (res?.ok) { setShowMirrorModal(null); fetchMirrorData(); }
                                                                    } catch(e) {}
                                                                }} className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600 transition-colors" disabled={!mirrorForm.site_name}>
                                                                    {t('add')}
                                                                </button>
                                                            </div>
                                                        </div>
                                                    </div>
                                                )}

                                                {/* Add Schedule Modal */}
                                                {showMirrorModal === 'schedule' && (
                                                    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowMirrorModal(null)}>
                                                        <div className="w-full max-w-md bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl" onClick={e => e.stopPropagation()}>
                                                            <div className="p-4 border-b border-proxmox-border">
                                                                <h3 className="font-semibold">{t('cephMirrorAddSchedule') || 'Add Schedule'}: {mirrorPoolDetail}</h3>
                                                            </div>
                                                            <div className="p-4 space-y-4">
                                                                <div>
                                                                    <label className="text-sm text-gray-400 mb-1 block">{t('cephMirrorInterval') || 'Interval'}</label>
                                                                    <select value={mirrorForm.interval} onChange={e => setMirrorForm(f => ({...f, interval: e.target.value}))}
                                                                        className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2 text-sm">
                                                                        <option value="5m">5 minutes</option>
                                                                        <option value="15m">15 minutes</option>
                                                                        <option value="1h">1 hour</option>
                                                                        <option value="4h">4 hours</option>
                                                                        <option value="1d">1 day</option>
                                                                    </select>
                                                                </div>
                                                            </div>
                                                            <div className="p-4 border-t border-proxmox-border flex gap-3 justify-end">
                                                                <button onClick={() => setShowMirrorModal(null)} className="px-4 py-2 bg-proxmox-dark rounded-lg hover:bg-proxmox-hover transition-colors">{t('cancel')}</button>
                                                                <button onClick={async () => {
                                                                    try {
                                                                        const res = await authFetch(`${API_URL}/clusters/${clusterId}/ceph/mirror/pool/${mirrorPoolDetail}/schedule`, {
                                                                            method: 'POST', headers: {'Content-Type':'application/json'},
                                                                            body: JSON.stringify({ interval: mirrorForm.interval })
                                                                        });
                                                                        if (res?.ok) { setShowMirrorModal(null); }
                                                                    } catch(e) {}
                                                                }} className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600 transition-colors">
                                                                    {t('add')}
                                                                </button>
                                                            </div>
                                                        </div>
                                                    </div>
                                                )}

                                                {/* Promote Image Modal */}
                                                {showMirrorModal === 'promote' && (
                                                    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowMirrorModal(null)}>
                                                        <div className="w-full max-w-md bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl" onClick={e => e.stopPropagation()}>
                                                            <div className="p-4 border-b border-proxmox-border">
                                                                <h3 className="font-semibold">{t('cephMirrorPromote') || 'Promote'}: {mirrorForm.image}</h3>
                                                            </div>
                                                            <div className="p-4 space-y-4">
                                                                <p className="text-sm text-yellow-400">Promoting makes this the primary copy. The remote will need to be demoted first (or use force).</p>
                                                                <label className="flex items-center gap-2 cursor-pointer">
                                                                    <input type="checkbox" checked={mirrorForm.force} onChange={e => setMirrorForm(f => ({...f, force: e.target.checked}))} className="rounded" />
                                                                    <span className="text-sm text-red-400">{t('cephMirrorForcePromote') || 'Force promote (may cause data loss!)'}</span>
                                                                </label>
                                                            </div>
                                                            <div className="p-4 border-t border-proxmox-border flex gap-3 justify-end">
                                                                <button onClick={() => setShowMirrorModal(null)} className="px-4 py-2 bg-proxmox-dark rounded-lg hover:bg-proxmox-hover transition-colors">{t('cancel')}</button>
                                                                <button onClick={async () => {
                                                                    try {
                                                                        const res = await authFetch(`${API_URL}/clusters/${clusterId}/ceph/mirror/pool/${mirrorPoolDetail}/image/${mirrorForm.image}/promote`, {
                                                                            method: 'POST', headers: {'Content-Type':'application/json'},
                                                                            body: JSON.stringify({ force: mirrorForm.force })
                                                                        });
                                                                        if (res?.ok) { setShowMirrorModal(null); fetchMirrorImages(mirrorPoolDetail); }
                                                                    } catch(e) {}
                                                                }} className={`px-4 py-2 rounded-lg text-white transition-colors ${mirrorForm.force ? 'bg-red-600 hover:bg-red-700' : 'bg-proxmox-orange hover:bg-orange-600'}`}>
                                                                    {t('cephMirrorPromote') || 'Promote'}
                                                                </button>
                                                            </div>
                                                        </div>
                                                    </div>
                                                )}
                                            </div>
                                        )}

                                        {/* Create Pool Modal */}
                                        {showCreatePool && (
                                            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowCreatePool(false)}>
                                                <div className="w-full max-w-md bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl overflow-hidden" onClick={e => e.stopPropagation()}>
                                                    <div className="p-4 border-b border-proxmox-border">
                                                        <h3 className="font-semibold">{t('cephCreatePool') || 'Create Pool'}</h3>
                                                    </div>
                                                    <div className="p-4 space-y-4">
                                                        <div>
                                                            <label className="text-sm text-gray-400 mb-1 block">{t('name')}</label>
                                                            <input type="text" value={newPool.name} onChange={e => setNewPool(p => ({...p, name: e.target.value}))} placeholder="e.g. mypool" className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2" />
                                                        </div>
                                                        <div className="grid grid-cols-3 gap-4">
                                                            <div>
                                                                <label className="text-sm text-gray-400 mb-1 block">Size</label>
                                                                <input type="number" min="1" max="7" value={newPool.size} onChange={e => setNewPool(p => ({...p, size: parseInt(e.target.value)}))} className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2" />
                                                            </div>
                                                            <div>
                                                                <label className="text-sm text-gray-400 mb-1 block">Min Size</label>
                                                                <input type="number" min="1" max="7" value={newPool.min_size} onChange={e => setNewPool(p => ({...p, min_size: parseInt(e.target.value)}))} className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2" />
                                                            </div>
                                                            <div>
                                                                <label className="text-sm text-gray-400 mb-1 block">PGs</label>
                                                                <select value={newPool.pg_num} onChange={e => setNewPool(p => ({...p, pg_num: parseInt(e.target.value)}))} className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2">
                                                                    {[8,16,32,64,128,256,512,1024].map(n => <option key={n} value={n}>{n}</option>)}
                                                                </select>
                                                            </div>
                                                        </div>
                                                        {cephNode && <div className="text-xs text-gray-500">Creating on node: {cephNode}</div>}
                                                    </div>
                                                    <div className="p-4 border-t border-proxmox-border flex gap-3 justify-end">
                                                        <button onClick={() => setShowCreatePool(false)} className="px-4 py-2 bg-proxmox-dark rounded-lg hover:bg-proxmox-hover transition-colors">{t('cancel')}</button>
                                                        <button
                                                            onClick={async () => {
                                                                if (!newPool.name || !cephNode) return;
                                                                try {
                                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${cephNode}/ceph/pool`, {
                                                                        method: 'POST',
                                                                        headers: { 'Content-Type': 'application/json' },
                                                                        body: JSON.stringify(newPool)
                                                                    });
                                                                    if (res?.ok) {
                                                                        addToast(`Pool "${newPool.name}" created`, 'success');
                                                                        setShowCreatePool(false);
                                                                        setNewPool({ name: '', size: 3, min_size: 2, pg_num: 128 });
                                                                        fetchCephData();
                                                                    } else {
                                                                        const err = await res.json().catch(() => ({}));
                                                                        addToast(err.error || `Failed to create pool (HTTP ${res?.status || '?'})`, 'error');
                                                                    }
                                                                    // MK May 2026 (#408 family): was silent on error.
                                                                } catch (e) {
                                                                    addToast(`Failed to create pool: ${e.message || e}`, 'error');
                                                                }
                                                            }}
                                                            className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600 transition-colors"
                                                        >
                                                            {t('create') || 'Create'}
                                                        </button>
                                                    </div>
                                                </div>
                                            </div>
                                        )}

                                        {/* Create Monitor Modal */}
                                        {showCreateMon && (
                                            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowCreateMon(false)}>
                                                <div className="w-full max-w-md bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl overflow-hidden" onClick={e => e.stopPropagation()}>
                                                    <div className="p-4 border-b border-proxmox-border">
                                                        <h3 className="font-semibold">{t('cephCreateMon') || 'Create Monitor'}</h3>
                                                    </div>
                                                    <div className="p-4 space-y-4">
                                                        <div>
                                                            <label className="text-sm text-gray-400 mb-1 block">{t('node')}</label>
                                                            <select value={cephNode} onChange={e => setCephNode(e.target.value)} className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2">
                                                                {(clusterNodes || []).filter(n => n.online !== 0).map(n => (
                                                                    <option key={n.name} value={n.name}>{n.name}</option>
                                                                ))}
                                                            </select>
                                                        </div>
                                                    </div>
                                                    <div className="p-4 border-t border-proxmox-border flex gap-3 justify-end">
                                                        <button onClick={() => setShowCreateMon(false)} className="px-4 py-2 bg-proxmox-dark rounded-lg hover:bg-proxmox-hover transition-colors">{t('cancel')}</button>
                                                        <button
                                                            onClick={async () => {
                                                                if (!cephNode) {
                                                                    addToast(t('selectNodeFirst') || 'Select a node first', 'error');
                                                                    return;
                                                                }
                                                                // MK May 2026 (#407): silent catch swallowed all errors — modal
                                                                // would stay open with no toast. Now: success-toast on 200,
                                                                // error-toast with status code + body on failure, network errors
                                                                // surfaced explicitly.
                                                                try {
                                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${cephNode}/ceph/mon/${cephNode}`, { method: 'POST' });
                                                                    if (res?.ok) {
                                                                        addToast(t('cephMonCreated') || `Monitor created on ${cephNode}`, 'success');
                                                                        setShowCreateMon(false);
                                                                        fetchCephData();
                                                                    } else {
                                                                        const err = await res.json().catch(() => ({}));
                                                                        addToast(err.error || `Failed to create monitor (HTTP ${res?.status || '?'})`, 'error');
                                                                    }
                                                                } catch (e) {
                                                                    addToast(`Failed to create monitor: ${e.message || e}`, 'error');
                                                                }
                                                            }}
                                                            className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600 transition-colors"
                                                        >
                                                            {t('create') || 'Create'}
                                                        </button>
                                                    </div>
                                                </div>
                                            </div>
                                        )}

                                        {/* NS 2026-07-17: Create OSD Modal (node + disk picker) */}
                                        {showCreateOsd && (
                                            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowCreateOsd(false)}>
                                                <div className="w-full max-w-md bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl overflow-hidden" onClick={e => e.stopPropagation()}>
                                                    <div className="p-4 border-b border-proxmox-border">
                                                        <h3 className="font-semibold">{t('cephCreateOsd') || 'Create OSD'}</h3>
                                                    </div>
                                                    <div className="p-4 space-y-4">
                                                        <div>
                                                            <label className="text-sm text-gray-400 mb-1 block">{t('node')}</label>
                                                            <select value={osdForm.node} onChange={e => { const n = e.target.value; setOsdForm(f => ({ ...f, node: n, dev: '' })); loadNodeDisks(n); }} className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2">
                                                                {(clusterNodes || []).filter(n => n.online !== 0).map(n => (<option key={n.name} value={n.name}>{n.name}</option>))}
                                                            </select>
                                                        </div>
                                                        <div>
                                                            <label className="text-sm text-gray-400 mb-1 block">{t('cephOsdDisk') || 'Disk'}</label>
                                                            {disksLoading ? (
                                                                <div className="text-sm text-gray-500 p-2">{t('loading') || 'Loading…'}</div>
                                                            ) : (
                                                                <select value={osdForm.dev} onChange={e => setOsdForm(f => ({ ...f, dev: e.target.value }))} className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2">
                                                                    <option value="">{t('cephSelectDisk') || 'Select a disk…'}</option>
                                                                    {(nodeDisks || []).map(d => {
                                                                        const gb = d.size ? `${(d.size / 1e9).toFixed(0)} GB` : '';
                                                                        const busy = d.used ? ` — in use: ${d.used}` : (d.osdid >= 0 ? ` — osd.${d.osdid}` : '');
                                                                        return <option key={d.devpath} value={d.devpath} disabled={!!d.used || d.osdid >= 0}>{d.devpath} {gb} {d.type || ''}{busy}</option>;
                                                                    })}
                                                                </select>
                                                            )}
                                                            <div className="text-xs text-gray-500 mt-1">{t('cephOsdDiskHint') || 'In-use disks are disabled. Creating an OSD erases the disk.'}</div>
                                                        </div>
                                                    </div>
                                                    <div className="p-4 border-t border-proxmox-border flex gap-3 justify-end">
                                                        <button onClick={() => setShowCreateOsd(false)} className="px-4 py-2 bg-proxmox-dark rounded-lg hover:bg-proxmox-hover transition-colors">{t('cancel')}</button>
                                                        <button
                                                            onClick={async () => {
                                                                if (!osdForm.node || !osdForm.dev) { addToast(t('cephSelectDisk') || 'Select a node and disk', 'error'); return; }
                                                                if (!confirm(`Create OSD on ${osdForm.node}:${osdForm.dev}? This ERASES the disk.`)) return;
                                                                try {
                                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${osdForm.node}/ceph/osd`, {
                                                                        method: 'POST', headers: { 'Content-Type': 'application/json' },
                                                                        body: JSON.stringify({ dev: osdForm.dev })
                                                                    });
                                                                    if (res?.ok) { addToast(t('cephOsdCreated') || `OSD created on ${osdForm.dev}`, 'success'); setShowCreateOsd(false); fetchCephData(); }
                                                                    else { const err = await res.json().catch(() => ({})); addToast(err.error || `Failed to create OSD (HTTP ${res?.status || '?'})`, 'error'); }
                                                                } catch (e) { addToast(`Failed to create OSD: ${e.message || e}`, 'error'); }
                                                            }}
                                                            className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600 transition-colors"
                                                        >{t('create') || 'Create'}</button>
                                                    </div>
                                                </div>
                                            </div>
                                        )}

                                        {/* NS 2026-07-17: Create Manager Modal */}
                                        {showCreateMgr && (
                                            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowCreateMgr(false)}>
                                                <div className="w-full max-w-md bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl overflow-hidden" onClick={e => e.stopPropagation()}>
                                                    <div className="p-4 border-b border-proxmox-border">
                                                        <h3 className="font-semibold">{t('cephCreateMgr') || 'Create Manager'}</h3>
                                                    </div>
                                                    <div className="p-4 space-y-4">
                                                        <div>
                                                            <label className="text-sm text-gray-400 mb-1 block">{t('node')}</label>
                                                            <select value={cephNode} onChange={e => setCephNode(e.target.value)} className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2">
                                                                {(clusterNodes || []).filter(n => n.online !== 0).map(n => (<option key={n.name} value={n.name}>{n.name}</option>))}
                                                            </select>
                                                        </div>
                                                    </div>
                                                    <div className="p-4 border-t border-proxmox-border flex gap-3 justify-end">
                                                        <button onClick={() => setShowCreateMgr(false)} className="px-4 py-2 bg-proxmox-dark rounded-lg hover:bg-proxmox-hover transition-colors">{t('cancel')}</button>
                                                        <button
                                                            onClick={async () => {
                                                                if (!cephNode) { addToast(t('selectNodeFirst') || 'Select a node first', 'error'); return; }
                                                                try {
                                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${cephNode}/ceph/mgr/${cephNode}`, { method: 'POST' });
                                                                    if (res?.ok) { addToast(t('cephMgrCreated') || `Manager created on ${cephNode}`, 'success'); setShowCreateMgr(false); fetchCephData(); }
                                                                    else { const err = await res.json().catch(() => ({})); addToast(err.error || `Failed to create manager (HTTP ${res?.status || '?'})`, 'error'); }
                                                                } catch (e) { addToast(`Failed to create manager: ${e.message || e}`, 'error'); }
                                                            }}
                                                            className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600 transition-colors"
                                                        >{t('create') || 'Create'}</button>
                                                    </div>
                                                </div>
                                            </div>
                                        )}

                                        {/* NS 2026-07-17: Create MDS Modal */}
                                        {showCreateMds && (
                                            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowCreateMds(false)}>
                                                <div className="w-full max-w-md bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl overflow-hidden" onClick={e => e.stopPropagation()}>
                                                    <div className="p-4 border-b border-proxmox-border">
                                                        <h3 className="font-semibold">{t('cephCreateMds') || 'Create MDS'}</h3>
                                                    </div>
                                                    <div className="p-4 space-y-4">
                                                        <div>
                                                            <label className="text-sm text-gray-400 mb-1 block">{t('node')}</label>
                                                            <select value={cephNode} onChange={e => setCephNode(e.target.value)} className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2">
                                                                {(clusterNodes || []).filter(n => n.online !== 0).map(n => (<option key={n.name} value={n.name}>{n.name}</option>))}
                                                            </select>
                                                            <div className="text-xs text-gray-500 mt-1">{t('cephCreateMdsHint') || 'A CephFS needs at least one running MDS.'}</div>
                                                        </div>
                                                    </div>
                                                    <div className="p-4 border-t border-proxmox-border flex gap-3 justify-end">
                                                        <button onClick={() => setShowCreateMds(false)} className="px-4 py-2 bg-proxmox-dark rounded-lg hover:bg-proxmox-hover transition-colors">{t('cancel')}</button>
                                                        <button
                                                            onClick={async () => {
                                                                if (!cephNode) { addToast(t('selectNodeFirst') || 'Select a node first', 'error'); return; }
                                                                try {
                                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${cephNode}/ceph/mds/${cephNode}`, { method: 'POST' });
                                                                    if (res?.ok) { addToast(t('cephMdsCreated') || `MDS created on ${cephNode}`, 'success'); setShowCreateMds(false); fetchCephData(); }
                                                                    else { const err = await res.json().catch(() => ({})); addToast(err.error || `Failed to create MDS (HTTP ${res?.status || '?'})`, 'error'); }
                                                                } catch (e) { addToast(`Failed to create MDS: ${e.message || e}`, 'error'); }
                                                            }}
                                                            className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600 transition-colors"
                                                        >{t('create') || 'Create'}</button>
                                                    </div>
                                                </div>
                                            </div>
                                        )}

                                        {/* NS 2026-07-17: Create CephFS Modal */}
                                        {showCreateFs && (
                                            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowCreateFs(false)}>
                                                <div className="w-full max-w-md bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl overflow-hidden" onClick={e => e.stopPropagation()}>
                                                    <div className="p-4 border-b border-proxmox-border">
                                                        <h3 className="font-semibold">{t('cephCreateFs') || 'Create CephFS'}</h3>
                                                    </div>
                                                    <div className="p-4 space-y-4">
                                                        <div>
                                                            <label className="text-sm text-gray-400 mb-1 block">{t('name')}</label>
                                                            <input type="text" value={newFs.name} onChange={e => setNewFs(f => ({ ...f, name: e.target.value }))} placeholder="e.g. cephfs" className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2" />
                                                        </div>
                                                        <div>
                                                            <label className="text-sm text-gray-400 mb-1 block">PGs</label>
                                                            <select value={newFs.pg_num} onChange={e => setNewFs(f => ({ ...f, pg_num: parseInt(e.target.value) }))} className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg p-2">
                                                                {[8, 16, 32, 64, 128, 256].map(n => <option key={n} value={n}>{n}</option>)}
                                                            </select>
                                                        </div>
                                                        <label className="flex items-center gap-2 text-sm text-gray-300">
                                                            <input type="checkbox" checked={newFs.add_storage} onChange={e => setNewFs(f => ({ ...f, add_storage: e.target.checked }))} />
                                                            {t('cephFsAddStorage') || 'Add as PVE storage'}
                                                        </label>
                                                        <div className="text-xs text-gray-500">{t('cephCreateFsHint') || 'Creates <name>_data + <name>_metadata pools. Requires a running MDS.'}</div>
                                                    </div>
                                                    <div className="p-4 border-t border-proxmox-border flex gap-3 justify-end">
                                                        <button onClick={() => setShowCreateFs(false)} className="px-4 py-2 bg-proxmox-dark rounded-lg hover:bg-proxmox-hover transition-colors">{t('cancel')}</button>
                                                        <button
                                                            onClick={async () => {
                                                                if (!newFs.name || !cephNode) { addToast(t('cephFsNameRequired') || 'Enter a name', 'error'); return; }
                                                                try {
                                                                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${cephNode}/ceph/fs`, {
                                                                        method: 'POST', headers: { 'Content-Type': 'application/json' },
                                                                        body: JSON.stringify({ name: newFs.name, 'add-storage': newFs.add_storage ? 1 : 0, pg_num: newFs.pg_num })
                                                                    });
                                                                    if (res?.ok) { addToast(t('cephFsCreated') || `CephFS "${newFs.name}" created`, 'success'); setShowCreateFs(false); fetchCephData(); }
                                                                    else { const err = await res.json().catch(() => ({})); addToast(err.error || `Failed to create CephFS (HTTP ${res?.status || '?'})`, 'error'); }
                                                                } catch (e) { addToast(`Failed to create CephFS: ${e.message || e}`, 'error'); }
                                                            }}
                                                            className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600 transition-colors"
                                                        >{t('create') || 'Create'}</button>
                                                    </div>
                                                </div>
                                            </div>
                                        )}
                                    </>
                                )}
                            </div>
                        )}

                        {/* LW Oct 2026 - directory, PCI and USB resource mappings */}
                        {activeSection === 'mappings' && (
                            <ResourceMappingsSection clusterId={clusterId} addToast={addToast} />
                        )}

                        {/* Metric Server Sub-Tab */}
                        {activeSection === 'metricserver' && (
                            <div className={isCorporate ? 'space-y-2' : 'space-y-4'}>
                                {isCorporate ? (
                                    <div style={{ background: 'var(--corp-header-bg)', border: '1px solid var(--corp-border)', borderRadius: 4 }}>
                                        <div className="flex justify-between items-center px-3 py-2" style={{ borderBottom: '1px solid var(--corp-border)' }}>
                                            <span className="text-xs font-semibold" style={{ color: 'var(--corp-text)' }}>Metric Servers</span>
                                            <button onClick={loadMetricServers} className="corp-action-btn" title="Refresh">
                                                <Icons.RefreshCw style={{ width: 14, height: 14 }} />
                                            </button>
                                        </div>
                                        {metricServers.length === 0 ? (
                                            <div className="p-4 text-center text-xs text-gray-500">No metric servers configured</div>
                                        ) : metricServers.map((s, idx) => (
                                            <div key={idx} className="px-3 py-2 flex items-center gap-3 text-xs" style={{ borderBottom: idx < metricServers.length - 1 ? '1px solid var(--corp-border)' : 'none' }}>
                                                <span className={`px-1.5 py-0.5 rounded text-xs font-medium ${s.type === 'influxdb' ? 'bg-blue-500/20 text-blue-400' : 'bg-green-500/20 text-green-400'}`}>{s.type}</span>
                                                <span className="font-medium" style={{ color: 'var(--corp-text)' }}>{s.id}</span>
                                                <span className="text-gray-400">{s.server}:{s.port}</span>
                                                <span className={`ml-auto px-1.5 py-0.5 rounded text-xs ${s.disable ? 'bg-red-500/20 text-red-400' : 'bg-green-500/20 text-green-400'}`}>{s.disable ? 'Disabled' : 'Enabled'}</span>
                                            </div>
                                        ))}
                                    </div>
                                ) : (
                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                        <div className="p-4 border-b border-proxmox-border flex justify-between items-center">
                                            <h3 className="font-semibold flex items-center gap-2">
                                                <Icons.BarChart className="w-5 h-5 text-proxmox-orange" />
                                                Metric Servers
                                            </h3>
                                            <button onClick={loadMetricServers} className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover border border-proxmox-border rounded-lg text-sm transition-colors">
                                                <Icons.RefreshCw className="w-4 h-4" /> Refresh
                                            </button>
                                        </div>
                                        {metricServers.length === 0 ? (
                                            <div className="p-8 text-center text-gray-500">No metric servers configured</div>
                                        ) : (
                                            <div className="overflow-x-auto">
                                                <table className="w-full">
                                                    <thead className="bg-proxmox-dark">
                                                        <tr>
                                                            <th className="text-left p-3 text-sm text-gray-400">Name</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">Type</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">Server</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">Port</th>
                                                            <th className="text-left p-3 text-sm text-gray-400">Status</th>
                                                        </tr>
                                                    </thead>
                                                    <tbody>
                                                        {metricServers.map((s, idx) => (
                                                            <tr key={idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                                <td className="p-3 font-medium">{s.id}</td>
                                                                <td className="p-3">
                                                                    <span className={`px-2 py-1 rounded-full text-xs font-medium ${s.type === 'influxdb' ? 'bg-blue-500/20 text-blue-400' : 'bg-green-500/20 text-green-400'}`}>
                                                                        {s.type === 'influxdb' ? 'InfluxDB' : 'Graphite'}
                                                                    </span>
                                                                </td>
                                                                <td className="p-3 text-gray-300 font-mono text-sm">{s.server}</td>
                                                                <td className="p-3 text-gray-300 font-mono text-sm">{s.port}</td>
                                                                <td className="p-3">
                                                                    <span className={`px-2 py-1 rounded-full text-xs font-medium ${s.disable ? 'bg-red-500/20 text-red-400' : 'bg-green-500/20 text-green-400'}`}>
                                                                        {s.disable ? 'Disabled' : 'Enabled'}
                                                                    </span>
                                                                </td>
                                                            </tr>
                                                        ))}
                                                    </tbody>
                                                </table>
                                            </div>
                                        )}
                                    </div>
                                )}
                            </div>
                        )}
                    </div>

                    {/* Node Join Wizard Modal */}
                    {showNodeJoinWizard && <NodeJoinWizard isOpen={showNodeJoinWizard} onClose={() => setShowNodeJoinWizard(false)} clusterId={clusterId} onSuccess={() => { fetchAllData(); }} addToast={addToast} />}
                    
                    {/* Remove Node Modal */}
                    {showRemoveNodeModal && nodeToRemove && <RemoveNodeConfirmModal isOpen={showRemoveNodeModal} onClose={() => { setShowRemoveNodeModal(false); setNodeToRemove(null); }} node={nodeToRemove} clusterId={clusterId} onSuccess={() => { fetchAllData(); }} addToast={addToast} />}
                </div>
            );
        }
