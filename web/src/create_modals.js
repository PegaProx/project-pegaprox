        // ═══════════════════════════════════════════════
        // PegaProx - Create Modals
        // CreateVM, AddCluster, UserProfile
        // ═══════════════════════════════════════════════
        // Create VM/CT Modal Component
        // LW: This handles both QEMU VMs and LXC containers
        // The wizard steps are a bit complex but users seem to like it
        // LW Dec 2026 - the presets start on x86-64-v2-AES like a new VM (host had no reason of its own)
        const VM_PRESETS = [
            { label: 'Ubuntu 24.04 LTS', icon: '🐧', config: { ostype: 'l26', cores: 2, sockets: 1, memory: 2048, disk_size: '32', cpu: 'x86-64-v2-AES', agent: true, bios: 'seabios', machine: 'i440fx', scsihw: 'virtio-scsi-single', net_model: 'virtio', disk_type: 'scsi', disk_discard: true, disk_iothread: true } },
            { label: 'Windows Server 2022', icon: '🖥️', config: { ostype: 'win11', cores: 4, sockets: 1, memory: 4096, disk_size: '64', cpu: 'x86-64-v2-AES', agent: true, bios: 'ovmf', machine: 'q35', scsihw: 'virtio-scsi-single', net_model: 'virtio', disk_type: 'scsi', disk_discard: true } },
            // tpm: the preset turns on a TPM state on the disk storage (Windows 11 setup refuses a VM without one)
            { label: 'Windows 11', icon: '💻', tpm: true, config: { ostype: 'win11', cores: 4, sockets: 1, memory: 8192, disk_size: '64', cpu: 'x86-64-v2-AES', agent: true, bios: 'ovmf', machine: 'q35', scsihw: 'virtio-scsi-single', net_model: 'virtio', disk_type: 'scsi', tpm_version: 'v2.0' } },
            { label: 'Minimal Linux', icon: '⚡', config: { ostype: 'l26', cores: 1, sockets: 1, memory: 512, disk_size: '8', cpu: 'x86-64-v2-AES', agent: false, bios: 'seabios', net_model: 'virtio', disk_type: 'virtio', disk_ssd: false } },
        ];

        // LW Dec 2026 (#542) - an Incus cluster makes its guests from images, in a wizard of its own
        // (IncusCreateGuest, at the end of this file); every other kind keeps the one below
        function CreateVmModal(props) {
            if (props.clusterType === 'incus') return <IncusCreateGuest {...props} />;
            return <PveCreateVmModal {...props} />;
        }

        function PveCreateVmModal({ vmType, clusterId, clusterType, nodes: initialNodes, onCreate, onClose }) {
            const { t } = useTranslation();
            const { getAuthHeaders, user, isAdmin, haReadOnly } = useAuth();
            const { isCorporate } = useLayout();
            const [activeStep, setActiveStep] = useState(0);
            // what the server answered a create it refused ({message, code}), shown in the wizard
            const [createError, setCreateError] = useState(null);
            // the reason of a PVE_ROOT_REQUIRED for keyctl/FUSE: the flags are greyed out after it
            const [rootRefused, setRootRefused] = useState(null);
            const [loading, setLoading] = useState(false);
            const [stepErrors, setStepErrors] = useState({});
            // the root password typed again (container), never sent
            const [pwConfirm, setPwConfirm] = useState('');
            const [storageList, setStorageList] = useState([]);
            // the list of the node in config.node has come back (it can come back empty)
            const [storageLoaded, setStorageLoaded] = useState(false);
            const [isoStorageCount, setIsoStorageCount] = useState(null);
            const [bridgeList, setBridgeList] = useState([]);
            const [isoList, setIsoList] = useState([]);
            const [templateList, setTemplateList] = useState([]);
            const [nextVmid, setNextVmid] = useState('');
            const [nodes, setNodes] = useState(initialNodes || []);
            const [xcpOsTypes, setXcpOsTypes] = useState([]);

            const isQemu = vmType === 'qemu';
            const isXcpng = clusterType === 'xcpng';
            
            // Local authFetch helper
            const authFetch = async (url, options = {}) => {
                try {
                    const response = await fetch(url, {
                        ...options,
                        credentials: 'include',
                        headers: {
                            ...options.headers,
                            ...getAuthHeaders()
                        }
                    });
                    return response;
                } catch (err) {
                    console.error('Auth fetch error:', err);
                    return null;
                }
            };
            
            // LW Nov 2026 - the cluster's own CPU models (its PVE version, its custom-* models), the
            // list the VM config dialog offers too; the built-in list below stays the fallback
            const [liveCpuTypes, setLiveCpuTypes] = useState(null);
            useEffect(() => {
                if (!isQemu || isXcpng) return;
                let gone = false;
                (async () => {
                    const r = await authFetch(`${API_URL}/clusters/${clusterId}/hardware-options`);
                    if (!r || !r.ok) return;
                    try {
                        const d = await r.json();
                        if (!gone && Array.isArray(d.cpu_types) && d.cpu_types.length) setLiveCpuTypes(d.cpu_types);
                    } catch (e) { /* keep the built-in list */ }
                })();
                return () => { gone = true; };
            }, [clusterId]);

            // LW Dec 2026 - the create puts a guest into HA only for who may configure HA: the server
            // asks ha.config for it, as the HA routes do, so the switch is offered to them only.
            // The group is picked from the cluster's groups (a typo or a group PVE 9 moved into rules
            // failed only in the server log); with rules, or no groups, there is no group to pick.
            const canHa = !isXcpng && !haReadOnly && (isAdmin || (Array.isArray(user?.permissions) && user.permissions.includes('ha.config')));
            const [haGroups, setHaGroups] = useState(null);   // {mode: 'groups'|'rules'|'none', names}
            useEffect(() => {
                if (!canHa || haGroups) return;
                let gone = false;
                (async () => {
                    let next = { mode: 'none', names: [] };
                    const r = await authFetch(`${API_URL}/clusters/${clusterId}/proxmox-ha/groups`);
                    if (r && r.ok) {
                        try {
                            const rows = await r.json();
                            if (Array.isArray(rows) && rows.some(g => g && g._pve_rule_id)) {
                                next = { mode: 'rules', names: [] };
                            } else if (Array.isArray(rows)) {
                                const names = rows.map(g => g && g.group).filter(Boolean);
                                if (names.length) next = { mode: 'groups', names };
                            }
                        } catch (e) { /* no group to pick */ }
                    }
                    if (!gone) setHaGroups(next);
                })();
                return () => { gone = true; };
            }, [clusterId, canHa]);

            // Fetch nodes if not provided
            useEffect(() => {
                const fetchNodes = async () => {
                    if(nodes.length === 0) {
                        try {
                            const response = await authFetch(`${API_URL}/clusters/${clusterId}/nodes`);
                            if(response && response.ok) {
                                const data = await response.json();
                                const nodeNames = data.map(n => n.node || n.name).filter(Boolean);
                                setNodes(nodeNames);
                                if(nodeNames.length > 0) {
                                    setConfig(prev => ({...prev, node: nodeNames[0]}));
                                }
                            }
                        } catch (e) {
                            console.error('fetching nodes:', e);
                        }
                    }
                };
                fetchNodes();
            }, [clusterId]);
            
            const [config, setConfig] = useState({
                // General
                node: nodes[0] || '',
                vmid: '',
                name: '',
                
                // OS (QEMU)
                ostype: 'l26',
                iso: '',
                virtio_iso: '', // VirtIO drivers ISO for Windows
                
                // Template (LXC)
                template: '',
                password: '',
                
                // Hardware. LW Dec 2026 - a container starts where PVE's wizard starts one: 512 MiB, 1 core
                // (it took the VM's 2048 MiB and 2 cores)
                cores: isQemu ? 2 : 1,
                sockets: 1,
                memory: isQemu ? 2048 : 512,
                memoryUnit: isQemu ? 'GB' : 'MB',  // LW: easier to work with GB by default
                
                // MK: Advanced CPU (QEMU)
                cpu_affinity: '',      // CPU affinity string e.g. "0-3" or "0,2,4"
                numa: false,           // Enable NUMA
                
                // MK: Advanced Memory (QEMU)
                min_memory: '',        // Minimum memory for ballooning (MB)
                min_memoryUnit: 'MB',  // MK: Unit for minimum memory
                ballooning: true,      // Ballooning device enabled
                shares: 1000,          // Memory shares (0-50000)
                
                // Disk
                storage: 'local-lvm',
                disk_size: isQemu ? '32' : '8',
                disk_type: 'scsi',  // scsi, virtio, ide, sata
                disk_format: '',    // raw, qcow2, vmdk ('' = what the storage gets preselected, see diskFormat)
                disk_cache: '',     // none, directsync, writethrough, writeback, unsafe
                disk_discard: true,
                disk_iothread: true,
                disk_ssd: false,
                additional_disks: [], // MK: Array of additional disks {storage, size, type, format}
                
                // Network
                net_bridge: 'vmbr0',
                net_model: 'virtio',
                net_firewall: true,
                net_tag: '',
                net_ip: '',
                net_gw: '',
                // MK: Advanced Network
                net_macaddr: '',       // Custom MAC address
                net_disconnect: false, // Disconnect network
                net_mtu: '',           // MTU (1-65520)
                net_rate: '',          // Rate limit in MB/s
                
                // Advanced (QEMU). LW Dec 2026 - x86-64-v2-AES as PVE's wizard starts a VM: host gives
                // the guest every flag of the node's CPU and so pins live migration to nodes with the same one
                cpu: 'x86-64-v2-AES',
                bios: 'seabios',
                machine: 'i440fx',
                // NS May 2026 — virtio-scsi-single is the modern PVE default
                // (one controller per disk → own IO thread, better perf)
                scsihw: 'virtio-scsi-single',
                vga: 'std',
                agent: true,
                efi_storage: '',     // Storage for EFI disk
                efi_pre_enroll: true, // Pre-enroll Microsoft keys
                efi_format: '',      // #678 - EFI disk format ('' = the storage's preselect)
                tpm_storage: '',     // Storage for TPM state
                tpm_version: 'v2.0', // TPM version
                tpm_format: '',      // #678 - TPM state format ('' = the storage's preselect)
                ha_enabled: false,   // MK: Enable Proxmox native HA
                ha_group: '',        // MK: HA group name
                
                // Advanced (LXC). Nesting on for an unprivileged container, as PVE's wizard has it
                // (systemd 257 in current templates wants it)
                unprivileged: true,
                nesting: true,
                keyctl: false,
                fuse: false,
                swap: 512,
                swapUnit: 'MB',  // NS: unit selector for swap
                ssh_public_keys: '',
                
                // Network (extended for LXC). IPv4 on DHCP, so a container clicked through gets a network;
                // IPv6 static with no address configures nothing: a DHCPv6 nobody answers held Debian
                // containers at boot
                net_ip_type: 'dhcp',      // dhcp, static, manual
                net_ip6_type: 'static',   // dhcp, static, slaac, manual
                net_ip6: '',
                net_gw6: '',
                net_disconnected: false,
                
                // DNS
                dns_domain: '',
                dns_servers: '',
                
                // Options
                onboot: false,
                start: false,

                // XCP-ng specific
                install_method: 'template',   // template, iso, pxe
                os_type: 'linux',             // OS type key for built-in template
                iso_uuid: '',                 // VDI UUID of ISO
                boot_order: 'dc',             // cdrom+disk for ISO, 'n' for PXE
            });

            useEffect(() => {
                // Set default node if available
                if(nodes.length > 0 && !config.node) {
                    setConfig(prev => ({...prev, node: nodes[0]}));
                }
            }, [nodes]);
            
            useEffect(() => {
                if(config.node) {
                    fetchStorageList();
                    fetchBridgeList();
                    if(isQemu) {
                        fetchIsoList();
                        if(!isXcpng) fetchIsoStorages();
                        if(isXcpng) fetchTemplateList();  // XCP-ng needs templates for 'from template' method
                    } else {
                        fetchTemplateList();
                    }
                    fetchNextVmid();
                    // NS: fetch XCP-ng OS types for from-scratch creation
                    if(isXcpng && isQemu) fetchXcpOsTypes();
                }
            }, [config.node]);

            // LW Dec 2026 - only the storages a new disk can go to, as PVE's own wizard asks for them
            // (storageContent images / rootdir): enabled, active, holding VM disks or container
            // volumes, each row with the formats it takes. The whole list offered dir storages
            // without 'images', PBS and iSCSI for a container, and its first row as the default.
            // An iSCSI LUN is picked, not made (select_existing), so it is left out too.
            // LW Dec 2026 - only the answer for the node picked last counts: one of a node left meanwhile
            // put its storages (and its fallback for every disk, EFI and TPM) on the new node's form
            const storageSeq = useRef(0);
            const fetchStorageList = async () => {
                const my = ++storageSeq.current;
                setStorageLoaded(false);
                try {
                    const content = isXcpng ? '' : `?content=${isQemu ? 'images' : 'rootdir'}`;
                    const response = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${config.node}/storage${content}`);
                    if (my !== storageSeq.current) return;
                    if(response && response.ok) {
                        const data = await response.json();
                        if (my !== storageSeq.current) return;
                        const list = Array.isArray(data) ? data.filter(s => s && !(s.select_existing && !isXcpng)) : [];
                        setStorageList(list);
                        const names = new Set(list.map(s => s.storage));
                        if(list.length > 0) {
                            const fallback = (list.find(s => s.storage === 'local-lvm') || list[0]).storage;
                            // a storage this node does not have is replaced, its format goes back to the preselect
                            setConfig(prev => {
                                const main = names.has(prev.storage) ? prev.storage : fallback;
                                const keep = (name) => !name || names.has(name);
                                return {
                                    ...prev,
                                    storage: main,
                                    disk_format: main === prev.storage ? prev.disk_format : '',
                                    efi_storage: keep(prev.efi_storage) ? prev.efi_storage : main,
                                    efi_format: keep(prev.efi_storage) ? prev.efi_format : '',
                                    tpm_storage: keep(prev.tpm_storage) ? prev.tpm_storage : main,
                                    tpm_format: keep(prev.tpm_storage) ? prev.tpm_format : '',
                                    additional_disks: prev.additional_disks.map(d => keep(d.storage) ? d : {...d, storage: main, format: ''}),
                                };
                            });
                        }
                    } else {
                        setStorageList([]);
                    }
                } catch (e) { console.error(e); }
                if (my === storageSeq.current) setStorageLoaded(true);
            };

            // the "no ISO storage" hint asks for its own list, the one above holds disk storages only
            const fetchIsoStorages = async () => {
                setIsoStorageCount(null);
                try {
                    const response = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${config.node}/storage?content=iso`);
                    if(response && response.ok) {
                        const data = await response.json();
                        setIsoStorageCount(Array.isArray(data) ? data.length : null);
                    }
                } catch (e) { console.error(e); }
            };

            const fetchBridgeList = async () => {
                try {
                    const response = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${config.node}/networks`);
                    if(response && response.ok) {
                        const data = await response.json();
                        setBridgeList(data);
                        // Set default bridge (prefer vmbr0, then any local bridge, then SDN vnet, then first available)
                        if(data.length > 0 && !data.find(b => b.iface === config.net_bridge)) {
                            const defaultBridge = data.find(b => b.iface === 'vmbr0') || 
                                                  data.find(b => b.type === 'bridge' || b.type === 'OVSBridge') || 
                                                  data.find(b => b.source === 'sdn') ||
                                                  data[0];
                            if(defaultBridge) setConfig(prev => ({...prev, net_bridge: defaultBridge.iface}));
                        }
                    }
                } catch (e) { console.error(e); }
            };

            const fetchIsoList = async () => {
                try {
                    const response = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${config.node}/isos`);
                    if(response && response.ok) {
                        const data = await response.json();
                        setIsoList(data);
                        console.log('Loaded ISOs:', data);
                    }
                } catch (e) { console.error('loading ISOs:', e); }
            };

            const fetchTemplateList = async () => {
                try {
                    const response = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${config.node}/templates`);
                    if(response && response.ok) setTemplateList(await response.json());
                } catch (e) { console.error(e); }
            };

            const fetchNextVmid = async () => {
                try {
                    const response = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${config.node}/nextid`);
                    if(response && response.ok) {
                        const data = await response.json();
                        setNextVmid(data.vmid);
                        if(!config.vmid) setConfig(prev => ({...prev, vmid: data.vmid}));
                    }
                } catch (e) { console.error(e); }
            };

            const fetchXcpOsTypes = async () => {
                try {
                    const resp = await authFetch(`${API_URL}/clusters/${clusterId}/xcp/os-types`);
                    if(resp && resp.ok) {
                        const data = await resp.json();
                        setXcpOsTypes(data);
                    }
                } catch(e) { /* ignore */ }
            };

            // LW Dec 2026 - a refused create says why inside the wizard, next to the step it is about,
            // not only in a toast. keyctl and FUSE are root@pam's on PVE: when the cluster cannot
            // log in as root@pam the server says so (PVE_ROOT_REQUIRED) and the two are greyed out
            useEffect(() => { setCreateError(null); }, [activeStep]);
            const createErrorRef = useRef(null);
            useEffect(() => {
                if (createError && createErrorRef.current && createErrorRef.current.scrollIntoView) createErrorRef.current.scrollIntoView({ block: 'nearest' });
            }, [createError]);
            const handleCreate = async () => {
                setLoading(true);
                setCreateError(null);
                const res = await onCreate(vmType, config.node, createPayload());
                setLoading(false);
                if (!res || res.ok !== false) return;
                // the flags say in the UI's language what to do about a root refusal, next to them
                if (res.code === 'PVE_ROOT_REQUIRED' && !isQemu) setRootRefused(res.reason || 'not_root');
                setCreateError({ message: res.error || t('creationFailed'), code: res.code || '' });
            };

            // LW Dec 2026 - the VirtIO driver ISO of the node, the first ISO with virtio in its name
            const virtioIso = () => (isoList.find(iso => (iso.volid || '').toLowerCase().includes('virtio')) || {}).volid || '';
            // A Windows preset put the disk on SCSI and the NIC on VirtIO with no driver CD, so setup
            // found no disk; and Windows 11 got its TPM version without a TPM storage, so no TPM at all
            // and setup refused the VM. Now a Windows preset takes the node's driver ISO, and without
            // one it falls back to SATA and an Intel E1000 that Windows drives itself (PVE's own
            // Windows defaults are IDE and E1000). Windows 11 gets its TPM on the disk storage.
            const applyPreset = (p) => setConfig(prev => {
                const next = { ...prev, ...p.config };
                if (String(next.ostype || '').startsWith('win')) {
                    const drivers = prev.virtio_iso || virtioIso();
                    if (drivers) next.virtio_iso = drivers;
                    else Object.assign(next, { disk_type: 'sata', net_model: 'e1000' });
                } else {
                    next.virtio_iso = '';
                }
                next.tpm_storage = p.tpm ? (prev.tpm_storage || prev.storage) : prev.tpm_storage;
                return next;
            });

            // a container needs a root password or an SSH key, the server refuses it otherwise
            const ctNeedsCredential = !isQemu && !config.password && !(config.ssh_public_keys || '').trim();
            // a password PVE refuses (shorter than 5) or one typed differently the second time
            const ctPasswordProblem = () => {
                if (isQemu || !config.password) return null;
                if (config.password.length < 5) return { key: 'password', text: t('ctPasswordTooShort') };
                if (pwConfirm !== config.password) return { key: 'password_confirm', text: t('passwordsDoNotMatch') };
                return null;
            };
            // LW Dec 2026 - why Create is greyed out, shown next to it and as its title. Modern opens any
            // step from its tabs, so a step's own check on Next is not enough; Create said nothing
            // when the template was missing
            const createWhy = isQemu ? '' : (!config.template ? t('ctTemplateRequired')
                : ctNeedsCredential ? t('ctCredentialRequired')
                : ((ctPasswordProblem() || {}).text || ''));

            // LW: XCP-ng VMs skip the advanced step (no BIOS/Machine/SCSI/EFI/TPM)
            const steps = isXcpng && isQemu
                ? [t('general'), t('installMethod') || 'Install', t('hardware'), t('disk'), t('network'), t('options') || 'Options']
                : isQemu
                    ? [t('general'), t('os'), t('hardware'), t('disk'), t('network'), t('advanced')]
                    : [t('general'), t('template'), t('resources'), t('disk'), t('network'), t('options')];

            // MK Apr 2026 (#358) — match PVE 9.1's full ostype list + labels
            // (we were missing w2k/w2k3/w2k8/wvista/solaris and the labels
            // didn't line up with what PVE shows in its own UI).
            const osTypes = [
                { value: 'l26', label: 'Linux 2.6 - 6.x Kernel' },
                { value: 'l24', label: 'Linux 2.4 Kernel' },
                { value: 'win11', label: 'Microsoft Windows 11/2022/2025' },
                { value: 'win10', label: 'Microsoft Windows 10/2016/2019' },
                { value: 'win8', label: 'Microsoft Windows 8.x/2012/2012r2' },
                { value: 'win7', label: 'Microsoft Windows 7/2008r2' },
                { value: 'wvista', label: 'Microsoft Windows Vista' },
                { value: 'w2k8', label: 'Microsoft Windows 2008' },
                { value: 'w2k3', label: 'Microsoft Windows 2003' },
                { value: 'w2k', label: 'Microsoft Windows 2000' },
                { value: 'wxp', label: 'Microsoft Windows XP' },
                { value: 'solaris', label: 'Solaris Kernel' },
                { value: 'other', label: 'Other OS types' },
            ];

            // MK 2026-05-30 — host first, max second, then alphabetical (case-insensitive).
            // Matches the backend get_cpu_types() ordering; VM Config dropdown already gets
            // a sorted list from /api/hardware-options so the two surfaces look identical now.
            const cpuTypes = liveCpuTypes || (() => {
                // qemu-server's own x86_64 list (CPUConfig.pm) with host and the x86-64-v* levels
                const all = [
                    'host', 'max',
                    'kvm64', 'kvm32', 'qemu64', 'qemu32',
                    'x86-64-v2', 'x86-64-v2-AES', 'x86-64-v3', 'x86-64-v4',
                    '486', 'pentium', 'pentium2', 'pentium3', 'coreduo', 'core2duo', 'Conroe', 'Penryn',
                    'Nehalem', 'Nehalem-IBRS', 'Westmere', 'Westmere-IBRS',
                    'SandyBridge', 'SandyBridge-IBRS', 'IvyBridge', 'IvyBridge-IBRS',
                    'Haswell', 'Haswell-IBRS', 'Haswell-noTSX', 'Haswell-noTSX-IBRS',
                    'Broadwell', 'Broadwell-IBRS', 'Broadwell-noTSX', 'Broadwell-noTSX-IBRS',
                    'Skylake-Client', 'Skylake-Client-IBRS', 'Skylake-Client-noTSX-IBRS', 'Skylake-Client-v4',
                    'Skylake-Server', 'Skylake-Server-IBRS', 'Skylake-Server-noTSX-IBRS', 'Skylake-Server-v4',
                    'Skylake-Server-v5',
                    'Cascadelake-Server', 'Cascadelake-Server-v2', 'Cascadelake-Server-noTSX',
                    'Cascadelake-Server-v4', 'Cascadelake-Server-v5',
                    'Cooperlake', 'Cooperlake-v2', 'KnightsMill',
                    'Icelake-Client', 'Icelake-Client-noTSX', 'Icelake-Server', 'Icelake-Server-noTSX',
                    'Icelake-Server-v3', 'Icelake-Server-v4', 'Icelake-Server-v5', 'Icelake-Server-v6',
                    'Icelake-Server-v7',
                    'SapphireRapids', 'SapphireRapids-v2', 'SapphireRapids-v3', 'SapphireRapids-v4',
                    'GraniteRapids', 'GraniteRapids-v2', 'GraniteRapids-v3',
                    'SierraForest', 'SierraForest-v2', 'SierraForest-v3', 'ClearwaterForest',
                    'athlon', 'phenom', 'Opteron_G1', 'Opteron_G2', 'Opteron_G3', 'Opteron_G4', 'Opteron_G5',
                    'EPYC', 'EPYC-IBPB', 'EPYC-v3', 'EPYC-v4', 'EPYC-v5',
                    'EPYC-Rome', 'EPYC-Rome-v2', 'EPYC-Rome-v3', 'EPYC-Rome-v4', 'EPYC-Rome-v5',
                    'EPYC-Milan', 'EPYC-Milan-v2', 'EPYC-Milan-v3',
                    'EPYC-Genoa', 'EPYC-Genoa-v2', 'EPYC-Turin',
                ];
                const head = [];
                const rest = [];
                for (const t of all) {
                    if (t === 'host' || t === 'max') head.push(t);
                    else rest.push(t);
                }
                rest.sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()));
                return ['host', 'max', ...rest];
            })();

            const vgaTypes = [
                { value: 'std', label: 'Standard VGA' },
                { value: 'vmware', label: 'VMware compatible' },
                { value: 'qxl', label: 'SPICE (QXL)' },
                { value: 'qxl2', label: 'SPICE (QXL) 2 heads' },
                { value: 'qxl3', label: 'SPICE (QXL) 3 heads' },
                { value: 'qxl4', label: 'SPICE (QXL) 4 heads' },
                { value: 'virtio', label: 'VirtIO-GPU' },
                { value: 'virtio-gl', label: 'VirtIO-GPU (virgl)' },
                { value: 'cirrus', label: 'Cirrus Logic' },
                { value: 'serial0', label: 'Serial 0' },
                { value: 'serial1', label: 'Serial 1' },
                { value: 'serial2', label: 'Serial 2' },
                { value: 'serial3', label: 'Serial 3' },
                { value: 'none', label: 'None (headless)' },
            ];

            // machine types — curated short list, newest on top. NS Jun 2026: bumped to QEMU 11.
            // full historical list lives in backend get_machine_types(); an unknown current value
            // gets injected into the select below so migrated VMs on e.g. pc-q35-5.1 still show
            const machineOpts = [
                { group: 'i440fx', value: 'i440fx', label: 'i440fx (Latest)' },
                { group: 'i440fx', value: 'pc-i440fx-11.0+pve1', label: 'i440fx 11.0+pve1' },
                { group: 'i440fx', value: 'pc-i440fx-10.1', label: 'i440fx 10.1' },
                { group: 'i440fx', value: 'pc-i440fx-9.2+pve1', label: 'i440fx 9.2+pve1' },
                { group: 'i440fx', value: 'pc-i440fx-8.2', label: 'i440fx 8.2' },
                { group: 'i440fx', value: 'pc-i440fx-7.2', label: 'i440fx 7.2' },
                { group: 'q35', value: 'q35', label: 'q35 (Latest)' },
                { group: 'q35', value: 'pc-q35-11.0+pve1', label: 'q35 11.0+pve1' },
                { group: 'q35', value: 'pc-q35-10.1', label: 'q35 10.1' },
                { group: 'q35', value: 'pc-q35-9.2+pve1', label: 'q35 9.2+pve1' },
                { group: 'q35', value: 'pc-q35-8.2', label: 'q35 8.2' },
                { group: 'q35', value: 'pc-q35-7.2', label: 'q35 7.2' },
            ];

            const scsiControllers = [
                { value: 'virtio-scsi-pci', label: 'VirtIO SCSI' },
                { value: 'virtio-scsi-single', label: 'VirtIO SCSI Single' },
                { value: 'lsi', label: 'LSI 53C895A' },
                { value: 'lsi53c810', label: 'LSI 53C810' },
                { value: 'megasas', label: 'MegaRAID SAS' },
                { value: 'pvscsi', label: 'VMware PVSCSI' },
            ];

            // validate current step before advancing
            // LW Dec 2026 - the NIC values the server refuses (it checks them against PVE's formats before
            // it builds net0), held at the network step instead of a 400 after the last one
            const isIPv4 = (a) => /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(a);
            const isIPv6 = (a) => {
                if (!a.includes(':') || /[^0-9a-fA-F:.]/.test(a)) return false;
                try { new URL(`http://[${a}]/`); return true; } catch (e) { return false; }
            };
            const cidrOk = (v, version) => {
                const m = String(v).trim().match(/^([^/]+)\/(\d{1,3})$/);
                if (!m) return false;
                return version === 4 ? isIPv4(m[1]) && Number(m[2]) <= 32 : isIPv6(m[1]) && Number(m[2]) <= 128;
            };
            const unsetNum = (v) => v === undefined || v === null || ['', '0'].includes(String(v).trim());
            const wholeIn = (v, lo, hi) => /^\d+$/.test(String(v).trim()) && Number(v) >= lo && Number(v) <= hi;
            const networkProblems = () => {
                const errs = {};
                if (!unsetNum(config.net_tag) && !wholeIn(config.net_tag, 1, 4094)) errs.net_tag = t('vlanTagInvalid');
                // a unicast MAC, as PVE's mac-addr format wants it; the all-zero one fits it and PVE takes it,
                // but QEMU reads it as unset and gives the NIC an address of its own
                const mac = (config.net_macaddr || '').trim();
                if (mac && (!/^[0-9a-f][02468ace](:[0-9a-f]{2}){5}$/i.test(mac) || mac === '00:00:00:00:00:00')) {
                    errs.net_macaddr = t('macAddressInvalid');
                }
                const [mtuLo, mtuHi] = isQemu ? [1, 65520] : [64, 65535];
                if (!unsetNum(config.net_mtu) && !wholeIn(config.net_mtu, mtuLo, mtuHi)) {
                    errs.net_mtu = t('mtuInvalid').replace('{min}', mtuLo).replace('{max}', mtuHi);
                }
                if (!unsetNum(config.net_rate) && !/^\d+(\.\d+)?$/.test(String(config.net_rate).trim())) errs.net_rate = t('rateInvalid');
                if (!isQemu && config.net_ip_type === 'static') {
                    if ((config.net_ip || '').trim() && !cidrOk(config.net_ip, 4)) errs.net_ip = t('ipv4CidrInvalid');
                    if ((config.net_gw || '').trim() && !isIPv4(config.net_gw.trim())) errs.net_gw = t('ipv4GwInvalid');
                }
                if (!isQemu && config.net_ip6_type === 'static') {
                    if ((config.net_ip6 || '').trim() && !cidrOk(config.net_ip6, 6)) errs.net_ip6 = t('ipv6CidrInvalid');
                    if ((config.net_gw6 || '').trim() && !isIPv6(config.net_gw6.trim())) errs.net_gw6 = t('ipv6GwInvalid');
                }
                return errs;
            };
            // LW Dec 2026 - a size as the server takes it for a new volume (GiB, 0.001 or more, up to three
            // decimals, as PVE's dialog). An emptied field or 1e3 was sent as it was and refused at the end
            const goodSize = (v) => /^\d+(\.\d{1,3})?$/.test(String(v ?? '').trim()) && Number(v) >= 0.001;
            const validateStep = (step) => {
                const errs = {};
                if (step === 0) {
                    if (!config.name || !config.name.trim()) errs.name = t('required') || 'Required';
                }
                if (step === 1 && !isQemu) {
                    // the template is the container's, asked here and not first at Create
                    if (!config.template) errs.template = t('ctTemplateRequired');
                    const pw = ctPasswordProblem();
                    if (pw) errs[pw.key] = pw.text;
                }
                if (step === 2 && isQemu && !isXcpng) {
                    // PVE refuses a minimum above the memory; ballooning off sends none
                    if (config.ballooning && config.min_memory !== '' && Number(config.min_memory) > Number(config.memory)) {
                        errs.min_memory = t('minMemoryAboveMemory');
                    }
                }
                if (step === 3 && !isXcpng) {
                    // a storage the node's list offers for this disk, not the 'local-lvm' it started with
                    if (!config.storage || !storageList.some(s => s.storage === config.storage)) errs.storage = t('required') || 'Required';
                    if (!goodSize(config.disk_size)) errs.disk_size = t('diskSizeInvalid');
                    config.additional_disks.forEach((d, i) => {
                        if (!goodSize(d.size)) errs[`disk${i}_size`] = t('diskSizeInvalid');
                        if (isQemu) return;
                        // a path inside the container as pve-container takes it, and its idmap pattern
                        const path = d.path || '';
                        if (!path.startsWith('/') || path.includes(',') || /\/\.\.?(\/|$)/.test(path)) errs[`mp${i}_path`] = t('mountPointPathInvalid');
                        if (d.idmap && !/^(passthrough|[ug]:\d+:\d+:[1-9]\d*(;[ug]:\d+:\d+:[1-9]\d*)*)$/.test(d.idmap)) errs[`mp${i}_idmap`] = t('mountPointIdmapInvalid');
                    });
                }
                if (step === 4 && !isXcpng) Object.assign(errs, networkProblems());
                setStepErrors(errs);
                return Object.keys(errs).length === 0;
            };
            const errLine = (key) => stepErrors[key] ? <p className="text-xs text-red-400 mt-1" data-step-error={key}>{stepErrors[key]}</p> : null;
            const errBorder = (key) => stepErrors[key] ? 'border-red-500' : 'border-proxmox-border';

            // LW Dec 2026 - the formats of a storage come from the storage itself (formats.supported
            // of the node's list), as PVE's DiskStorageSelector reads them, no longer from a table by
            // type: that one offered QCOW2 on LVM-thin, where PVE refuses it at the end of the
            // create, and VMDK on every dir. subvol is the container one. The preselect is PVE's
            // too: qcow2 where the storage takes it (snapshots on dir/NFS/CIFS), else raw.
            // null: the row says nothing about formats (XCP-ng), the storage decides.
            const FORMAT_ORDER = ['raw', 'qcow2', 'vmdk'];
            const FORMAT_LABELS = { raw: 'Raw', qcow2: 'QCOW2', vmdk: 'VMDK' };
            const storageFormatInfo = (storageName) => {
                const row = storageList.find(s => s.storage === storageName);
                const fm = row && row.formats;
                if (!fm || !Array.isArray(fm.supported)) return null;
                const rank = (f) => FORMAT_ORDER.includes(f) ? FORMAT_ORDER.indexOf(f) : FORMAT_ORDER.length;
                const list = fm.supported.filter(f => f !== 'subvol').sort((a, b) => rank(a) - rank(b));
                if (!list.length) return null;
                const pick = list.includes('qcow2') ? 'qcow2' : list.includes('raw') ? 'raw'
                    : (list.includes(fm.default) ? fm.default : list[0]);
                return { list, pick };
            };
            // what goes out for a disk: the format picked if the storage takes it, else its preselect
            const diskFormat = (storageName, chosen) => {
                const info = storageFormatInfo(storageName);
                if (!info) return '';
                return info.list.includes(chosen) ? chosen : info.pick;
            };
            const renderFormatSelect = (storageName, chosen, onPick, className) => {
                const info = storageFormatInfo(storageName);
                if (!info) {
                    return (
                        <select value="" disabled className={className} data-disk-format="">
                            <option value="">{t('storageDefault') || 'Storage Default'}</option>
                        </select>
                    );
                }
                return (
                    <select value={diskFormat(storageName, chosen)} onChange={e => onPick(e.target.value)}
                        disabled={info.list.length <= 1} className={className} data-disk-format={storageName}>
                        {info.list.map(f => <option key={f} value={f}>{FORMAT_LABELS[f] || f}</option>)}
                    </select>
                );
            };

            // the body of the create: what the selects show, not what is left of an earlier storage
            const createPayload = () => {
                const body = { ...config };
                delete body._isoFilter;
                if (!canHa) body.ha_enabled = false;
                if (!body.ha_enabled || haGroups?.mode !== 'groups' || !haGroups.names.includes(body.ha_group)) body.ha_group = '';
                if (!isQemu && rootRefused) {
                    body.keyctl = false;
                    body.fuse = false;
                }
                if (!isQemu) {
                    // what the greyed out boxes show: no nesting or keyctl on a privileged container
                    body.nesting = !!(config.unprivileged && config.nesting);
                    body.keyctl = !!(config.unprivileged && config.keyctl) && !rootRefused;
                    return body;
                }
                if (isXcpng) return body;
                body.disk_format = diskFormat(config.storage, config.disk_format);
                body.efi_format = config.bios === 'ovmf' ? diskFormat(config.efi_storage || config.storage, config.efi_format) : '';
                body.tpm_format = config.tpm_storage ? diskFormat(config.tpm_storage, config.tpm_format) : '';
                body.additional_disks = config.additional_disks.map(d => ({
                    ...d, format: diskFormat(d.storage || config.storage, d.format),
                }));
                return body;
            };

            // what the server answered a refused create, under the step that holds the Create button
            const renderCreateError = () => createError && (
                <div role="alert" ref={createErrorRef} data-create-error={createError.code || ''}
                    className="mt-4 p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-sm text-red-300 flex items-start gap-2">
                    <Icons.AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span><span className="font-medium">{t('creationFailed')}:</span> {createError.message}</span>
                </div>
            );

            const renderHaSection = () => canHa && (
                <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-lg space-y-3" data-create-ha="">
                    <div className="flex items-center justify-between">
                        <h4 className="text-sm font-medium text-red-400">{t('highAvailability') || 'High Availability'}</h4>
                        <label className="flex items-center gap-2 text-sm text-gray-300">
                            <input type="checkbox" checked={config.ha_enabled} onChange={e => setConfig({...config, ha_enabled: e.target.checked, ha_group: ''})} className="rounded" />
                            {t('enableHa') || 'Add to Proxmox Native HA'}
                        </label>
                    </div>
                    {config.ha_enabled && haGroups?.mode === 'groups' && (
                        <div>
                            <label className="block text-sm text-gray-400 mb-1">{t('haGroup') || 'HA Group'}</label>
                            <select value={config.ha_group} onChange={e => setConfig({...config, ha_group: e.target.value})} data-create-ha-group=""
                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                <option value="">{t('noHaGroup')}</option>
                                {haGroups.names.map(g => <option key={g} value={g}>{g}</option>)}
                            </select>
                        </div>
                    )}
                    {config.ha_enabled && haGroups?.mode === 'rules' && (
                        <p className="text-xs text-gray-400" data-create-ha-rules="">{t('haGroupsAreRules')}</p>
                    )}
                </div>
            );

            const renderStepContent = () => {
                // the server filtered the list by content for Proxmox VE; an XCP-ng SR list keeps its own filter
                const diskStorages = !isXcpng ? storageList : storageList.filter(s => {
                    const content = s.content || '';
                    return content.includes('images') || content.includes('rootdir') || s.type === 'lvmthin' || s.type === 'lvm' || s.type === 'zfspool' || s.type === 'rbd' || s.type === 'dir';
                });
                const storageMissing = storageLoaded && storageList.length === 0 && !isXcpng;
                const storageErr = stepErrors.storage && (
                    <p className="text-xs text-red-400 mt-1" data-step-error="storage">{storageMissing ? (t(isQemu ? 'createNoDiskStorage' : 'createNoCtStorage') || '').replace('{node}', config.node) : stepErrors.storage}</p>
                );

                if(isQemu) {
                    switch(activeStep) {
                        case 0: // General
                            return (
                                <div className="space-y-4">
                                    <div className="grid grid-cols-2 gap-4">
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('node')}</label>
                                            <select value={config.node} onChange={e => setConfig({...config, node: e.target.value})}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                {nodes.map(n => <option key={n} value={n}>{n}</option>)}
                                            </select>
                                        </div>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">VM ID</label>
                                            <input type="number" value={config.vmid} onChange={e => setConfig({...config, vmid: e.target.value})}
                                                placeholder={nextVmid ? `${t('next')}: ${nextVmid}` : ''}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white" />
                                        </div>
                                    </div>
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-1">{t('name')}</label>
                                        <input type="text" value={config.name} onChange={e => { setConfig({...config, name: e.target.value}); if (stepErrors.name) setStepErrors({}); }}
                                            placeholder="my-virtual-machine"
                                            className={`w-full px-3 py-2 bg-proxmox-dark border rounded-lg text-white ${stepErrors.name ? 'border-red-500' : 'border-proxmox-border'}`} />
                                        {stepErrors.name && <p className="text-xs text-red-400 mt-1">{stepErrors.name}</p>}
                                    </div>
                                    {isQemu && (
                                        <div className="pt-3 border-t border-proxmox-border">
                                            <label className="block text-xs text-gray-500 mb-2">{t('quickTemplate') || 'Quick Template'}</label>
                                            <div className="grid grid-cols-2 gap-2">
                                                {VM_PRESETS.map(p => (
                                                    <button key={p.label} type="button"
                                                        onClick={() => applyPreset(p)}
                                                        className="text-left p-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-xs hover:border-proxmox-orange/50 transition-colors flex items-center gap-2">
                                                        <span>{p.icon}</span>
                                                        <span className="text-gray-300">{p.label}</span>
                                                    </button>
                                                ))}
                                            </div>
                                        </div>
                                    )}
                                </div>
                            );
                        case 1: // OS / Install Method
                            if(isXcpng) {
                                // XCP-ng: install method selection + OS type + ISO
                                return (
                                    <div className="space-y-4">
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('installMethod') || 'Install Method'}</label>
                                            <div className="flex gap-3">
                                                {['template', 'iso', 'pxe'].map(m => (
                                                    <label key={m} className={`flex-1 flex items-center gap-2 p-3 rounded-lg border cursor-pointer transition-colors ${config.install_method === m ? 'border-orange-500 bg-orange-500/10 text-white' : 'border-proxmox-border bg-proxmox-dark text-gray-400 hover:border-gray-500'}`}>
                                                        <input type="radio" name="install_method" value={m} checked={config.install_method === m}
                                                            onChange={e => setConfig({...config, install_method: e.target.value})}
                                                            className="hidden" />
                                                        <span className="text-sm font-medium">
                                                            {m === 'template' ? (t('fromTemplate') || 'From Template') :
                                                             m === 'iso' ? (t('fromIso') || 'From ISO') :
                                                             'PXE Boot'}
                                                        </span>
                                                    </label>
                                                ))}
                                            </div>
                                        </div>

                                        {config.install_method === 'template' && (
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">{t('template')}</label>
                                                <select value={config.template} onChange={e => setConfig({...config, template: e.target.value})}
                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                    <option value="">{t('selectTemplate') || 'Select template...'}</option>
                                                    {templateList.map(tpl => <option key={tpl.uuid} value={tpl.uuid}>{tpl.name}</option>)}
                                                </select>
                                            </div>
                                        )}

                                        {(config.install_method === 'iso' || config.install_method === 'pxe') && (
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">{t('osType') || 'OS Type'}</label>
                                                <select value={config.os_type} onChange={e => setConfig({...config, os_type: e.target.value})}
                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                    {xcpOsTypes.map(os => <option key={os.key} value={os.key}>{os.label}</option>)}
                                                    {xcpOsTypes.length === 0 && (
                                                        <>
                                                            <option value="linux">Linux (Generic)</option>
                                                            <option value="windows">Windows</option>
                                                            <option value="other">Other</option>
                                                        </>
                                                    )}
                                                </select>
                                                <p className="text-xs text-gray-500 mt-1">{t('osTypeHint') || 'Selects the correct built-in template for platform flags'}</p>
                                            </div>
                                        )}

                                        {config.install_method === 'iso' && (
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">{t('isoImage')}</label>
                                                <select value={config.iso_uuid} onChange={e => setConfig({...config, iso_uuid: e.target.value})}
                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                    <option value="">{t('selectIso') || 'Select ISO...'}</option>
                                                    {isoList.map(iso => <option key={iso.uuid || iso.volid} value={iso.uuid || iso.volid}>{iso.name || iso.volid}</option>)}
                                                </select>
                                            </div>
                                        )}

                                        {config.install_method === 'pxe' && (
                                            <div className="p-3 bg-blue-500/10 border border-blue-500/30 rounded-lg">
                                                <p className="text-sm text-blue-400">{t('pxeHint') || 'VM will boot from network (PXE). Make sure a PXE/DHCP server is available on the selected network.'}</p>
                                            </div>
                                        )}
                                    </div>
                                );
                            }
                            // Proxmox: standard OS selection
                            return (
                                <div className="space-y-4">
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-1">{t('guestOs')}</label>
                                        <select value={config.ostype} onChange={e => {
                                            // the driver CD goes with a Windows guest: picked when there is one, dropped for any other
                                            const os = e.target.value;
                                            const win = os.startsWith('win');
                                            setConfig({...config, ostype: os, virtio_iso: win ? (config.virtio_iso || virtioIso()) : ''});
                                        }}
                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                            {osTypes.map(os => <option key={os.value} value={os.value}>{os.label}</option>)}
                                        </select>
                                    </div>
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-1">{t('isoImage')}</label>
                                        {/* NS Apr 2026 (#305): filter input above native select — scrollable + selectable */}
                                        {isoList.length > 5 && (
                                            <div className="relative mb-1">
                                                <Icons.Search className="w-3 h-3 absolute left-2 top-2.5 text-gray-500" />
                                                <input
                                                    type="text"
                                                    value={config._isoFilter || ''}
                                                    onChange={e => setConfig({...config, _isoFilter: e.target.value})}
                                                    placeholder={t('filterIso') || 'Filter ISOs…'}
                                                    className="w-full pl-7 pr-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-xs focus:outline-none focus:border-proxmox-orange"
                                                />
                                            </div>
                                        )}
                                        {(() => {
                                            const q = (config._isoFilter || '').toLowerCase();
                                            const filtered = q ? isoList.filter(iso => iso.volid.toLowerCase().includes(q)) : isoList;
                                            return (
                                                <select
                                                    value={config.iso}
                                                    onChange={e => setConfig({...config, iso: e.target.value})}
                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white"
                                                >
                                                    <option value="">{t('noIso')}</option>
                                                    {isoList.length === 0 && <option disabled>{t('noIsoAvailable')}</option>}
                                                    {/* show currently selected even if it doesn't match filter — prevents blank */}
                                                    {config.iso && q && !filtered.find(i => i.volid === config.iso) && (
                                                        <option value={config.iso}>{config.iso.split('/').pop()} ✓</option>
                                                    )}
                                                    {filtered.map(iso => (
                                                        <option key={iso.volid} value={iso.volid}>{iso.volid.split('/').pop()}</option>
                                                    ))}
                                                    {q && filtered.length === 0 && <option disabled>{t('noResults') || 'No results'}</option>}
                                                </select>
                                            );
                                        })()}
                                        {isoStorageCount === 0 && (
                                            <p className="text-xs text-yellow-500 mt-1">⚠️ {t('noIsoStorage')}</p>
                                        )}
                                    </div>
                                    {config.ostype.startsWith('win') && (
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('virtioDrivers')}</label>
                                            <select value={config.virtio_iso} onChange={e => setConfig({...config, virtio_iso: e.target.value})}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                <option value="">{t('noVirtioDrivers')}</option>
                                                {isoList.filter(iso => iso.volid.toLowerCase().includes('virtio')).map(iso => (
                                                    <option key={iso.volid} value={iso.volid}>{iso.volid.split('/').pop()}</option>
                                                ))}
                                                {/* the other ISOs, a driver ISO listed above is not offered twice */}
                                                {isoList.some(iso => !iso.volid.toLowerCase().includes('virtio')) && (
                                                    <optgroup label={t('allIsos')}>
                                                        {isoList.filter(iso => !iso.volid.toLowerCase().includes('virtio')).map(iso => <option key={iso.volid} value={iso.volid}>{iso.volid.split('/').pop()}</option>)}
                                                    </optgroup>
                                                )}
                                            </select>
                                            <p className="text-xs text-gray-500 mt-1">{t('virtioDriversHint')}</p>
                                        </div>
                                    )}
                                </div>
                            );
                        case 2: // Hardware
                            return (
                                <div className="space-y-4">
                                    <div className="grid grid-cols-2 gap-4">
                                        {!isXcpng && (
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">{t('sockets')}</label>
                                                <input type="number" min="1" max="4" value={config.sockets} onChange={e => setConfig({...config, sockets: parseInt(e.target.value)})}
                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white" />
                                            </div>
                                        )}
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{isXcpng ? 'vCPUs' : t('cores')}</label>
                                            <input type="number" min="1" max={isXcpng ? 256 : 128} value={config.cores} onChange={e => setConfig({...config, cores: parseInt(e.target.value)})}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white" />
                                        </div>
                                    </div>
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-1">{t('memory')}</label>
                                        <div className="flex gap-2">
                                            <input type="number" min={config.memoryUnit === 'GB' ? 0.5 : 128} step={config.memoryUnit === 'GB' ? 0.5 : 128} 
                                                value={config.memoryUnit === 'GB' ? (config.memory / 1024) : config.memory} 
                                                onChange={e => {
                                                    const val = parseFloat(e.target.value) || 0;
                                                    setConfig({...config, memory: Math.round(config.memoryUnit === 'GB' ? val * 1024 : val)});
                                                }}
                                                className="flex-1 px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white" />
                                            <select value={config.memoryUnit || 'MB'} onChange={e => setConfig({...config, memoryUnit: e.target.value})}
                                                className="w-20 px-2 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                <option value="MB">MB</option>
                                                <option value="GB">GB</option>
                                            </select>
                                        </div>
                                        <p className="text-xs text-gray-500 mt-1">
                                            {config.memoryUnit === 'GB' ? `${config.memory} MB` : `${(config.memory / 1024).toFixed(1)} GB`}
                                        </p>
                                    </div>
                                    
                                    {/* MK: Advanced CPU Section */}
                                    <details className="group">
                                        <summary className="flex items-center justify-between cursor-pointer p-3 bg-blue-500/10 border border-blue-500/30 rounded-lg hover:bg-blue-500/20">
                                            <span className="text-sm font-medium text-blue-400">{t('advancedCpu') || 'Advanced CPU'}</span>
                                            <Icons.ChevronDown className="w-4 h-4 text-blue-400 group-open:rotate-180 transition-transform" />
                                        </summary>
                                        <div className="mt-3 space-y-3 p-3 bg-proxmox-dark/50 rounded-lg">
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">{t('cpuAffinity') || 'CPU Affinity'}</label>
                                                <input type="text" value={config.cpu_affinity} onChange={e => setConfig({...config, cpu_affinity: e.target.value})}
                                                    placeholder="e.g. 0-3 or 0,2,4,6"
                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white" />
                                                <p className="text-xs text-gray-500 mt-1">{t('cpuAffinityHint') || 'Pin vCPUs to specific host CPUs'}</p>
                                            </div>
                                            <label className="flex items-center gap-2 text-sm text-gray-300">
                                                <input type="checkbox" checked={config.numa} onChange={e => setConfig({...config, numa: e.target.checked})} className="rounded" />
                                                {t('enableNuma') || 'Enable NUMA'}
                                            </label>
                                        </div>
                                    </details>
                                    
                                    {/* MK: Advanced Memory Section. LW Dec 2026 - the minimum and the shares only count with
                                        the ballooning device on (PVE's MemoryEdit greys them out the same way), the shares
                                        only below the memory */}
                                    <details className="group" data-create-balloon="">
                                        <summary className="flex items-center justify-between cursor-pointer p-3 bg-purple-500/10 border border-purple-500/30 rounded-lg hover:bg-purple-500/20">
                                            <span className="text-sm font-medium text-purple-400">{t('advancedMemory') || 'Advanced Memory'}</span>
                                            <Icons.ChevronDown className="w-4 h-4 text-purple-400 group-open:rotate-180 transition-transform" />
                                        </summary>
                                        <div className="mt-3 space-y-3 p-3 bg-proxmox-dark/50 rounded-lg">
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">{t('minimumMemory') || 'Minimum Memory'}</label>
                                                <div className="flex gap-2">
                                                    <input type="number" min="0" disabled={!config.ballooning} data-create-min-memory=""
                                                        value={config.min_memoryUnit === 'GB' ? (config.min_memory ? config.min_memory / 1024 : '') : (config.min_memory || '')}
                                                        onChange={e => {
                                                            const val = parseFloat(e.target.value) || '';
                                                            if (val === '') {
                                                                setConfig({...config, min_memory: ''});
                                                            } else {
                                                                setConfig({...config, min_memory: Math.round(config.min_memoryUnit === 'GB' ? val * 1024 : val)});
                                                            }
                                                        }}
                                                        placeholder={t('sameAsMemory') || 'Same as Memory'}
                                                        className={`flex-1 px-3 py-2 bg-proxmox-dark border rounded-lg text-white disabled:opacity-50 ${stepErrors.min_memory ? 'border-red-500' : 'border-proxmox-border'}`} />
                                                    <select value={config.min_memoryUnit || 'MB'} onChange={e => setConfig({...config, min_memoryUnit: e.target.value})} disabled={!config.ballooning}
                                                        className="w-20 px-2 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white disabled:opacity-50">
                                                        <option value="MB">MB</option>
                                                        <option value="GB">GB</option>
                                                    </select>
                                                </div>
                                                <p className="text-xs text-gray-500 mt-1">{t('minimumMemoryHint') || 'Lower limit for memory ballooning'}</p>
                                            </div>
                                            <div className="grid grid-cols-2 gap-4">
                                                <label className="flex items-center gap-2 text-sm text-gray-300">
                                                    <input type="checkbox" checked={config.ballooning} onChange={e => setConfig({...config, ballooning: e.target.checked})} className="rounded" />
                                                    {t('ballooningDevice') || 'Ballooning Device'}
                                                </label>
                                            </div>
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">{t('memoryShares') || 'Memory Shares'}</label>
                                                <input type="number" min="0" max="50000" value={config.shares} onChange={e => setConfig({...config, shares: parseInt(e.target.value) || 0})}
                                                    disabled={!config.ballooning || config.min_memory === '' || Number(config.min_memory) >= Number(config.memory)} data-create-shares=""
                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white disabled:opacity-50" />
                                                <p className="text-xs text-gray-500 mt-1">{t('memorySharesHint') || 'Weight for memory auto-ballooning (0-50000, default: 1000)'}</p>
                                            </div>
                                        </div>
                                    </details>
                                    {/* outside the fold, which may be closed */}
                                    {stepErrors.min_memory && <p className="text-xs text-red-400" data-step-error="min_memory">{stepErrors.min_memory}</p>}
                                </div>
                            );
                        case 3: // Disk
                            // MK: Helper to render storage bar
                            const renderStorageBar = (selectedStorage) => {
                                const storageInfo = diskStorages.find(s => s.storage === selectedStorage);
                                if (!storageInfo) return null;
                                const total = storageInfo.total || storageInfo.maxdisk || storageInfo.avail || 0;
                                const avail = storageInfo.avail || 0;
                                if (total <= 0) return null;
                                const usedPercent = total > 0 ? ((total - avail) / total) * 100 : 0;
                                const freeGB = (avail / 1024 / 1024 / 1024).toFixed(1);
                                return (
                                    <div className="mt-2">
                                        <div className="flex justify-between text-xs text-gray-500 mb-1">
                                            <span>{freeGB} GB {t('free')}</span>
                                            <span>{usedPercent.toFixed(0)}% {t('used')}</span>
                                        </div>
                                        <div className="h-1.5 bg-proxmox-dark rounded-full overflow-hidden">
                                            <div className={`h-full ${usedPercent > 90 ? 'bg-red-500' : usedPercent > 70 ? 'bg-yellow-500' : 'bg-green-500'}`}
                                                style={{ width: `${usedPercent}%` }} />
                                        </div>
                                    </div>
                                );
                            };
                            
                            // LW Dec 2026 - one SCSI controller for the whole VM (scsihw), as PVE has it, offered while
                            // any disk is on SCSI and not only the first one. The select each extra disk had went
                            // nowhere: the server reads one scsihw per VM.
                            const anyScsi = config.disk_type === 'scsi' || config.additional_disks.some(d => (d.type || 'scsi') === 'scsi');
                            // an IO thread where qemu-server uses it: VirtIO Block, and SCSI behind VirtIO SCSI single
                            const threadOk = (bus) => bus === 'virtio' || (bus === 'scsi' && config.scsihw === 'virtio-scsi-single');
                            const renderIoThread = (bus, on, setOn) => (bus === 'scsi' || bus === 'virtio') && (
                                <label className={`flex items-center gap-2 text-xs ${threadOk(bus) ? 'text-gray-300' : 'text-gray-500 opacity-60'}`}
                                    title={threadOk(bus) ? undefined : t('ioThreadNeedsSingle')} data-create-iothread={bus}>
                                    <input type="checkbox" checked={!!on && threadOk(bus)} disabled={!threadOk(bus)} onChange={e => setOn(e.target.checked)} className="rounded" />
                                    {t('ioThread')}
                                </label>
                            );
                            // the slot each extra disk gets, counted as the server counts: per bus from 1 in list
                            // order, around ide2 (the CD drive) and ide3 (the VirtIO driver CD)
                            const extraSlots = (() => {
                                const taken = new Set(['ide2'].concat(config.virtio_iso ? ['ide3'] : []));
                                const next = {};
                                return config.additional_disks.map(d => {
                                    const bus = d.type || 'scsi';
                                    let n = next[bus] || 1;
                                    while (taken.has(`${bus}${n}`)) n++;
                                    next[bus] = n + 1;
                                    return `${bus}${n}`;
                                });
                            })();

                            return (
                                <div className="space-y-4">
                                    {!isXcpng && anyScsi && (
                                        <div className="grid grid-cols-2 gap-4" data-create-scsihw="">
                                            <div>
                                                <label className="block text-xs text-gray-400 mb-1">{t('scsiController')}</label>
                                                <select value={config.scsihw} onChange={e => setConfig({...config, scsihw: e.target.value})}
                                                    className="w-full px-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm">
                                                    {scsiControllers.map(sc => <option key={sc.value} value={sc.value}>{sc.label}</option>)}
                                                </select>
                                            </div>
                                            {/* padded like the select beside it, so the line sits level with its text; a bottom padding of that size has no rule in the shell */}
                                            <p className="text-xs text-gray-500 self-end py-1.5">{t('scsiControllerAllDisks')}</p>
                                        </div>
                                    )}
                                    {/* MK: Primary Disk with ALL options */}
                                    <div className="p-4 bg-proxmox-dark/50 rounded-lg border border-proxmox-border">
                                        <h4 className="text-sm font-medium text-white mb-3">{isXcpng ? (t('virtualDisk') || 'Virtual Disk') : `${t('primaryDisk') || 'Disk'} 0 (${config.disk_type}0)`}</h4>
                                        {isXcpng ? (
                                            /* XCP-ng: simplified disk config - just SR + size */
                                            <div className="grid grid-cols-2 gap-3">
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">{t('storageRepository') || 'Storage Repository'}</label>
                                                    <select value={config.storage} onChange={e => setConfig({...config, storage: e.target.value})}
                                                        className="w-full px-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm">
                                                        {diskStorages.map(s => (
                                                            <option key={s.storage} value={s.storage}>
                                                                {s.storage} ({s.type})
                                                            </option>
                                                        ))}
                                                    </select>
                                                    {renderStorageBar(config.storage)}
                                                </div>
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">{t('size')} (GB)</label>
                                                    <input type="number" min="1" value={config.disk_size} onChange={e => setConfig({...config, disk_size: e.target.value})}
                                                        className="w-full px-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm" />
                                                </div>
                                            </div>
                                        ) : (
                                            /* Proxmox: full disk options */
                                            <>
                                        <div className="grid grid-cols-4 gap-3 mb-3">
                                            <div>
                                                <label className="block text-xs text-gray-400 mb-1">{t('busType')}</label>
                                                <select value={config.disk_type} onChange={e => setConfig({...config, disk_type: e.target.value, disk_ssd: e.target.value === 'virtio' ? false : config.disk_ssd})}
                                                    className="w-full px-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm">
                                                    <option value="scsi">SCSI</option>
                                                    <option value="virtio">VirtIO Block</option>
                                                    <option value="ide">IDE</option>
                                                    <option value="sata">SATA</option>
                                                </select>
                                            </div>
                                            <div className="col-span-2">
                                                <label className="block text-xs text-gray-400 mb-1">{t('storage')}</label>
                                                <select value={config.storage} onChange={e => setConfig({...config, storage: e.target.value, disk_format: ''})}
                                                    className={`w-full px-2 py-1.5 bg-proxmox-dark border rounded text-white text-sm ${stepErrors.storage ? 'border-red-500' : 'border-proxmox-border'}`}>
                                                    {diskStorages.map(s => (
                                                        <option key={s.storage} value={s.storage}>
                                                            {s.storage} ({s.type})
                                                        </option>
                                                    ))}
                                                </select>
                                                {renderStorageBar(config.storage)}
                                                {storageErr}
                                            </div>
                                            <div>
                                                <label className="block text-xs text-gray-400 mb-1">{t('size')} (GB)</label>
                                                <input type="number" min="1" value={config.disk_size} onChange={e => setConfig({...config, disk_size: e.target.value})}
                                                    className={`w-full px-2 py-1.5 bg-proxmox-dark border rounded text-white text-sm ${errBorder('disk_size')}`} />
                                                {errLine('disk_size')}
                                            </div>
                                        </div>
                                        <div className="grid grid-cols-4 gap-3 mb-3">
                                            <div>
                                                <label className="block text-xs text-gray-400 mb-1">{t('format')}</label>
                                                {renderFormatSelect(config.storage, config.disk_format, v => setConfig({...config, disk_format: v}),
                                                    'w-full px-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm')}
                                            </div>
                                            <div>
                                                <label className="block text-xs text-gray-400 mb-1">{t('cache')}</label>
                                                <select value={config.disk_cache} onChange={e => setConfig({...config, disk_cache: e.target.value})}
                                                    className="w-full px-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm">
                                                    <option value="">{t('default') || 'Default'}</option>
                                                    <option value="directsync">Direct Sync</option>
                                                    <option value="writethrough">Write Through</option>
                                                    <option value="writeback">Write Back</option>
                                                    <option value="none">{t('none') || 'None'}</option>
                                                </select>
                                            </div>
                                        </div>
                                        <div className="flex flex-wrap gap-4">
                                            <label className="flex items-center gap-2 text-xs text-gray-300">
                                                <input type="checkbox" checked={config.disk_discard} onChange={e => setConfig({...config, disk_discard: e.target.checked})} className="rounded" />
                                                {t('discard')} (TRIM)
                                            </label>
                                            {renderIoThread(config.disk_type, config.disk_iothread, on => setConfig({...config, disk_iothread: on}))}
                                            {/* LW Nov 2026 - VirtIO Block has no SSD emulation, PVE refuses the create with it */}
                                            {config.disk_type !== 'virtio' && (
                                                <label className="flex items-center gap-2 text-xs text-gray-300">
                                                    <input type="checkbox" checked={config.disk_ssd} onChange={e => setConfig({...config, disk_ssd: e.target.checked})} className="rounded" />
                                                    {t('ssdEmulation')}
                                                </label>
                                            )}
                                        </div>
                                            </>
                                        )}
                                    </div>
                                    
                                    {/* MK: Additional Disks - each with ALL options */}
                                    {config.additional_disks.map((disk, idx) => (
                                        <div key={idx} className="p-4 bg-proxmox-dark/50 rounded-lg border border-proxmox-border">
                                            <div className="flex items-center justify-between mb-3">
                                                <h4 className="text-sm font-medium text-white">{t('disk') || 'Disk'} {idx + 1} ({extraSlots[idx]})</h4>
                                                <button onClick={() => setConfig({...config, additional_disks: config.additional_disks.filter((_, i) => i !== idx)})}
                                                    className="p-1 text-red-400 hover:bg-red-500/20 rounded">
                                                    <Icons.Trash2 className="w-4 h-4" />
                                                </button>
                                            </div>
                                            <div className="grid grid-cols-4 gap-3 mb-3">
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">{t('busType')}</label>
                                                    <select value={disk.type} onChange={e => {
                                                        const newDisks = [...config.additional_disks];
                                                        newDisks[idx] = {...disk, type: e.target.value, ssd: e.target.value === 'virtio' ? false : disk.ssd};
                                                        setConfig({...config, additional_disks: newDisks});
                                                    }}
                                                        className="w-full px-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm">
                                                        <option value="scsi">SCSI</option>
                                                        <option value="virtio">VirtIO Block</option>
                                                        <option value="sata">SATA</option>
                                                    </select>
                                                </div>
                                                <div className="col-span-2">
                                                    <label className="block text-xs text-gray-400 mb-1">{t('storage')}</label>
                                                    <select value={disk.storage || config.storage} onChange={e => {
                                                        const newDisks = [...config.additional_disks];
                                                        newDisks[idx] = {...disk, storage: e.target.value, format: ''};
                                                        setConfig({...config, additional_disks: newDisks});
                                                    }}
                                                        className="w-full px-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm">
                                                        {diskStorages.map(s => <option key={s.storage} value={s.storage}>{s.storage} ({s.type})</option>)}
                                                    </select>
                                                    {renderStorageBar(disk.storage || config.storage)}
                                                </div>
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">{t('size')} (GB)</label>
                                                    <input type="number" min="1" value={disk.size} onChange={e => {
                                                        const newDisks = [...config.additional_disks];
                                                        newDisks[idx] = {...disk, size: e.target.value};
                                                        setConfig({...config, additional_disks: newDisks});
                                                    }}
                                                        className={`w-full px-2 py-1.5 bg-proxmox-dark border rounded text-white text-sm ${errBorder(`disk${idx}_size`)}`} />
                                                    {errLine(`disk${idx}_size`)}
                                                </div>
                                            </div>
                                            <div className="grid grid-cols-4 gap-3 mb-3">
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">{t('format')}</label>
                                                    {renderFormatSelect(disk.storage || config.storage, disk.format, v => {
                                                        const newDisks = [...config.additional_disks];
                                                        newDisks[idx] = {...disk, format: v};
                                                        setConfig({...config, additional_disks: newDisks});
                                                    }, 'w-full px-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm')}
                                                </div>
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">{t('cache')}</label>
                                                    <select value={disk.cache || ''} onChange={e => {
                                                        const newDisks = [...config.additional_disks];
                                                        newDisks[idx] = {...disk, cache: e.target.value};
                                                        setConfig({...config, additional_disks: newDisks});
                                                    }}
                                                        className="w-full px-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm">
                                                        <option value="">{t('default') || 'Default'}</option>
                                                        <option value="directsync">Direct Sync</option>
                                                        <option value="writethrough">Write Through</option>
                                                        <option value="writeback">Write Back</option>
                                                        <option value="none">{t('none') || 'None'}</option>
                                                    </select>
                                                </div>
                                            </div>
                                            <div className="flex flex-wrap gap-4">
                                                <label className="flex items-center gap-2 text-xs text-gray-300">
                                                    <input type="checkbox" checked={disk.discard !== false} onChange={e => {
                                                        const newDisks = [...config.additional_disks];
                                                        newDisks[idx] = {...disk, discard: e.target.checked};
                                                        setConfig({...config, additional_disks: newDisks});
                                                    }} className="rounded" />
                                                    {t('discard')} (TRIM)
                                                </label>
                                                {renderIoThread(disk.type || 'scsi', disk.iothread !== false, on => {
                                                    const newDisks = [...config.additional_disks];
                                                    newDisks[idx] = {...disk, iothread: on};
                                                    setConfig({...config, additional_disks: newDisks});
                                                })}
                                                {disk.type !== 'virtio' && (
                                                    <label className="flex items-center gap-2 text-xs text-gray-300">
                                                        <input type="checkbox" checked={disk.ssd || false} onChange={e => {
                                                            const newDisks = [...config.additional_disks];
                                                            newDisks[idx] = {...disk, ssd: e.target.checked};
                                                            setConfig({...config, additional_disks: newDisks});
                                                        }} className="rounded" />
                                                        {t('ssdEmulation')}
                                                    </label>
                                                )}
                                            </div>
                                        </div>
                                    ))}
                                    
                                    {/* MK: Add Disk Button */}
                                    <button onClick={() => setConfig({...config, additional_disks: [...config.additional_disks, {type: 'scsi', storage: config.storage, size: '32', format: '', cache: '', discard: true, iothread: true, ssd: false}]})}
                                        className="w-full px-4 py-2 border-2 border-dashed border-proxmox-border rounded-lg text-gray-400 hover:text-white hover:border-proxmox-orange transition-colors">
                                        + {t('addDisk') || 'Add Disk'}
                                    </button>
                                </div>
                            );
                        case 4: // Network
                            return (
                                <div className="space-y-4">
                                    <div className="grid grid-cols-2 gap-4">
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('bridge')} / VNet</label>
                                            <select value={config.net_bridge} onChange={e => setConfig({...config, net_bridge: e.target.value})}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                {/* Local bridges */}
                                                {bridgeList.filter(b => b.source !== 'sdn').length > 0 && (
                                                    <optgroup label="Local Bridges">
                                                        {bridgeList.filter(b => b.source !== 'sdn').map(b => (
                                                            <option key={b.iface} value={b.iface}>{b.iface}{b.comments ? ` - ${b.comments}` : ''}</option>
                                                        ))}
                                                    </optgroup>
                                                )}
                                                {/* SDN VNets */}
                                                {bridgeList.filter(b => b.source === 'sdn').length > 0 && (
                                                    <optgroup label="SDN VNets">
                                                        {bridgeList.filter(b => b.source === 'sdn').map(b => (
                                                            <option key={b.iface} value={b.iface}>{b.iface} - {b.zone || 'SDN'}{b.alias ? ` (${b.alias})` : ''}</option>
                                                        ))}
                                                    </optgroup>
                                                )}
                                                {bridgeList.length === 0 && <option value="vmbr0">vmbr0</option>}
                                            </select>
                                        </div>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('model')}</label>
                                            <select value={config.net_model} onChange={e => setConfig({...config, net_model: e.target.value})}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                <option value="virtio">VirtIO (paravirtualized)</option>
                                                <option value="e1000">Intel E1000</option>
                                                <option value="rtl8139">Realtek RTL8139</option>
                                                <option value="vmxnet3">VMware vmxnet3</option>
                                            </select>
                                        </div>
                                    </div>
                                    <div className="grid grid-cols-2 gap-4">
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('vlanTag')}</label>
                                            <input type="text" value={config.net_tag} onChange={e => setConfig({...config, net_tag: e.target.value})}
                                                placeholder={t('vlanExample')}
                                                className={`w-full px-3 py-2 bg-proxmox-dark border rounded-lg text-white ${errBorder('net_tag')}`} />
                                            {errLine('net_tag')}
                                        </div>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('macAddress') || 'MAC Address'}</label>
                                            <input type="text" value={config.net_macaddr} onChange={e => setConfig({...config, net_macaddr: e.target.value})}
                                                placeholder={t('autoGenerate') || 'Auto-generate (leave empty)'}
                                                className={`w-full px-3 py-2 bg-proxmox-dark border rounded-lg text-white ${errBorder('net_macaddr')}`} />
                                            {errLine('net_macaddr')}
                                        </div>
                                    </div>
                                    
                                    {/* MK: Advanced Network Options (open while one of them is refused) */}
                                    <details className="group" open={stepErrors.net_mtu || stepErrors.net_rate ? true : undefined}>
                                        <summary className="flex items-center justify-between cursor-pointer p-3 bg-green-500/10 border border-green-500/30 rounded-lg hover:bg-green-500/20">
                                            <span className="text-sm font-medium text-green-400">{t('advancedNetwork') || 'Advanced Network'}</span>
                                            <Icons.ChevronDown className="w-4 h-4 text-green-400 group-open:rotate-180 transition-transform" />
                                        </summary>
                                        <div className="mt-3 space-y-3 p-3 bg-proxmox-dark/50 rounded-lg">
                                            <div className="grid grid-cols-2 gap-4">
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">MTU</label>
                                                    <input type="number" min="1" max="65520" value={config.net_mtu} onChange={e => setConfig({...config, net_mtu: e.target.value})}
                                                        placeholder={t('inheritBridge') || 'Inherit from bridge'}
                                                        className={`w-full px-3 py-2 bg-proxmox-dark border rounded-lg text-white ${errBorder('net_mtu')}`} />
                                                    {errLine('net_mtu')}
                                                </div>
                                                <div>
                                                    {/* rateLimit carries its unit already */}
                                                    <label className="block text-sm text-gray-400 mb-1">{t('rateLimit') || 'Rate Limit (MB/s)'}</label>
                                                    <input type="number" min="0" step="0.1" value={config.net_rate} onChange={e => setConfig({...config, net_rate: e.target.value})}
                                                        placeholder={t('unlimited') || 'Unlimited'}
                                                        className={`w-full px-3 py-2 bg-proxmox-dark border rounded-lg text-white ${errBorder('net_rate')}`} />
                                                    {errLine('net_rate')}
                                                </div>
                                            </div>
                                            <label className="flex items-center gap-2 text-sm text-gray-300">
                                                <input type="checkbox" checked={config.net_disconnect} onChange={e => setConfig({...config, net_disconnect: e.target.checked})} className="rounded" />
                                                {t('disconnected') || 'Disconnected'} ({t('noLinkOnStart') || 'No network link on start'})
                                            </label>
                                        </div>
                                    </details>
                                    
                                    <label className="flex items-center gap-2 text-sm text-gray-300">
                                        <input type="checkbox" checked={config.net_firewall} onChange={e => setConfig({...config, net_firewall: e.target.checked})} className="rounded" />
                                        {t('enableFirewall')}
                                    </label>
                                </div>
                            );
                        case 5: // Advanced / Options
                            if(isXcpng) {
                                // XCP-ng: simplified options (no BIOS/Machine/SCSI/EFI/TPM)
                                return (
                                    <div className="space-y-4">
                                        <div className="space-y-2">
                                            <label className="flex items-center gap-2 text-sm text-gray-300">
                                                <input type="checkbox" checked={config.onboot} onChange={e => setConfig({...config, onboot: e.target.checked})} className="rounded" />
                                                {t('startOnBoot')}
                                            </label>
                                            <label className="flex items-center gap-2 text-sm text-gray-300">
                                                <input type="checkbox" checked={config.start} onChange={e => setConfig({...config, start: e.target.checked})} className="rounded" />
                                                {t('startAfterCreate')}
                                            </label>
                                        </div>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('description') || 'Description'}</label>
                                            <textarea value={config.description || ''} onChange={e => setConfig({...config, description: e.target.value})}
                                                rows="3" placeholder={t('optionalDescription') || 'Optional description...'}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white resize-none" />
                                        </div>
                                    </div>
                                );
                            }
                            return (
                                <div className="space-y-4">
                                    <div className="grid grid-cols-2 gap-4">
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('cpuType')}</label>
                                            <select value={config.cpu} onChange={e => setConfig({...config, cpu: e.target.value})}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                {/* the start value stays offered when the cluster's list lacks it */}
                                                {(cpuTypes.includes(config.cpu) ? cpuTypes : [config.cpu, ...cpuTypes]).map(cpu => <option key={cpu} value={cpu}>{cpu}</option>)}
                                            </select>
                                            <p className="text-xs text-gray-500 mt-1">{t('cpuHostHint')}</p>
                                        </div>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">BIOS</label>
                                            <select value={config.bios} onChange={e => {
                                                const newBios = e.target.value;
                                                setConfig({
                                                    ...config, 
                                                    bios: newBios,
                                                    machine: newBios === 'ovmf' ? 'q35' : config.machine,
                                                    efi_storage: newBios === 'ovmf' ? config.storage : ''
                                                });
                                            }}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                <option value="seabios">SeaBIOS (Legacy BIOS)</option>
                                                <option value="ovmf">OVMF (UEFI)</option>
                                            </select>
                                        </div>
                                    </div>
                                    
                                    {/* EFI Settings */}
                                    {config.bios === 'ovmf' && (
                                        <div className="p-4 bg-blue-500/10 border border-blue-500/30 rounded-lg space-y-3">
                                            <h4 className="text-sm font-medium text-blue-400">{t('efiSettings')}</h4>
                                            <div className="grid grid-cols-2 gap-4">
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">{t('efiDiskStorage')}</label>
                                                    <select value={config.efi_storage || config.storage} onChange={e => setConfig({...config, efi_storage: e.target.value, efi_format: ''})}
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                        {diskStorages.map(s => <option key={s.storage} value={s.storage}>{s.storage}</option>)}
                                                    </select>
                                                </div>
                                                <div>
                                                    {/* #678 - EFI disk format, like Proxmox: what the storage takes, qcow2 preselected where it does */}
                                                    <label className="block text-sm text-gray-400 mb-1">{t('format') || 'Format'}</label>
                                                    {renderFormatSelect(config.efi_storage || config.storage, config.efi_format, v => setConfig({...config, efi_format: v}),
                                                        'w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white')}
                                                </div>
                                            </div>
                                            <label className="flex items-center gap-2 text-sm text-gray-300">
                                                <input type="checkbox" checked={config.efi_pre_enroll} onChange={e => setConfig({...config, efi_pre_enroll: e.target.checked})} className="rounded" />
                                                {t('preEnrollKeys')}
                                            </label>
                                        </div>
                                    )}
                                    
                                    {/* TPM Settings */}
                                    <div className="p-4 bg-purple-500/10 border border-purple-500/30 rounded-lg space-y-3">
                                        <div className="flex items-center justify-between">
                                            <h4 className="text-sm font-medium text-purple-400">{t('tpmSettings')}</h4>
                                            <label className="flex items-center gap-2 text-sm text-gray-300">
                                                <input type="checkbox" checked={!!config.tpm_storage} onChange={e => setConfig({...config, tpm_storage: e.target.checked ? config.storage : ''})} className="rounded" />
                                                {t('enableTpm')}
                                            </label>
                                        </div>
                                        {config.tpm_storage && (
                                            <div className="grid grid-cols-2 gap-4">
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">{t('tpmStorage')}</label>
                                                    <select value={config.tpm_storage} onChange={e => setConfig({...config, tpm_storage: e.target.value, tpm_format: ''})}
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                        {diskStorages.map(s => <option key={s.storage} value={s.storage}>{s.storage}</option>)}
                                                    </select>
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">{t('tpmVersion')}</label>
                                                    <select value={config.tpm_version} onChange={e => setConfig({...config, tpm_version: e.target.value})}
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                        <option value="v2.0">TPM 2.0 ({t('recommended')})</option>
                                                        <option value="v1.2">TPM 1.2</option>
                                                    </select>
                                                </div>
                                                <div>
                                                    {/* #678 - TPM state format, picked the same way as the EFI disk's */}
                                                    <label className="block text-sm text-gray-400 mb-1">{t('format') || 'Format'}</label>
                                                    {renderFormatSelect(config.tpm_storage, config.tpm_format, v => setConfig({...config, tpm_format: v}),
                                                        'w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white')}
                                                </div>
                                            </div>
                                        )}
                                        {config.ostype.startsWith('win11') && !config.tpm_storage && (
                                            <p className="text-xs text-yellow-400">⚠️ {t('win11NeedsTpm')}</p>
                                        )}
                                    </div>

                                    <div className="grid grid-cols-2 gap-4">
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('machineType')}</label>
                                            <select value={config.machine} onChange={e => setConfig({...config, machine: e.target.value})}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                {config.machine && !machineOpts.some(o => o.value === config.machine) && (
                                                    <option value={config.machine}>{config.machine}</option>
                                                )}
                                                <optgroup label="i440fx (Standard)">
                                                    {machineOpts.filter(o => o.group === 'i440fx').map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
                                                </optgroup>
                                                <optgroup label="q35 (Modern, PCIe)">
                                                    {machineOpts.filter(o => o.group === 'q35').map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
                                                </optgroup>
                                            </select>
                                        </div>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">VGA</label>
                                            <select value={config.vga} onChange={e => setConfig({...config, vga: e.target.value})}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                {vgaTypes.map(v => <option key={v.value} value={v.value}>{v.label}</option>)}
                                            </select>
                                        </div>
                                    </div>
                                    {/* MK: High Availability Section */}
                                    {renderHaSection()}
                                    
                                    <div className="space-y-2">
                                        <label className="flex items-center gap-2 text-sm text-gray-300">
                                            <input type="checkbox" checked={config.agent} onChange={e => setConfig({...config, agent: e.target.checked})} className="rounded" />
                                            {t('enableQemuAgent')}
                                        </label>
                                        <label className="flex items-center gap-2 text-sm text-gray-300">
                                            <input type="checkbox" checked={config.onboot} onChange={e => setConfig({...config, onboot: e.target.checked})} className="rounded" />
                                            {t('startOnBoot')}
                                        </label>
                                        <label className="flex items-center gap-2 text-sm text-gray-300">
                                            <input type="checkbox" checked={config.start} onChange={e => setConfig({...config, start: e.target.checked})} className="rounded" />
                                            {t('startAfterCreate')}
                                        </label>
                                    </div>
                                </div>
                            );
                    }
                } else {
                    // LXC Container
                    switch(activeStep) {
                        case 0: // Allgemein
                            return (
                                <div className="space-y-4">
                                    <div className="grid grid-cols-2 gap-4">
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">Node</label>
                                            <select value={config.node} onChange={e => setConfig({...config, node: e.target.value})}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                {nodes.map(n => <option key={n} value={n}>{n}</option>)}
                                            </select>
                                        </div>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">CT ID</label>
                                            <input type="number" value={config.vmid} onChange={e => setConfig({...config, vmid: e.target.value})}
                                                placeholder={nextVmid ? `${t('next')}: ${nextVmid}` : ''}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white" />
                                        </div>
                                    </div>
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-1">Hostname</label>
                                        <input type="text" value={config.name} onChange={e => { setConfig({...config, name: e.target.value}); if (stepErrors.name) setStepErrors({}); }}
                                            placeholder="my-container"
                                            className={`w-full px-3 py-2 bg-proxmox-dark border rounded-lg text-white ${errBorder('name')}`} />
                                        {errLine('name')}
                                    </div>
                                </div>
                            );
                        case 1: // Template
                            return (
                                <div className="space-y-4">
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-1">Template</label>
                                        <select value={config.template} onChange={e => setConfig({...config, template: e.target.value})}
                                            className={`w-full px-3 py-2 bg-proxmox-dark border rounded-lg text-white ${errBorder('template')}`}>
                                            <option value="">{t('selectTemplate')}</option>
                                            {templateList.filter(tpl => tpl.type === 'lxc').map(tpl => <option key={tpl.volid} value={tpl.volid}>{tpl.name}</option>)}
                                        </select>
                                        {errLine('template')}
                                    </div>
                                    {/* LW Dec 2026 - PVE takes a root password of 5 characters or more and asks for it
                                        twice; a typo in a masked field locked root out of a container without a key */}
                                    <div className="grid grid-cols-2 gap-4">
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('rootPassword')}</label>
                                            <input type="password" value={config.password} onChange={e => setConfig({...config, password: e.target.value})}
                                                placeholder="••••••••"
                                                className={`w-full px-3 py-2 bg-proxmox-dark border rounded-lg text-white ${errBorder('password')}`} />
                                            {errLine('password')}
                                        </div>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('confirmPassword')}</label>
                                            <input type="password" value={pwConfirm} onChange={e => setPwConfirm(e.target.value)}
                                                data-create-pw-confirm="" autoComplete="new-password"
                                                className={`w-full px-3 py-2 bg-proxmox-dark border rounded-lg text-white ${errBorder('password_confirm')}`} />
                                            {errLine('password_confirm')}
                                        </div>
                                    </div>
                                    
                                    {/* SSH Public Keys */}
                                    <div>
                                        <div className="flex items-center justify-between mb-1">
                                            <label className="block text-sm text-gray-400">{t('sshPublicKeys')}</label>
                                            <label className="text-xs text-proxmox-orange cursor-pointer hover:text-orange-400">
                                                <input
                                                    type="file"
                                                    accept=".pub,.txt"
                                                    className="hidden"
                                                    onChange={(e) => {
                                                        const file = e.target.files[0];
                                                        if (file) {
                                                            const reader = new FileReader();
                                                            reader.onload = (event) => {
                                                                const content = event.target.result;
                                                                setConfig(prev => ({
                                                                    ...prev,
                                                                    ssh_public_keys: prev.ssh_public_keys 
                                                                        ? prev.ssh_public_keys + '\n' + content.trim()
                                                                        : content.trim()
                                                                }));
                                                            };
                                                            reader.readAsText(file);
                                                        }
                                                        e.target.value = '';
                                                    }}
                                                />
                                                📂 {t('loadSshKeyFile') || 'Load SSH Key File'}
                                            </label>
                                        </div>
                                        <textarea
                                            value={config.ssh_public_keys}
                                            onChange={e => setConfig({...config, ssh_public_keys: e.target.value})}
                                            placeholder="ssh-rsa AAAAB3... user@host"
                                            rows={3}
                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm font-mono resize-none"
                                        />
                                        <p className="text-xs text-gray-500 mt-1">{t('sshKeyHintMultiple') || 'One key per line. Paste or load from file.'}</p>
                                    </div>
                                    {ctNeedsCredential && (
                                        <p data-ct-credential-hint className="text-xs text-yellow-400">{t('ctCredentialRequired')}</p>
                                    )}
                                </div>
                            );
                        case 2: // Ressourcen
                            return (
                                <div className="space-y-4">
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-1">{t('cpuCoresLabel')}</label>
                                        <input type="number" min="1" max="128" value={config.cores} onChange={e => setConfig({...config, cores: parseInt(e.target.value)})}
                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white" />
                                    </div>
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-1">RAM</label>
                                        <div className="flex gap-2">
                                            <input type="number" min={config.memoryUnit === 'GB' ? 0.1 : 16} step={config.memoryUnit === 'GB' ? 0.25 : 64} 
                                                value={config.memoryUnit === 'GB' ? (config.memory / 1024) : config.memory} 
                                                onChange={e => {
                                                    const val = parseFloat(e.target.value) || 0;
                                                    setConfig({...config, memory: Math.round(config.memoryUnit === 'GB' ? val * 1024 : val)});
                                                }}
                                                className="flex-1 px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white" />
                                            <select value={config.memoryUnit || 'MB'} onChange={e => setConfig({...config, memoryUnit: e.target.value})}
                                                className="w-20 px-2 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                <option value="MB">MB</option>
                                                <option value="GB">GB</option>
                                            </select>
                                        </div>
                                        <p className="text-xs text-gray-500 mt-1">
                                            {config.memoryUnit === 'GB' ? `${config.memory} MB` : `${(config.memory / 1024).toFixed(1)} GB`}
                                        </p>
                                    </div>
                                    <div>
                                        {/* no unit in the label, the select next to the field has it */}
                                        <label className="block text-sm text-gray-400 mb-1">{t('swap')}</label>
                                        <div className="flex gap-2">
                                            <input type="number" min={config.swapUnit === 'GB' ? 0 : 0} step={config.swapUnit === 'GB' ? 0.25 : 64} 
                                                value={config.swapUnit === 'GB' ? (config.swap / 1024) : config.swap} 
                                                onChange={e => {
                                                    const val = parseFloat(e.target.value) || 0;
                                                    setConfig({...config, swap: Math.round(config.swapUnit === 'GB' ? val * 1024 : val)});
                                                }}
                                                className="flex-1 px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white" />
                                            <select value={config.swapUnit || 'MB'} onChange={e => setConfig({...config, swapUnit: e.target.value})}
                                                className="w-20 px-2 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                <option value="MB">MB</option>
                                                <option value="GB">GB</option>
                                            </select>
                                        </div>
                                    </div>
                                </div>
                            );
                        case 3: // Disk
                            // MK: Helper to render storage bar for LXC
                            const renderLxcStorageBar = (selectedStorage) => {
                                const storageInfo = storageList.find(s => s.storage === selectedStorage);
                                if (!storageInfo) return null;
                                const total = storageInfo.total || storageInfo.maxdisk || 0;
                                const used = storageInfo.used || storageInfo.disk || 0;
                                const avail = total - used;
                                if (total <= 0) return null;
                                const usedPercent = total > 0 ? (used / total) * 100 : 0;
                                const freeGB = (avail / 1024 / 1024 / 1024).toFixed(1);
                                return (
                                    <div className="mt-2">
                                        <div className="flex justify-between text-xs text-gray-500 mb-1">
                                            <span>{freeGB} GB {t('free')}</span>
                                            <span>{usedPercent.toFixed(0)}% {t('used')}</span>
                                        </div>
                                        <div className="h-1.5 bg-proxmox-dark rounded-full overflow-hidden">
                                            <div className={`h-full ${usedPercent > 90 ? 'bg-red-500' : usedPercent > 70 ? 'bg-yellow-500' : 'bg-green-500'}`}
                                                style={{ width: `${usedPercent}%` }} />
                                        </div>
                                    </div>
                                );
                            };
                            
                            return (
                                <div className="space-y-4">
                                    {/* MK: Root Filesystem */}
                                    <div className="p-4 bg-proxmox-dark/50 rounded-lg border border-proxmox-border">
                                        <h4 className="text-sm font-medium text-white mb-3">{t('rootFilesystem') || 'Root Filesystem'} (rootfs)</h4>
                                        <div className="grid grid-cols-3 gap-4">
                                            <div className="col-span-2">
                                                <label className="block text-xs text-gray-400 mb-1">Storage</label>
                                                <select value={config.storage} onChange={e => setConfig({...config, storage: e.target.value})}
                                                    className={`w-full px-2 py-1.5 bg-proxmox-dark border rounded text-white text-sm ${stepErrors.storage ? 'border-red-500' : 'border-proxmox-border'}`}>
                                                    {storageList.map(s => (
                                                        <option key={s.storage} value={s.storage}>
                                                            {s.storage} ({s.type || 'storage'})
                                                        </option>
                                                    ))}
                                                </select>
                                                {renderLxcStorageBar(config.storage)}
                                                {storageErr}
                                            </div>
                                            <div>
                                                <label className="block text-xs text-gray-400 mb-1">{t('size')} (GB)</label>
                                                <input type="number" min="1" value={config.disk_size} onChange={e => setConfig({...config, disk_size: e.target.value})}
                                                    className={`w-full px-2 py-1.5 bg-proxmox-dark border rounded text-white text-sm ${errBorder('disk_size')}`} />
                                                {errLine('disk_size')}
                                            </div>
                                        </div>
                                    </div>
                                    
                                    {/* MK: Additional Mount Points */}
                                    {config.additional_disks.map((mp, idx) => (
                                        <div key={idx} className="p-4 bg-proxmox-dark/50 rounded-lg border border-proxmox-border">
                                            <div className="flex items-center justify-between mb-3">
                                                <h4 className="text-sm font-medium text-white">{t('mountPoint') || 'Mount Point'} {idx} (mp{idx})</h4>
                                                <button onClick={() => setConfig({...config, additional_disks: config.additional_disks.filter((_, i) => i !== idx)})}
                                                    className="p-1 text-red-400 hover:bg-red-500/20 rounded">
                                                    <Icons.Trash2 className="w-4 h-4" />
                                                </button>
                                            </div>
                                            <div className="grid grid-cols-4 gap-3">
                                                <div className="col-span-2">
                                                    <label className="block text-xs text-gray-400 mb-1">Storage</label>
                                                    <select value={mp.storage || config.storage} onChange={e => {
                                                        const newMps = [...config.additional_disks];
                                                        newMps[idx] = {...mp, storage: e.target.value};
                                                        setConfig({...config, additional_disks: newMps});
                                                    }}
                                                        className="w-full px-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm">
                                                        {storageList.map(s => <option key={s.storage} value={s.storage}>{s.storage} ({s.type || 'storage'})</option>)}
                                                    </select>
                                                    {renderLxcStorageBar(mp.storage || config.storage)}
                                                </div>
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">{t('size')} (GB)</label>
                                                    <input type="number" min="1" value={mp.size} onChange={e => {
                                                        const newMps = [...config.additional_disks];
                                                        newMps[idx] = {...mp, size: e.target.value};
                                                        setConfig({...config, additional_disks: newMps});
                                                    }}
                                                        className={`w-full px-2 py-1.5 bg-proxmox-dark border rounded text-white text-sm ${errBorder(`disk${idx}_size`)}`} />
                                                    {errLine(`disk${idx}_size`)}
                                                </div>
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">{t('path') || 'Path'}</label>
                                                    <input type="text" value={mp.path || ''} onChange={e => {
                                                        const newMps = [...config.additional_disks];
                                                        newMps[idx] = {...mp, path: e.target.value};
                                                        setConfig({...config, additional_disks: newMps});
                                                    }}
                                                        placeholder="/mnt/data"
                                                        className={`w-full px-2 py-1.5 bg-proxmox-dark border rounded text-white text-sm ${errBorder(`mp${idx}_path`)}`} />
                                                    {errLine(`mp${idx}_path`)}
                                                </div>
                                            </div>
                                            {/* LW Dec 2026 - in backups unless unticked: PVE leaves a volume mount point out of
                                                every backup without backup=1, and its own dialog ticks the box for a new one */}
                                            <label className="flex items-center gap-2 mt-3 text-xs text-gray-300 cursor-pointer" title={t('mountPointBackupHint')}>
                                                <input type="checkbox" checked={mp.backup !== false} data-create-mp-backup={idx}
                                                    onChange={e => {
                                                        const newMps = [...config.additional_disks];
                                                        newMps[idx] = {...mp, backup: e.target.checked};
                                                        setConfig({...config, additional_disks: newMps});
                                                    }} className="rounded" />
                                                {t('backup')} <span className="text-gray-500">({t('mountPointBackupHint')})</span>
                                            </label>
                                            {/* NS May 2026 - mountpoint extras of pve-container.
                                                LW Dec 2026 - idmap is PVE's per mount point map (type:container:disk:count, or
                                                passthrough), not lxc.idmap's host ranges; keepattrs makes the volume take owner
                                                and mode of the directory it is mounted on. keepattrs came with pve-container
                                                6.1.2, idmap with 6.1.6; the server refuses them on an older node and says so. */}
                                            <div className="grid grid-cols-2 gap-3 mt-3 pt-3 border-t border-proxmox-border">
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">
                                                        idmap <span className="text-[10px] text-gray-500">pve-container 6.1.6+</span>
                                                    </label>
                                                    <input type="text" value={mp.idmap || ''} onChange={e => {
                                                        const newMps = [...config.additional_disks];
                                                        newMps[idx] = {...mp, idmap: e.target.value};
                                                        setConfig({...config, additional_disks: newMps});
                                                    }}
                                                        placeholder="u:1000:1000:1;g:1000:1000:1"
                                                        className={`w-full px-2 py-1.5 bg-proxmox-dark border rounded text-white text-sm font-mono ${errBorder(`mp${idx}_idmap`)}`} />
                                                    {errLine(`mp${idx}_idmap`) || <p className="text-[10px] text-gray-500 mt-1">{t('mountPointIdmapHint')}</p>}
                                                </div>
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">
                                                        keepattrs <span className="text-[10px] text-gray-500">pve-container 6.1.2+</span>
                                                    </label>
                                                    <label className="flex items-center gap-2 cursor-pointer pt-1.5">
                                                        <input type="checkbox"
                                                            checked={!!mp.keepattrs}
                                                            onChange={e => {
                                                                const newMps = [...config.additional_disks];
                                                                newMps[idx] = {...mp, keepattrs: e.target.checked};
                                                                setConfig({...config, additional_disks: newMps});
                                                            }}
                                                            className="rounded border-proxmox-border bg-proxmox-darker" />
                                                        <span className="text-xs text-gray-300">{t('mountPointKeepattrs')}</span>
                                                    </label>
                                                </div>
                                            </div>
                                        </div>
                                    ))}

                                    {/* MK: Add Mount Point Button */}
                                    <button onClick={() => setConfig({...config, additional_disks: [...config.additional_disks, {storage: config.storage, size: '8', path: '/mnt/data' + config.additional_disks.length, backup: true}]})}
                                        className="w-full px-4 py-2 border-2 border-dashed border-proxmox-border rounded-lg text-gray-400 hover:text-white hover:border-proxmox-orange transition-colors">
                                        + {t('addMountPoint') || 'Add Mount Point'}
                                    </button>
                                </div>
                            );
                        case 4: // Netzwerk
                            return (
                                <div className="space-y-4">
                                    {/* Bridge Selection */}
                                    <div className="grid grid-cols-2 gap-4">
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">Bridge / VNet</label>
                                            <select value={config.net_bridge} onChange={e => setConfig({...config, net_bridge: e.target.value})}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white">
                                                {/* Local bridges */}
                                                {bridgeList.filter(b => b.source !== 'sdn').length > 0 && (
                                                    <optgroup label="Local Bridges">
                                                        {bridgeList.filter(b => b.source !== 'sdn').map(b => (
                                                            <option key={b.iface} value={b.iface}>{b.iface}{b.comments ? ` - ${b.comments}` : ''}</option>
                                                        ))}
                                                    </optgroup>
                                                )}
                                                {/* SDN VNets */}
                                                {bridgeList.filter(b => b.source === 'sdn').length > 0 && (
                                                    <optgroup label="SDN VNets">
                                                        {bridgeList.filter(b => b.source === 'sdn').map(b => (
                                                            <option key={b.iface} value={b.iface}>{b.iface} - {b.zone || 'SDN'}{b.alias ? ` (${b.alias})` : ''}</option>
                                                        ))}
                                                    </optgroup>
                                                )}
                                                {bridgeList.length === 0 && <option value="vmbr0">vmbr0</option>}
                                            </select>
                                        </div>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">VLAN Tag</label>
                                            <input type="text" value={config.net_tag} onChange={e => setConfig({...config, net_tag: e.target.value})}
                                                placeholder={t('optional') || 'optional'}
                                                className={`w-full px-3 py-2 bg-proxmox-dark border rounded-lg text-white ${errBorder('net_tag')}`} />
                                            {errLine('net_tag')}
                                        </div>
                                    </div>
                                    
                                    {/* MK: Advanced Network for LXC */}
                                    <div className="grid grid-cols-3 gap-4">
                                        <div>
                                            {/* 'auto' as PVE writes it: the long text was cut off in a third of the row */}
                                            <label className="block text-sm text-gray-400 mb-1">{t('macAddress') || 'MAC Address'}</label>
                                            <input type="text" value={config.net_macaddr} onChange={e => setConfig({...config, net_macaddr: e.target.value})}
                                                placeholder={t('macAuto')} title={t('autoGenerate')}
                                                className={`w-full px-3 py-2 bg-proxmox-dark border rounded-lg text-white ${errBorder('net_macaddr')}`} />
                                            {errLine('net_macaddr')}
                                        </div>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">MTU</label>
                                            <input type="number" min="64" max="65535" value={config.net_mtu} onChange={e => setConfig({...config, net_mtu: e.target.value})}
                                                placeholder={t('inheritBridge') || 'Inherit'}
                                                className={`w-full px-3 py-2 bg-proxmox-dark border rounded-lg text-white ${errBorder('net_mtu')}`} />
                                            {errLine('net_mtu')}
                                        </div>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('rateLimit') || 'Rate Limit (MB/s)'}</label>
                                            <input type="number" min="0" step="0.1" value={config.net_rate} onChange={e => setConfig({...config, net_rate: e.target.value})}
                                                placeholder={t('unlimited') || 'Unlimited'}
                                                className={`w-full px-3 py-2 bg-proxmox-dark border rounded-lg text-white ${errBorder('net_rate')}`} />
                                            {errLine('net_rate')}
                                        </div>
                                    </div>
                                    
                                    {/* IPv4 Configuration */}
                                    <div className="p-3 bg-proxmox-dark/50 rounded-lg border border-proxmox-border">
                                        <div className="flex items-center justify-between mb-3">
                                            <span className="text-sm font-medium text-white">IPv4</span>
                                            <select 
                                                value={config.net_ip_type} 
                                                onChange={e => setConfig({...config, net_ip_type: e.target.value, net_ip: e.target.value === 'dhcp' ? 'dhcp' : ''})}
                                                className="px-2 py-1 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm"
                                            >
                                                <option value="dhcp">DHCP</option>
                                                <option value="static">Static</option>
                                                <option value="manual">{t('manual') || 'Manual'}</option>
                                            </select>
                                        </div>
                                        {config.net_ip_type === 'static' && (
                                            <div className="grid grid-cols-2 gap-3">
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">{t('ipAddress') || 'IP Address'}</label>
                                                    <input type="text" value={config.net_ip} onChange={e => setConfig({...config, net_ip: e.target.value})}
                                                        placeholder="192.168.1.100/24"
                                                        className={`w-full px-2 py-1.5 bg-proxmox-dark border rounded text-white text-sm ${errBorder('net_ip')}`} />
                                                    {errLine('net_ip')}
                                                </div>
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">Gateway</label>
                                                    <input type="text" value={config.net_gw} onChange={e => setConfig({...config, net_gw: e.target.value})}
                                                        placeholder="192.168.1.1"
                                                        className={`w-full px-2 py-1.5 bg-proxmox-dark border rounded text-white text-sm ${errBorder('net_gw')}`} />
                                                    {errLine('net_gw')}
                                                </div>
                                            </div>
                                        )}
                                    </div>
                                    
                                    {/* IPv6 Configuration */}
                                    <div className="p-3 bg-proxmox-dark/50 rounded-lg border border-proxmox-border">
                                        <div className="flex items-center justify-between mb-3">
                                            <span className="text-sm font-medium text-white">IPv6</span>
                                            <select 
                                                value={config.net_ip6_type} 
                                                onChange={e => setConfig({...config, net_ip6_type: e.target.value, net_ip6: e.target.value === 'dhcp' ? 'dhcp' : e.target.value === 'slaac' ? 'auto' : ''})}
                                                className="px-2 py-1 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm"
                                            >
                                                <option value="dhcp">DHCP</option>
                                                <option value="slaac">SLAAC</option>
                                                <option value="static">Static</option>
                                                <option value="manual">{t('manual') || 'Manual'}</option>
                                            </select>
                                        </div>
                                        {config.net_ip6_type === 'static' && (
                                            <div className="grid grid-cols-2 gap-3">
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">{t('ipAddress') || 'IP Address'}</label>
                                                    <input type="text" value={config.net_ip6} onChange={e => setConfig({...config, net_ip6: e.target.value})}
                                                        placeholder="2001:db8::100/64"
                                                        className={`w-full px-2 py-1.5 bg-proxmox-dark border rounded text-white text-sm ${errBorder('net_ip6')}`} />
                                                    {errLine('net_ip6')}
                                                </div>
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">Gateway</label>
                                                    <input type="text" value={config.net_gw6} onChange={e => setConfig({...config, net_gw6: e.target.value})}
                                                        placeholder="2001:db8::1"
                                                        className={`w-full px-2 py-1.5 bg-proxmox-dark border rounded text-white text-sm ${errBorder('net_gw6')}`} />
                                                    {errLine('net_gw6')}
                                                </div>
                                            </div>
                                        )}
                                    </div>
                                    
                                    {/* Network Options */}
                                    <div className="flex flex-wrap gap-4">
                                        <label className="flex items-center gap-2 text-sm text-gray-300 cursor-pointer">
                                            <input type="checkbox" checked={config.net_firewall} onChange={e => setConfig({...config, net_firewall: e.target.checked})} className="rounded" />
                                            {t('enableFirewall')}
                                        </label>
                                        <label className="flex items-center gap-2 text-sm text-gray-300 cursor-pointer">
                                            <input type="checkbox" checked={config.net_disconnected} onChange={e => setConfig({...config, net_disconnected: e.target.checked})} className="rounded" />
                                            {t('disconnected') || 'Disconnected'}
                                        </label>
                                    </div>
                                </div>
                            );
                        case 5: // Optionen
                            return (
                                <div className="space-y-4">
                                    {/* MK: High Availability Section for LXC */}
                                    {renderHaSection()}
                                    
                                    {/* Container Options */}
                                    <div className="space-y-2">
                                        {/* LW Dec 2026 - nesting and keyctl are for unprivileged containers: greyed out and
                                            cleared for a privileged one, as in PVE's wizard (any flag there is root@pam's).
                                            keyctl and FUSE are flags PVE lets only root@pam set */}
                                        <label className="flex items-center gap-2 text-sm text-gray-300">
                                            <input type="checkbox" checked={config.unprivileged} onChange={e => {
                                                const on = e.target.checked;
                                                setConfig({...config, unprivileged: on, nesting: on && config.nesting, keyctl: on && config.keyctl});
                                            }} className="rounded" />
                                            Unprivileged Container ({t('recommended') || 'recommended'})
                                        </label>
                                        <label className={`flex items-center gap-2 text-sm text-gray-300 ${config.unprivileged ? '' : 'opacity-60'}`} data-create-ct-flag="nesting">
                                            <input type="checkbox" checked={config.unprivileged && config.nesting} disabled={!config.unprivileged}
                                                onChange={e => setConfig({...config, nesting: e.target.checked})} className="rounded" />
                                            Nesting ({config.unprivileged ? (t('dockerSupport') || 'Docker support') : t('ctFeatUnprivilegedOnly')})
                                        </label>
                                        <label className={`flex items-center gap-2 text-sm text-gray-300 ${config.unprivileged && !rootRefused ? '' : 'opacity-60'}`} data-create-ct-flag="keyctl">
                                            <input type="checkbox" checked={config.unprivileged && config.keyctl && !rootRefused} disabled={!config.unprivileged || !!rootRefused}
                                                onChange={e => setConfig({...config, keyctl: e.target.checked})} className="rounded" />
                                            keyctl ({config.unprivileged ? (t('keyctlDesc') || 'required for Docker in unprivileged LXC') : t('ctFeatUnprivilegedOnly')})
                                            <span className="text-[10px] px-1.5 py-0.5 bg-yellow-500/20 text-yellow-400 rounded font-medium" title={t('ctFeaturesRootOnly')}>root@pam</span>
                                        </label>
                                        <label className={`flex items-center gap-2 text-sm text-gray-300 ${rootRefused ? 'opacity-60' : ''}`} data-create-ct-flag="fuse">
                                            <input type="checkbox" checked={config.fuse && !rootRefused} disabled={!!rootRefused}
                                                onChange={e => setConfig({...config, fuse: e.target.checked})} className="rounded" />
                                            FUSE ({t('fuseDesc') || 'allow FUSE mounts inside container'})
                                            <span className="text-[10px] px-1.5 py-0.5 bg-yellow-500/20 text-yellow-400 rounded font-medium" title={t('ctFeaturesRootOnly')}>root@pam</span>
                                        </label>
                                        {!config.unprivileged && config.fuse && !rootRefused && (
                                            <p className="text-xs text-gray-500" data-create-ct-privileged="">{t('ctFeaturesRootPrivileged')}</p>
                                        )}
                                        {rootRefused && (
                                            <div className="p-3 bg-yellow-500/10 border border-yellow-500/30 rounded-lg text-xs text-yellow-300 flex items-start gap-2" data-create-ct-root={rootRefused}>
                                                <Icons.Lock className="w-4 h-4 shrink-0 mt-0.5" />
                                                <span>{t('ctFeaturesRootRule')} {pveRootReasonText(t, rootRefused)}</span>
                                            </div>
                                        )}
                                        <label className="flex items-center gap-2 text-sm text-gray-300">
                                            <input type="checkbox" checked={config.onboot} onChange={e => setConfig({...config, onboot: e.target.checked})} className="rounded" />
                                            {t('startOnBoot')}
                                        </label>
                                        <label className="flex items-center gap-2 text-sm text-gray-300">
                                            <input type="checkbox" checked={config.start} onChange={e => setConfig({...config, start: e.target.checked})} className="rounded" />
                                            {t('startAfterCreate')}
                                        </label>
                                    </div>
                                    
                                    {/* DNS Settings */}
                                    <div className="p-3 bg-proxmox-dark/50 rounded-lg border border-proxmox-border">
                                        <h4 className="text-sm font-medium text-white mb-3">DNS</h4>
                                        <div className="space-y-3">
                                            <div>
                                                <label className="block text-xs text-gray-400 mb-1">{t('dnsDomain') || 'DNS Domain'}</label>
                                                <input type="text" value={config.dns_domain} onChange={e => setConfig({...config, dns_domain: e.target.value})}
                                                    placeholder={t('useHostSettings') || 'Use host settings'}
                                                    className="w-full px-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm" />
                                            </div>
                                            <div>
                                                <label className="block text-xs text-gray-400 mb-1">{t('dnsServers') || 'DNS Servers'}</label>
                                                <input type="text" value={config.dns_servers} onChange={e => setConfig({...config, dns_servers: e.target.value})}
                                                    placeholder={t('useHostSettings') || 'Use host settings (e.g. 8.8.8.8 1.1.1.1)'}
                                                    className="w-full px-2 py-1.5 bg-proxmox-dark border border-proxmox-border rounded text-white text-sm" />
                                                <p className="text-xs text-gray-500 mt-1">{t('dnsServersHint') || 'Space-separated list of DNS servers'}</p>
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            );
                    }
                }
            };

            // NS May 2026: Corporate path got a corporate chrome upgrade.
            // The previous setup mixed corp-modal-header with bg-proxmox-card
            // outer + Modern-styled steps/footer, which looked unfinished
            // under the Corporate light theme. Both code paths are kept
            // explicit (isCorporate vs Modern) so they don't tangle.
            if (isCorporate) {
                return (
                    <div className="corp-vm-modal-overlay">
                        <div className="corp-vm-modal" style={{ maxWidth: '760px' }}>
                            <div className="corp-vm-modal-header">
                                <div className="corp-vm-modal-header-left">
                                    <span className={`corp-vm-type-pill ${isQemu ? '' : 'lxc'}`}>{isQemu ? 'VM' : 'CT'}</span>
                                    <div className="corp-vm-modal-title-block">
                                        <h2 className="corp-vm-modal-title">
                                            {isQemu ? (t('createVm') || 'Create VM') : (t('createContainer') || 'Create Container')}
                                        </h2>
                                        <div className="corp-vm-modal-meta">
                                            <span>{isQemu ? 'QEMU/KVM' : 'LXC'}</span>
                                            <span className="corp-meta-sep">·</span>
                                            <span>{t('step') || 'Step'} {activeStep + 1} / {steps.length}</span>
                                            {nextVmid && (
                                                <>
                                                    <span className="corp-meta-sep">·</span>
                                                    <span>{t('vmid') || 'VMID'} {nextVmid}</span>
                                                </>
                                            )}
                                        </div>
                                    </div>
                                </div>
                                <div className="corp-vm-modal-actions">
                                    <button onClick={onClose} className="corp-vm-btn corp-vm-btn-ghost">
                                        {t('close') || 'Close'}
                                    </button>
                                </div>
                            </div>

                            {nodes.length === 0 && (
                                <div className="corp-vm-modal-warning">
                                    <Icons.AlertTriangle className="w-3.5 h-3.5" />
                                    <span>{t('noNodesAvailable') || 'No nodes available. Please wait for cluster data to load.'}</span>
                                </div>
                            )}

                            {/* Steps as a numbered stepper, corporate flat style. LW Dec 2026 - it wraps: six
                                steps are wider than the dialog (857 of 758 px in English), and the scroll bar is
                                hidden, so the last one read '6' even while it was the step open */}
                            <div className="corp-vm-stepper" style={{ flexWrap: 'wrap', rowGap: '6px' }} data-create-stepper="">
                                {steps.map((step, idx) => {
                                    const cls = idx === activeStep ? 'active' : (idx < activeStep ? 'done' : 'todo');
                                    return (
                                        <button
                                            key={step}
                                            onClick={() => setActiveStep(idx)}
                                            className={`corp-vm-step ${cls}`}
                                            disabled={idx > activeStep}
                                        >
                                            <span className="corp-vm-step-num">{idx < activeStep ? '✓' : idx + 1}</span>
                                            <span className="corp-vm-step-label">{step}</span>
                                            {idx < steps.length - 1 && <span className="corp-vm-step-line" />}
                                        </button>
                                    );
                                })}
                            </div>

                            <div className="corp-vm-modal-body" style={{ minHeight: '320px' }}>
                                {!storageLoaded && config.node && (
                                    <p style={{ fontSize: '11.5px', color: 'var(--corp-text-muted)', margin: '0 0 12px' }}>
                                        {t('loadingStorage') || 'Loading storage list...'} ({t('node') || 'Node'}: {config.node})
                                    </p>
                                )}
                                {storageLoaded && storageList.length === 0 && !isXcpng && (
                                    <p data-create-no-storage="" style={{ fontSize: '11.5px', color: 'var(--corp-warning, #efc006)', margin: '0 0 12px' }}>
                                        {(t(isQemu ? 'createNoDiskStorage' : 'createNoCtStorage') || '').replace('{node}', config.node)}
                                    </p>
                                )}
                                {renderStepContent()}
                                {renderCreateError()}
                            </div>

                            {/* NS May 2026 — Cancel left, Back+Next right.
                                Was Cancel directly next to Next which is a misclick footgun. */}
                            <div className="corp-vm-modal-footer">
                                <button onClick={onClose} className="corp-vm-btn corp-vm-btn-ghost">
                                    {t('cancel') || 'Cancel'}
                                </button>
                                <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                                    {activeStep === steps.length - 1 && createWhy && (
                                        <span data-create-why="" style={{ fontSize: '11.5px', color: 'var(--corp-text-muted, #728b9a)', maxWidth: '320px', textAlign: 'right' }}>{createWhy}</span>
                                    )}
                                    <button
                                        onClick={() => setActiveStep(Math.max(0, activeStep - 1))}
                                        disabled={activeStep === 0}
                                        className="corp-vm-btn corp-vm-btn-ghost disabled:opacity-50 disabled:cursor-not-allowed"
                                    >
                                        {t('back') || 'Back'}
                                    </button>
                                    {activeStep < steps.length - 1 ? (
                                        <button
                                            onClick={() => { if (validateStep(activeStep)) setActiveStep(activeStep + 1); }}
                                            className="corp-vm-btn corp-vm-btn-primary"
                                        >
                                            {t('next') || 'Next'}
                                        </button>
                                    ) : (
                                        <button
                                            onClick={handleCreate}
                                            disabled={loading || !!createWhy}
                                            title={createWhy || undefined}
                                            className="corp-vm-btn corp-vm-btn-create"
                                        >
                                            {loading && <Icons.RotateCw className="w-3.5 h-3.5" />}
                                            {isQemu ? (t('createVm') || 'Create VM') : (t('createContainer') || 'Create Container')}
                                        </button>
                                    )}
                                </div>
                            </div>
                        </div>
                    </div>
                );
            }

            return (
                <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80">
                    {/* LW Dec 2026 - no taller than the window: the step scrolls between header and footer.
                        OVMF with TPM and HA made step 6 taller than 1000 px and Create unreachable */}
                    <div className="w-full max-w-2xl max-h-[90vh] flex flex-col bg-proxmox-card border border-proxmox-border shadow-2xl overflow-hidden rounded-xl animate-scale-in">
                        {/* Header */}
                        <div className="flex-shrink-0 flex items-center justify-between border-b border-proxmox-border bg-proxmox-dark px-6 py-4">
                            <div className="flex items-center gap-3">
                                <div className={`p-2 rounded-lg ${isQemu ? 'bg-blue-500/10' : 'bg-purple-500/10'}`}>
                                    {isQemu ? <Icons.VM /> : <Icons.Container />}
                                </div>
                                <h2 className="font-semibold text-white">
                                    {isQemu ? t('createVm') : t('createContainer')}
                                </h2>
                            </div>
                            <button onClick={onClose} className="p-2 hover:bg-proxmox-hover rounded-lg text-gray-400 hover:text-white">
                                <Icons.X />
                            </button>
                        </div>

                        {/* No nodes warning */}
                        {nodes.length === 0 && (
                            <div className="p-4 bg-yellow-500/10 border-b border-yellow-500/30">
                                <p className="text-yellow-400 text-sm">
                                    ⚠️ {t('noNodesAvailable') || 'No nodes available. Please wait for cluster data to load.'}
                                </p>
                            </div>
                        )}

                        {/* Debug info */}
                        {!storageLoaded && config.node && (
                            <div className="px-6 pt-2">
                                <p className="text-xs text-gray-500">
                                    {t('loadingStorage') || 'Lade Storage-Liste...'} (Node: {config.node})
                                </p>
                            </div>
                        )}
                        {storageLoaded && storageList.length === 0 && !isXcpng && (
                            <div className="px-6 pt-2">
                                <p className="text-xs text-yellow-400" data-create-no-storage="">
                                    {(t(isQemu ? 'createNoDiskStorage' : 'createNoCtStorage') || '').replace('{node}', config.node)}
                                </p>
                            </div>
                        )}

                        {/* Steps Navigation */}
                        <div className="flex-shrink-0 flex border-b border-proxmox-border bg-proxmox-dark/50">
                            {steps.map((step, idx) => (
                                <button
                                    key={step}
                                    onClick={() => setActiveStep(idx)}
                                    className={`flex-1 px-4 py-3 text-sm font-medium transition-colors ${
                                        activeStep === idx
                                            ? 'text-proxmox-orange border-b-2 border-proxmox-orange'
                                            : 'text-gray-400 hover:text-white'
                                    }`}
                                >
                                    {step}
                                </button>
                            ))}
                        </div>

                        {/* Content */}
                        <div className="p-6 min-h-[300px] flex-1 overflow-y-auto" data-create-body="">
                            {renderStepContent()}
                            {renderCreateError()}
                        </div>

                        {/* Footer */}
                        {/* NS May 2026 — Cancel left, Back+Next right (misclick safety) */}
                        <div className="flex-shrink-0 flex items-center justify-between px-6 py-4 border-t border-proxmox-border bg-proxmox-dark">
                            <button onClick={onClose} className="px-4 py-2 text-gray-300 hover:text-white">
                                {t('cancel')}
                            </button>
                            <div className="flex items-center gap-3">
                                {activeStep === steps.length - 1 && createWhy && (
                                    <span data-create-why="" className="text-xs text-yellow-400 max-w-xs text-right">{createWhy}</span>
                                )}
                                <button
                                    onClick={() => setActiveStep(Math.max(0, activeStep - 1))}
                                    disabled={activeStep === 0}
                                    className="px-4 py-2 text-gray-400 hover:text-white disabled:opacity-50 disabled:cursor-not-allowed"
                                >
                                    {t('back')}
                                </button>
                                {activeStep < steps.length - 1 ? (
                                    <button
                                        onClick={() => { if (validateStep(activeStep)) setActiveStep(activeStep + 1); }}
                                        className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600"
                                    >
                                        {t('next')}
                                    </button>
                                ) : (
                                    <button
                                        onClick={handleCreate}
                                        disabled={loading || !!createWhy}
                                        title={createWhy || undefined}
                                        className="flex items-center gap-2 px-4 py-2 bg-green-600 rounded-lg text-white hover:bg-green-700 disabled:opacity-50"
                                    >
                                        {loading && <Icons.RotateCw />}
                                        {isQemu ? t('createVm') : t('createContainer')}
                                    </button>
                                )}
                            </div>
                        </div>
                    </div>
                </div>
            );
        }

        // Add Cluster Modal
        // LW: Wizard for adding new Proxmox clusters
        // Defaults are pretty sensible, most users just need host + credentials
        // Fresh Add Cluster form values, one factory per connection type. The modal stays
        // mounted while closed and resets every field (including credentials) from these.
        const emptyProxmoxConfig = () => ({
            name: '', host: '', api_port: 8006, node_ui_suffix: '', user: 'root@pam', pass: '',
            ssl_verification: false, migration_threshold: 20, migration_tolerance: 10, check_interval: 300,
            auto_migrate: false, balance_containers: false, balance_local_disks: false,
            dry_run: false, ssh_user: '', ssh_key: '', ssh_key_remove: false, ssh_disabled: false, ha_enabled: false, proxlb_tags_enabled: false,
            proxlb_pins_auto_migrate: false, proxlb_pins_strict: false,
            predictive_balancing: false, predictive_threshold: 75,
            balance_cpu_weight: 1.0, balance_mem_weight: 1.0, balance_io_weight: 0.0,
            cpu_baseline: null,
            // LW Dec 2026 - reached through a reverse proxy: an admin switches it, the server writes it to the audit log
            via_proxy: false,
        });
        const emptyXcpConfig = () => ({
            name: '', host: '', user: 'root', pass: '',
            ssl_verification: false, migration_threshold: 20, check_interval: 300,
            auto_migrate: false, dry_run: false, cluster_type: 'xcpng',
        });
        const emptyPbsConfig = () => ({
            name: '', host: '', port: 8007, user: 'root@pam', password: '',
            api_token_id: '', api_token_secret: '', fingerprint: '',
            ssl_verify: false, linked_clusters: [], notes: '',
            ssh_user: '', ssh_port: 22, ssh_key: '',
        });
        const emptyVmwareConfig = () => ({
            name: '', host: '', port: 443, username: 'root', password: '',
            ssl_verify: false, notes: '',
        });
        // LW Dec 2026 (#542) - an Incus cluster comes with a trust token of `incus config trust add`, or
        // the manual way: the certificate a probe made for PegaProx, trusted on a member, and the server
        // certificate the admin confirmed. enrol_id keeps that certificate when the host is probed again
        const emptyIncusConfig = () => ({
            name: '', host: '', api_port: 8443, trust_token: '', manual: false, enrol_id: '', confirmed: false,
        });
        // what the admin can do something about, said in their language; the server's text follows
        const INCUS_ERROR_KEYS = {
            INCUS_TOKEN_INVALID: 'incusErrTokenInvalid', INCUS_TOKEN_REFUSED: 'incusErrTokenRefused',
            INCUS_FINGERPRINT_MISMATCH: 'incusErrFingerprint', INCUS_UNTRUSTED: 'incusErrUntrusted',
            INCUS_VERSION_TOO_OLD: 'incusErrVersionTooOld', INCUS_UNSUPPORTED_SERVER: 'incusErrNotIncus',
            INCUS_BAD_HOST: 'incusErrBadHost', INCUS_ENROL_EXPIRED: 'incusErrEnrolExpired',
            INCUS_UNREACHABLE: 'incusErrUnreachable', INCUS_TIMEOUT: 'incusErrUnreachable', INCUS_TLS: 'incusErrTls',
            INCUS_CERT_CHANGED: 'incusErrCertChanged', cluster_already_added: 'incusErrAddedAlready',
        };
        function incusErrorText(t, body) {
            const b = body || {};
            const key = INCUS_ERROR_KEYS[b.code];
            // LW Dec 2026 - a code with a headline of its own (CLUSTER_CHANGED, INCUS_ROTATE_BUSY) has it, and a refusal that
            // may have left the certificate it made trusted in Incus names it for the CLI (incus_certificate_left)
            const said = !key ? PegaProxApiErrors.coded(b, t, t('connectionFailed')) : b.error ? `${t(key)} (${b.error})` : t(key);
            const left = typeof b.incus_certificate_left === 'string' && b.incus_certificate_left ? b.incus_certificate_left : '';
            return left ? `${said} ${incusT(t, 'incusCertLeft', { fingerprint: left })}` : said;
        }
        // the body of the add or re-configure; null while the manual way is not confirmed or no token is there
        function incusClusterBody(cfg, probe, reconfigure) {
            const body = { cluster_type: 'incus', name: cfg.name.trim(), host: cfg.host.trim(), api_port: cfg.api_port };
            if (cfg.manual && !reconfigure) {
                const seen = probe && probe.answer;
                if (!seen || !cfg.confirmed) return null;
                return { ...body, enrol_id: seen.enrol_id, server_fingerprint: seen.fingerprint };
            }
            const token = cfg.trust_token.trim();
            if (!token) return reconfigure ? body : null;
            return { ...body, trust_token: token };
        }

        // LW Dec 2026 - a Proxmox VE cluster behind a reverse proxy (via_proxy): what the server refuses
        // and what it warns of, in the admin's language and never as the bare code
        const CLUSTER_PROXY_REFUSALS = { PROXY_NEEDS_ADMIN: 'clusterProxyNeedsAdmin', PROXY_PVE_ONLY: 'clusterProxyPveOnly' };
        function clusterProxyRefusal(t, body) {
            const b = body || {};
            const key = CLUSTER_PROXY_REFUSALS[b.error_code] || CLUSTER_PROXY_REFUSALS[b.code];
            return key ? t(key) : '';
        }
        // the add and the re-configure answer it in warnings (a code, or an object with one) or as warning_code
        function clusterProxyUnverified(body) {
            const b = body || {};
            const listed = Array.isArray(b.warnings) ? b.warnings.map(w => (w && typeof w === 'object' ? w.code : w)) : [];
            return b.warning_code === 'PROXY_TLS_UNVERIFIED' || listed.includes('PROXY_TLS_UNVERIFIED');
        }

        // LW Oct 2026 (#1136) - the root password of single nodes, for clusters whose nodes do
        // not share one. Each save, clear and check is a request of its own, apart from the
        // dialog's submit. The value goes out and never comes back.
        const NODE_CRED_LOGIN_OK = ['OK', 'SUDO_REFUSED'];
        function NodeCredentialsSection({ clusterId, focus = false }) {
            const { t } = useTranslation();
            const { haReadOnly } = useAuth();
            const [open, setOpen] = useState(!!focus);
            const [info, setInfo] = useState(null);
            const [error, setError] = useState('');
            const [notice, setNotice] = useState('');
            const [drafts, setDrafts] = useState({});
            const [busy, setBusy] = useState('');
            const [checking, setChecking] = useState(false);
            const boxRef = useRef(null);
            const scrolled = useRef(false);

            const call = async (path, options = {}) => {
                try {
                    return await fetch(`${API_URL}/clusters/${encodeURIComponent(clusterId)}/node-credentials${path}`, {
                        ...options, credentials: 'include',
                        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
                    });
                } catch (e) {
                    return null;
                }
            };
            const bodyOf = async (res) => (res ? await res.json().catch(() => ({})) : {});

            const load = async () => {
                const res = await call('');
                const body = await bodyOf(res);
                if (res && res.ok) { setInfo(body); setError(''); }
                else setError(body.error || t('nodeCredsLoadFailed'));
            };
            useEffect(() => { if (open) load(); }, [open, clusterId]);
            useEffect(() => {
                // the notice after adding a cluster leads here: show the section, once
                if (focus && info && boxRef.current && !scrolled.current) {
                    scrolled.current = true;
                    boxRef.current.scrollIntoView({ block: 'start' });
                }
            }, [focus, info]);

            const save = async (node) => {
                const value = drafts[node] || '';
                if (!value || busy) return;
                setBusy(node); setNotice(''); setError('');
                const res = await call(`/${encodeURIComponent(node)}`, { method: 'PUT', body: JSON.stringify({ password: value }) });
                const body = await bodyOf(res);
                if (res && res.ok) {
                    setDrafts(d => ({ ...d, [node]: '' }));
                    setNotice(t('nodeCredsSaved').replace('{node}', node));
                    // try the new password on that node right away, so the state says whether it works
                    await call('/check', { method: 'POST', body: JSON.stringify({ nodes: [node] }) });
                    await load();
                } else setError(body.error || t('saveFailed'));
                setBusy('');
            };
            const clear = async (node) => {
                if (busy) return;
                setBusy(node); setNotice(''); setError('');
                const res = await call(`/${encodeURIComponent(node)}`, { method: 'DELETE' });
                const body = await bodyOf(res);
                if (res && res.ok) {
                    setNotice(t('nodeCredsCleared').replace('{node}', node));
                    await load();
                } else setError(body.error || t('saveFailed'));
                setBusy('');
            };
            const check = async () => {
                setChecking(true); setNotice(''); setError('');
                const res = await call('/check', { method: 'POST', body: '{}' });
                const body = await bodyOf(res);
                if (res && res.ok) {
                    if (!(body.refused || []).length) setNotice(t('nodeCredsCheckDone'));
                    await load();
                } else setError(body.error || t('connCheckFailed'));
                setChecking(false);
            };

            const when = (iso) => (iso ? new Date(iso).toLocaleString() : '');
            const via = (c) => c === 'node' ? t('nodeCredsViaOwn') : c === 'cluster' ? t('nodeCredsViaCluster') : c === 'key' ? t('connCheckSshKey') : '';
            const stateOf = (n) => {
                if (n.last_check && n.last_check.code === 'AUTH_REFUSED') return ['refused', t('nodeCredsStateRefused'), 'bg-red-500/10 text-red-400 border-red-500/30'];
                if (n.has_password) return ['own', t('nodeCredsStateOwn'), 'bg-blue-500/10 text-blue-400 border-blue-500/30'];
                return ['cluster', t('nodeCredsStateCluster'), 'bg-gray-500/10 text-gray-400 border-gray-500/30'];
            };
            const nodes = (info && info.nodes) || [];
            const refusedCount = nodes.filter(n => n.last_check && n.last_check.code === 'AUTH_REFUSED').length;

            return (
                <div ref={boxRef} data-node-creds={clusterId} className="pt-4 border-t border-proxmox-border">
                    <button type="button" onClick={() => setOpen(!open)}
                        className="flex items-center gap-2 text-sm text-gray-400 hover:text-white transition-colors">
                        <Icons.ChevronRight className={`w-3 h-3 transform transition-transform ${open ? 'rotate-90' : ''}`} />
                        {t('nodeCredsTitle')}
                        {refusedCount > 0 && <span className="text-xs px-1.5 py-0.5 rounded bg-red-500/10 text-red-400">{refusedCount}</span>}
                    </button>
                    {open && (
                        <div className="mt-4 space-y-3 p-4 bg-proxmox-dark/50 rounded-lg">
                            <p className="text-xs text-gray-400">{t('nodeCredsIntro')}</p>
                            {info && info.ssh_disabled && <p className="text-xs text-yellow-300">{t('nodeCredsSshOff')}</p>}
                            {info && info.token_auth && <p className="text-xs text-gray-400">{t('nodeCredsTokenHint')}</p>}
                            {info && info.ssh_key && <p className="text-xs text-gray-400">{t('nodeCredsKeyFirst')}</p>}
                            {error && <div className="p-2 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-300">{error}</div>}
                            {notice && <div className="p-2 rounded-lg bg-green-500/10 border border-green-500/30 text-xs text-green-400">{notice}</div>}
                            {!info && !error && <span className="inline-flex animate-spin text-gray-500"><Icons.Loader /></span>}
                            {info && !nodes.length && <p className="text-xs text-gray-500">{t('nodeCredsNoNodes')}</p>}
                            {nodes.map(n => {
                                const [state, label, cls] = stateOf(n);
                                const works = n.last_check && NODE_CRED_LOGIN_OK.includes(n.last_check.code);
                                return (
                                    <div key={n.node} data-node-cred={n.node} data-node-cred-state={state}
                                        className="p-3 rounded-lg border border-proxmox-border bg-proxmox-card space-y-2">
                                        <div className="flex flex-wrap items-center gap-2">
                                            <span className="font-mono text-sm text-white">{n.node}</span>
                                            {n.address && <span className="font-mono text-xs text-gray-500">{n.address}</span>}
                                            <span className={`text-xs px-1.5 py-0.5 rounded border ${cls}`}>{label}</span>
                                            {works && <span className="text-xs text-green-400">{t('nodeCredsStateOk')}</span>}
                                            {n.online === false && <span className="text-xs text-gray-500">{t('nodeCredsOffline')}</span>}
                                        </div>
                                        {n.has_password && n.updated_by && (
                                            <div className="text-xs text-gray-500">{t('nodeCredsSetBy').replace('{user}', n.updated_by).replace('{time}', when(n.updated_at))}</div>
                                        )}
                                        {n.last_check && (
                                            <div className="text-xs text-gray-500">
                                                {t('nodeCredsCheckedAt').replace('{time}', when(n.last_check.checked_at))}
                                                {n.last_check.credential ? ` - ${via(n.last_check.credential)}` : ''}
                                                {n.last_check.code && !works ? ` - ${n.last_check.code}` : ''}
                                            </div>
                                        )}
                                        {!haReadOnly && (
                                            <div className="flex gap-2">
                                                <input type="password" autoComplete="new-password" value={drafts[n.node] || ''}
                                                    maxLength={(info && info.max_length) || 256}
                                                    onChange={e => setDrafts(d => ({ ...d, [n.node]: e.target.value }))}
                                                    onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); save(n.node); } }}
                                                    placeholder={t('nodeCredsPlaceholder')}
                                                    className="flex-1 min-w-0 px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm placeholder-gray-500 focus:outline-none focus:border-proxmox-orange" />
                                                <button type="button" onClick={() => save(n.node)} disabled={!!busy || !drafts[n.node]}
                                                    className="px-3 py-2 rounded-lg text-sm font-medium bg-proxmox-orange hover:bg-orange-600 text-white disabled:opacity-50">
                                                    {t('save')}
                                                </button>
                                                {n.has_password && (
                                                    <button type="button" onClick={() => clear(n.node)} disabled={!!busy}
                                                        className="px-3 py-2 rounded-lg text-sm bg-proxmox-dark border border-proxmox-border text-gray-300 hover:bg-proxmox-hover disabled:opacity-50">
                                                        {t('nodeCredsClear')}
                                                    </button>
                                                )}
                                            </div>
                                        )}
                                    </div>
                                );
                            })}
                            {!haReadOnly && nodes.length > 0 && (
                                <button type="button" onClick={check} disabled={checking}
                                    className="flex items-center gap-2 px-3 py-2 rounded-lg text-sm bg-proxmox-dark border border-proxmox-border text-gray-300 hover:bg-proxmox-hover disabled:opacity-50">
                                    {checking ? <span className="inline-flex animate-spin"><Icons.Loader /></span> : <Icons.Activity />}
                                    {checking ? t('nodeCredsChecking') : t('nodeCredsCheck')}
                                </button>
                            )}
                        </div>
                    )}
                </div>
            );
        }

        // LW Oct 2026 (#1136) - opens right after a cluster was added. The server tries the login
        // on every node in the background; a node that refuses it gets its own password here,
        // without a trip through Re-configure first. Every node fine: it says so and goes.
        function NodeLoginsAfterAddModal({ cluster, onClose }) {
            const { t } = useTranslation();
            const [phase, setPhase] = useState('checking');   // checking | refused | ok | slow
            const [count, setCount] = useState(0);
            useEffect(() => {
                let stop = false;
                (async () => {
                    for (let i = 0; i < 30; i++) {
                        await new Promise(r => setTimeout(r, 2000));
                        if (stop) return;
                        let body = null;
                        try {
                            const r = await fetch(`${API_URL}/clusters/${encodeURIComponent(cluster.id)}/node-credentials`, {
                                credentials: 'include', headers: { 'X-Requested-With': 'XMLHttpRequest' } });
                            if (r.ok) body = await r.json();
                        } catch (e) { body = null; }
                        if (stop) return;
                        // done once every node that is up has a result
                        const due = ((body && body.nodes) || []).filter(n => n.online !== false);
                        if (!due.length || due.some(n => !n.last_check)) continue;
                        const refused = due.filter(n => n.last_check.code === 'AUTH_REFUSED').length;
                        setCount(refused);
                        setPhase(refused ? 'refused' : 'ok');
                        return;
                    }
                    if (!stop) setPhase('slow');
                })();
                return () => { stop = true; };
            }, [cluster.id]);
            useEffect(() => {
                if (phase !== 'ok') return;
                const tm = setTimeout(onClose, 4000);
                return () => clearTimeout(tm);
            }, [phase]);

            return (
                <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50 p-4"
                    data-node-logins={cluster.id} data-node-logins-phase={phase}>
                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-2xl max-h-[90vh] overflow-y-auto p-6 space-y-4">
                        <div className="flex items-center justify-between gap-4">
                            <h2 className="text-lg font-semibold text-white">{t('nodeLoginsTitle').replace('{cluster}', cluster.name || '')}</h2>
                            <button type="button" onClick={onClose} className="p-1 rounded-lg hover:bg-proxmox-hover text-gray-400">
                                <Icons.X className="w-5 h-5" />
                            </button>
                        </div>
                        {phase === 'checking' && (
                            <div className="flex items-center gap-2 text-sm text-gray-300">
                                <span className="inline-flex animate-spin"><Icons.Loader /></span>{t('nodeLoginsChecking')}
                            </div>
                        )}
                        {phase === 'ok' && (
                            <div className="p-3 rounded-lg bg-green-500/10 border border-green-500/30 text-sm text-green-400">{t('nodeLoginsAllOk')}</div>
                        )}
                        {phase === 'refused' && (
                            <div className="p-3 rounded-lg bg-yellow-500/10 border border-yellow-500/30 text-sm text-yellow-300">{t('nodeLoginsRefused').replace('{count}', count)}</div>
                        )}
                        {phase === 'slow' && <p className="text-sm text-gray-400">{t('nodeLoginsSlow')}</p>}
                        {(phase === 'refused' || phase === 'slow') && <NodeCredentialsSection clusterId={cluster.id} focus={true} />}
                        <div className="flex justify-end">
                            <button type="button" onClick={onClose}
                                className="px-4 py-2 rounded-lg text-sm bg-proxmox-dark border border-proxmox-border text-gray-300 hover:bg-proxmox-hover">
                                {phase === 'refused' ? t('nodeLoginsLater') : t('close')}
                            </button>
                        </div>
                    </div>
                </div>
            );
        }

        // LW Oct 2026 - least privilege. The server builds the role from the privilege table of
        // the connection check (GET /api/pve-role-recipe); here the admin picks the optional
        // features, the release and token or account, and copies the commands.
        const PVE_ROLE_FEATURES = {
            uploads: 'connCheckFeatUploads', nodeConfig: 'connCheckFeatNodeConfig', nodePower: 'connCheckFeatNodePower',
            syslog: 'connCheckFeatSyslog', sdn: 'connCheckFeatSdn', mappings: 'connCheckFeatMappings',
            replication: 'connCheckFeatReplication', haConfig: 'connCheckFeatHaConfig',
            remoteMigration: 'connCheckFeatRemoteMigration', esxiWindows: 'connCheckFeatEsxiWindows',
        };
        const PVE_ROLE_NEEDS = { ssh: 'pveRoleNeedSsh', root_pam: 'pveRoleNeedRoot', password_login: 'pveRoleNeedPassword' };
        // the features of GET /api/clusters/<id>/capabilities, and why one is not there
        const CAPAB_FEATURES = {
            consoles: 'capabFeatConsoles', guestTerminal: 'capabFeatGuestTerminal', nodeShell: 'capabFeatNodeShell',
            rollingUpdates: 'capabFeatRollingUpdates', smbios: 'capabFeatSmbios', customScripts: 'capabFeatCustomScripts',
            hardening: 'capabFeatHardening', haAgents: 'capabFeatHaAgents', mappings: 'capabFeatMappings',
            rawDevices: 'capabFeatRawDevices', cephOsd: 'capabFeatCephOsd', backups: 'capabFeatBackups',
            replication: 'capabFeatReplication', crossCluster: 'capabFeatCrossCluster', siteRecovery: 'capabFeatSiteRecovery',
            nodeCredentials: 'capabFeatNodeCredentials', transferCheck: 'capabFeatTransferCheck',
            fileRestoreVm: 'capabFeatFileRestoreVm', fileRestoreCt: 'capabFeatFileRestoreCt', esxiMigration: 'capabFeatEsxiMigration',
            esxiWindows: 'capabFeatEsxiWindows',
        };
        const CAPAB_NEEDS = {
            not_checked: 'capabNeedNotChecked', not_connected: 'capabNeedNotConnected', priv_unread: 'capabNeedPrivUnread', ssh_disabled: 'capabNeedSshDisabled',
            ssh_no_credentials: 'capabNeedSshNoCredentials', ssh_some_nodes: 'capabNeedSshSomeNodes', ssh_password: 'capabNeedSshPassword',
            token_login: 'capabNeedTokenLogin', no_password: 'capabNeedNoPassword', root_token: 'capabNeedRootToken',
            root_only: 'capabNeedRootOnly', root_password: 'capabNeedRootPassword', root_unknown: 'capabNeedRootUnknown',
        };
        const CAPAB_TONE = {
            yes: { icon: 'CheckCircle', cls: 'text-green-400', key: 'capabStatusYes' },
            partial: { icon: 'AlertTriangle', cls: 'text-yellow-400', key: 'capabStatusPartial' },
            no: { icon: 'XCircle', cls: 'text-red-400', key: 'capabStatusNo' },
            unknown: { icon: 'Info', cls: 'text-gray-500', key: 'capabStatusUnknown' },
        };

        function PveRoleRecipe() {
            const { t } = useTranslation();
            const [pve, setPve] = useState(9);
            const [via, setVia] = useState('token');
            const [picked, setPicked] = useState(Object.keys(PVE_ROLE_FEATURES));
            const [recipe, setRecipe] = useState(null);
            const [error, setError] = useState('');
            const [copied, setCopied] = useState(false);

            useEffect(() => {
                let stop = false;
                const q = `features=${encodeURIComponent(picked.join(','))}&pve=${pve}`;
                fetch(`${API_URL}/pve-role-recipe?${q}`, { credentials: 'include', headers: { 'X-Requested-With': 'XMLHttpRequest' } })
                    .then(async r => {
                        const body = await r.json().catch(() => ({}));
                        if (stop) return;
                        if (r.ok) { setRecipe(body); setError(''); }
                        else setError(body.error || t('pveRoleLoadFailed'));
                    })
                    .catch(() => { if (!stop) setError(t('pveRoleLoadFailed')); });
                return () => { stop = true; };
            }, [pve, picked.join(',')]);

            const toggle = (f) => setPicked(p => p.includes(f) ? p.filter(x => x !== f) : [...p, f]);
            const lines = recipe ? (recipe.commands[via] || []) : [];
            const copy = async () => {
                try {
                    await navigator.clipboard.writeText(lines.join('\n') + '\n');
                    setCopied(true);
                    setTimeout(() => setCopied(false), 2000);
                } catch (e) { setCopied(false); }
            };
            const tab = (on) => `px-3 py-1.5 rounded-lg text-xs font-medium border ${on ? 'bg-orange-500/20 text-orange-400 border-orange-500/40' : 'bg-proxmox-dark text-gray-400 border-proxmox-border hover:text-white'}`;

            return (
                <div data-pve-role className="space-y-3">
                    <p className="text-xs text-gray-400">{t('pveRoleIntro')}</p>
                    <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs text-gray-500">{t('pveRoleRelease')}</span>
                        {[9, 8].map(v => (
                            <button type="button" key={v} data-pve-release={v} onClick={() => setPve(v)} className={tab(pve === v)}>PVE {v}</button>
                        ))}
                        <span className="mx-1 text-gray-600">|</span>
                        <button type="button" data-pve-via="token" onClick={() => setVia('token')} className={tab(via === 'token')}>{t('pveRoleViaToken')}</button>
                        <button type="button" data-pve-via="account" onClick={() => setVia('account')} className={tab(via === 'account')}>{t('pveRoleViaAccount')}</button>
                    </div>
                    {recipe && <div className="text-xs text-gray-400">{t('pveRoleCore').replace('{n}', String(recipe.core.privileges.length))}</div>}
                    <div>
                        <div className="text-xs font-semibold uppercase tracking-wider text-gray-500 mb-1">{t('pveRoleOptional')}</div>
                        <div className="grid grid-cols-2 gap-1">
                            {Object.keys(PVE_ROLE_FEATURES).map(f => {
                                const privs = ((recipe && recipe.optional.find(o => o.feature === f)) || {}).privileges || [];
                                return (
                                    <label key={f} className="flex items-start gap-2 text-xs text-gray-300 cursor-pointer" title={privs.join(', ')}>
                                        <input type="checkbox" data-pve-feature={f} checked={picked.includes(f)} onChange={() => toggle(f)} className="mt-0.5" />
                                        <span>{t(PVE_ROLE_FEATURES[f])}</span>
                                    </label>
                                );
                            })}
                        </div>
                    </div>
                    {error && <div className="p-2 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-300">{error}</div>}
                    {recipe && (
                        <div className="space-y-2">
                            <div className="flex justify-end">
                                <button type="button" onClick={copy}
                                    className="px-2 py-1 rounded text-xs bg-proxmox-card border border-proxmox-border text-gray-300 hover:text-white flex items-center gap-1">
                                    {copied ? <Icons.Check className="w-3 h-3" /> : <Icons.Copy className="w-3 h-3" />}
                                    {copied ? t('pveRoleCopied') : t('pveRoleCopy')}
                                </button>
                            </div>
                            <pre data-pve-commands={via} className="p-3 rounded-lg bg-proxmox-dark border border-proxmox-border text-xs font-mono text-gray-200 whitespace-pre-wrap break-all">{lines.join('\n')}</pre>
                            <p className="text-xs text-gray-400">
                                {via === 'token' ? t('pveRoleThenToken').replace('{user}', recipe.token_id) : t('pveRoleThenAccount').replace('{user}', recipe.user)}
                            </p>
                            <p className="text-xs text-gray-500">{t('pveRoleUpdate')} <span className="font-mono break-all">{recipe.commands.update_role}</span></p>
                            <div className="p-3 rounded-lg bg-yellow-500/10 border border-yellow-500/30 space-y-1">
                                <div className="text-xs font-medium text-yellow-300">{t('pveRoleNotByRole')}</div>
                                {recipe.not_by_role.map(n => (
                                    <div key={n.need} data-pve-not-by-role={n.need} className="text-xs text-yellow-200/80">
                                        {t(PVE_ROLE_NEEDS[n.need] || n.need).replace('{features}', n.features.map(f => t(CAPAB_FEATURES[f] || f)).join(', '))}
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}
                </div>
            );
        }

        // LW Oct 2026 - per feature of PegaProx, whether it works with this cluster's connection
        // and what it still needs. The server answers from the last connection check; refreshKey
        // changes after a new one.
        function ClusterCapabilities({ clusterId, refreshKey = '' }) {
            const { t } = useTranslation();
            const [data, setData] = useState(null);
            const [error, setError] = useState('');
            const [loading, setLoading] = useState(false);

            const load = async (refresh) => {
                setLoading(true);
                try {
                    const r = await fetch(`${API_URL}/clusters/${encodeURIComponent(clusterId)}/capabilities${refresh ? '?refresh=1' : ''}`, {
                        credentials: 'include', headers: { 'X-Requested-With': 'XMLHttpRequest' } });
                    const body = await r.json().catch(() => ({}));
                    if (r.ok) { setData(body); setError(''); }
                    else setError(body.error || t('capabLoadFailed'));
                } catch (e) {
                    setError(t('capabLoadFailed'));
                }
                setLoading(false);
            };
            useEffect(() => { load(false); }, [clusterId, refreshKey]);

            const needText = (n) => {
                if (n.code === 'priv') {
                    return t(n.partial ? 'capabNeedPrivPartial' : 'capabNeedPriv')
                        .replace('{privs}', (n.privs || []).join(' / ')).replace('{path}', n.path || '/');
                }
                return t(CAPAB_NEEDS[n.code] || n.code).replace('{nodes}', (n.nodes || []).join(', ') || '-');
            };
            const login = data && data.login;
            const loginKind = login ? (login.type === 'api_token' ? t('capabLoginToken') : login.type === 'minted_token' ? t('capabLoginMinted') : t('capabLoginPassword')) : '';
            const privs = data && data.privileges;

            return (
                <div data-capabilities={clusterId} className="space-y-2">
                    <p className="text-xs text-gray-400">{t('capabIntro')}</p>
                    {error && <div className="p-2 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-300">{error}</div>}
                    {!data && !error && <span className="inline-flex animate-spin text-gray-500"><Icons.Loader /></span>}
                    {login && (
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                            <span className="px-2 py-0.5 rounded bg-proxmox-dark border border-proxmox-border text-gray-300">
                                {t('capabLogin').replace('{user}', login.token_id || login.user || '-')} - {loginKind}
                            </span>
                            <span className="px-2 py-0.5 rounded bg-proxmox-dark border border-proxmox-border text-gray-300">{login.ssh_key ? t('capabSshKey') : t('capabNoSshKey')}</span>
                            {login.ssh_disabled && <span className="px-2 py-0.5 rounded bg-yellow-500/10 border border-yellow-500/30 text-yellow-300">{t('capabSshOff')}</span>}
                            {login.node_passwords > 0 && <span className="px-2 py-0.5 rounded bg-proxmox-dark border border-proxmox-border text-gray-300">{t('capabNodePasswords').replace('{n}', String(login.node_passwords))}</span>}
                        </div>
                    )}
                    {privs && (
                        <div className="flex flex-wrap items-center gap-2 text-xs text-gray-500">
                            <span>{privs.state === 'read' && privs.checked_at ? t('capabPrivAt').replace('{time}', new Date(privs.checked_at).toLocaleString()) : t('capabPrivNotRead')}</span>
                            <button type="button" onClick={() => load(true)} disabled={loading}
                                className="flex items-center gap-1 text-gray-400 hover:text-white disabled:opacity-50">
                                <Icons.RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} />{t('capabRefresh')}
                            </button>
                        </div>
                    )}
                    {data && (
                        <div className="divide-y divide-proxmox-border border border-proxmox-border rounded-lg">
                            {data.features.map(f => {
                                const tone = CAPAB_TONE[f.status] || CAPAB_TONE.unknown;
                                const Icon = Icons[tone.icon];
                                return (
                                    <div key={f.id} data-cap={f.id} data-cap-status={f.status} className="flex gap-3 px-3 py-2">
                                        <Icon className={`w-4 h-4 mt-0.5 flex-shrink-0 ${tone.cls}`} />
                                        <div className="min-w-0 flex-1">
                                            <div className="flex flex-wrap items-center gap-2 text-sm">
                                                <span>{t(CAPAB_FEATURES[f.id] || f.id)}</span>
                                                <span className={`text-xs ${tone.cls}`}>{t(tone.key)}</span>
                                                {f.via === 'ssh' && <span className="text-xs px-1.5 py-0.5 rounded bg-proxmox-dark border border-proxmox-border text-gray-400">SSH</span>}
                                            </div>
                                            {f.needs.map((n, i) => (
                                                <div key={i} className="text-xs text-gray-400">{needText(n)}</div>
                                            ))}
                                        </div>
                                    </div>
                                );
                            })}
                        </div>
                    )}
                </div>
            );
        }

        // LW Dec 2026 (#542) - the manual way of adding an Incus cluster: the certificate the server
        // presents, to compare, and the one PegaProx made, to trust on a member. probe is null,
        // {busy}, {error} or {answer} of POST /api/clusters/incus/probe
        function IncusManualPanel({ probe, onProbe, confirmed, onConfirm }) {
            const { t } = useTranslation();
            const [copied, setCopied] = useState(false);
            const seen = probe && probe.answer;
            const busy = !!(probe && probe.busy);
            useEffect(() => { setCopied(false); }, [seen && seen.client_certificate]);
            const copy = () => {
                if (!seen || !navigator.clipboard) return;
                navigator.clipboard.writeText(seen.client_certificate).then(() => setCopied(true), () => {});
            };
            const codeCls = 'block mt-1 p-2 bg-proxmox-darker border border-proxmox-border rounded text-xs font-mono text-gray-200 break-all select-all';
            return (
                <div className="mt-4 space-y-3 p-4 bg-proxmox-dark/50 rounded-lg" data-incus-manual="">
                    <p className="text-xs text-gray-400">{t('incusManualIntro')}</p>
                    <button type="button" data-incus-probe="" onClick={onProbe} disabled={busy}
                        className="flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium bg-purple-500/20 text-purple-300 border border-purple-500/40 hover:bg-purple-500/30 transition-colors disabled:opacity-50 disabled:cursor-not-allowed">
                        {busy ? <Icons.Loader className="w-3.5 h-3.5 animate-spin" /> : <Icons.Shield className="w-3.5 h-3.5" />}
                        {busy ? t('incusProbing') : seen ? t('incusProbeAgain') : t('incusProbe')}
                    </button>
                    {probe && probe.error && (
                        <div className="p-2 bg-red-500/10 border border-red-500/30 rounded text-red-400 text-xs" data-incus-probe-error="">{probe.error}</div>
                    )}
                    {seen && (<>
                        <div data-incus-server-cert="">
                            <div className="text-xs font-medium text-gray-300">{t('incusServerCert')}</div>
                            <code className={codeCls} data-incus-fingerprint="">{seen.fingerprint}</code>
                            {(seen.subject || seen.not_after) && (
                                <p className="mt-1 text-xs text-gray-500">
                                    {t('incusServerCertWho').replace('{subject}', seen.subject || '-').replace('{date}', seen.not_after ? fmtDate(seen.not_after) : '-')}
                                </p>
                            )}
                            <p className="mt-1 text-xs text-gray-500">{t('incusCompareHint')}</p>
                            <code className={codeCls}>incus info | grep certificate_fingerprint</code>
                        </div>
                        <div data-incus-client-cert="">
                            <div className="flex items-center justify-between gap-2">
                                <span className="text-xs font-medium text-gray-300">{t('incusPegaproxCert')}</span>
                                <button type="button" onClick={copy} data-incus-copy=""
                                    className="flex items-center gap-1 text-xs text-gray-400 hover:text-white transition-colors">
                                    {copied ? <Icons.Check className="w-3 h-3" /> : <Icons.Copy className="w-3 h-3" />}
                                    {copied ? t('copied') : t('copy')}
                                </button>
                            </div>
                            <textarea readOnly value={seen.client_certificate || ''} rows={4} spellCheck={false} data-incus-client-pem=""
                                className="w-full mt-1 px-3 py-2 bg-proxmox-darker border border-proxmox-border rounded text-xs font-mono text-gray-300" />
                            <p className="mt-1 text-xs text-gray-500">{t('incusPegaproxCertHint')}</p>
                            <code className={codeCls}>incus config trust add-certificate pegaprox.crt</code>
                        </div>
                        <div data-incus-auth={seen.auth === 'trusted' ? 'trusted' : 'untrusted'}
                            className={`p-2 rounded text-xs border ${seen.auth === 'trusted' ? 'bg-green-500/10 border-green-500/30 text-green-400' : 'bg-yellow-500/10 border-yellow-500/30 text-yellow-300/80'}`}>
                            {seen.auth === 'trusted'
                                ? t('incusTrusted').replace('{name}', seen.server_name || '-').replace('{version}', seen.server_version || '-')
                                : t('incusNotTrusted')}
                        </div>
                        <label className="flex items-start gap-2 text-xs text-gray-300 cursor-pointer">
                            <input type="checkbox" data-incus-confirm="" className="mt-0.5" checked={!!confirmed} onChange={e => onConfirm(e.target.checked)} />
                            <span>{t('incusConfirmFingerprint')}</span>
                        </label>
                    </>)}
                </div>
            );
        }

        // onEsxi: Corporate Redesigned adds an ESXi host in its own connection dialog (cr_esxi_source.js), the ESXi tab opens it
        // LW Dec 2026 - one state and four parts: the type, the connection, the login and the advanced settings.
        // Modern draws them here, Corporate Redesigned in its own kit (CrAddClusterDialog below). The Cloud shell
        // mounts no add dialog at all, so it shows what it showed before
        function AddClusterModal({ isOpen, onClose, onSubmit, onAddPBS, onAddVMware, onEsxi, loading, error, initialType = 'proxmox', reconfigureConfig = null }) {
            const { t } = useTranslation();
            const { isCorporate } = useLayout();
            const { isAdmin } = useAuth();
            const [connectionType, setConnectionType] = useState(initialType);

            // Sync with initialType when modal opens with different type
            useEffect(() => {
                if (isOpen && initialType === 'vmware' && onEsxi && !reconfigureConfig) { onEsxi(); return; }
                if (isOpen) setConnectionType(initialType);
                // #256: pre-fill config for re-configure
                if (isOpen && reconfigureConfig) {
                    setConnectionType(reconfigureConfig.cluster_type || 'proxmox');
                    const rc = reconfigureConfig;
                    if (rc.cluster_type === 'xcpng') {
                        setXcpConfig(prev => ({ ...prev, name: rc.name || '', host: rc.host || '', user: rc.user || '', pass: '', ssl_verification: rc.ssl_verification || false, migration_threshold: rc.migration_threshold || 20, check_interval: rc.check_interval || 300, auto_migrate: rc.auto_migrate || false, dry_run: rc.dry_run || false }));
                    } else if (rc.cluster_type === 'incus') {
                        // the certificate stays; a token typed here enrols PegaProx anew
                        setIncusConfig({ ...emptyIncusConfig(), name: rc.name || '', host: rc.host || '', api_port: rc.api_port || 8443 });
                    } else {
                        // #762 — carry EVERY persisted cluster setting into the reconfigure form, not
                        // just this subset. The omitted toggles (HA, ProxLB tags, predictive balancing +
                        // its weights/baseline) started at their defaults, so hitting Re-configure quietly
                        // switched them back off. The list GET already returns all of these.
                        setConfig(prev => ({ ...prev, name: rc.name || '', host: rc.host || '', api_port: rc.api_port || 8006, node_ui_suffix: rc.node_ui_suffix || '', user: rc.user || '', pass: '', ssl_verification: rc.ssl_verification || false, migration_threshold: rc.migration_threshold || 20, migration_tolerance: rc.migration_tolerance || 10, check_interval: rc.check_interval || 300, auto_migrate: rc.auto_migrate || false, balance_containers: rc.balance_containers || false, balance_local_disks: rc.balance_local_disks || false, dry_run: rc.dry_run || false, ssh_user: rc.ssh_user || '', ssh_key: '', ssh_key_remove: false, ssh_disabled: rc.ssh_disabled || false, ha_enabled: rc.ha_enabled || false, proxlb_tags_enabled: rc.proxlb_tags_enabled || false, proxlb_pins_auto_migrate: rc.proxlb_pins_auto_migrate === true, proxlb_pins_strict: rc.proxlb_pins_strict === true, predictive_balancing: rc.predictive_balancing || false, predictive_threshold: rc.predictive_threshold || 75, balance_cpu_weight: rc.balance_cpu_weight || 1.0, balance_mem_weight: rc.balance_mem_weight || 1.0, balance_io_weight: rc.balance_io_weight || 0.0, cpu_baseline: rc.cpu_baseline || null, via_proxy: rc.via_proxy === true }));
                        // a login other than root is easy to miss behind a closed section
                        if (rc.ssh_user) setShowSshSettings(true);
                        // and so is a reverse proxy, whose switch sits in the advanced part
                        if (rc.via_proxy === true) setShowAdvanced(true);
                    }
                }
            }, [isOpen, initialType, reconfigureConfig]);

            // Proxmox config
            const [config, setConfig] = useState(emptyProxmoxConfig);
            const [showSshSettings, setShowSshSettings] = useState(false);
            const [showRoleRecipe, setShowRoleRecipe] = useState(false);
            const [showCapabilities, setShowCapabilities] = useState(false);
            // the advanced part of every type: the balancing, the node links, notes and the reverse proxy
            const [showAdvanced, setShowAdvanced] = useState(false);

            // XCP-ng config
            const [xcpConfig, setXcpConfig] = useState(emptyXcpConfig);

            // PBS config
            const [pbsConfig, setPbsConfig] = useState(emptyPbsConfig);
            const [showPbsSshSettings, setShowPbsSshSettings] = useState(false);

            // VMware config
            const [vmwConfig, setVmwConfig] = useState(emptyVmwareConfig);

            // Incus config, and the probe of its manual way; an answer for a host typed before is dropped
            const [incusConfig, setIncusConfig] = useState(emptyIncusConfig);
            const [incusProbe, setIncusProbe] = useState(null);
            const incusProbeSeq = useRef(0);

            // Clear every form on close so a later Add does not inherit the previous
            // cluster's name, host or password, and no credential lingers in state.
            useEffect(() => {
                if (isOpen) return;
                setConfig(emptyProxmoxConfig());
                setXcpConfig(emptyXcpConfig());
                setPbsConfig(emptyPbsConfig());
                setVmwConfig(emptyVmwareConfig());
                setIncusConfig(emptyIncusConfig());
                setIncusProbe(null);
                incusProbeSeq.current++;
                setShowSshSettings(false);
                setShowPbsSshSettings(false);
                setShowRoleRecipe(false);
                setShowCapabilities(false);
                setShowAdvanced(false);
            }, [isOpen]);

            if (!isOpen) return null;

            // a new host or port is another server: what the probe saw and the confirmation go
            const moveIncus = (patch) => {
                incusProbeSeq.current++;
                setIncusProbe(null);
                setIncusConfig(c => ({ ...c, ...patch, confirmed: false }));
            };
            const probeIncus = async () => {
                const host = incusConfig.host.trim();
                if (!host) { setIncusProbe({ error: t('incusProbeNeedsHost') }); return; }
                const my = ++incusProbeSeq.current;
                setIncusProbe({ busy: true });
                setIncusConfig(c => ({ ...c, confirmed: false }));
                let res = null, body = {};
                try {
                    res = await fetch(`${API_URL}/clusters/incus/probe`, {
                        method: 'POST', credentials: 'include',
                        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
                        body: JSON.stringify({ host, api_port: incusConfig.api_port, ...(incusConfig.enrol_id ? { enrol_id: incusConfig.enrol_id } : {}) }),
                    });
                    body = await res.json().catch(() => ({}));
                } catch (err) {
                    res = null;
                }
                if (my !== incusProbeSeq.current) return;
                if (!res || !res.ok || !body.fingerprint) {
                    setIncusProbe({ error: res ? incusErrorText(t, body) : t('connectionError') });
                    return;
                }
                setIncusConfig(c => ({ ...c, enrol_id: body.enrol_id || '' }));
                setIncusProbe({ answer: body });
            };
            const incusBody = connectionType === 'incus' ? incusClusterBody(incusConfig, incusProbe, !!reconfigureConfig) : null;
            // LW Dec 2026 - a token of nothing but blanks passed `required` and the trim dropped it: the submit
            // did nothing. The field refuses it with a message, as the browser does an empty one
            const incusTokenBlank = connectionType === 'incus' && !reconfigureConfig && !incusConfig.manual
                && !!incusConfig.trust_token && !incusConfig.trust_token.trim();

            const handleSubmit = (e) => {
                e.preventDefault();
                if (connectionType === 'proxmox') onSubmit(config);
                else if (connectionType === 'xcpng') onSubmit({...xcpConfig, cluster_type: 'xcpng'});
                else if (connectionType === 'incus') { if (incusBody) onSubmit(incusBody); }
                else if (connectionType === 'pbs') onAddPBS(pbsConfig);
                else if (connectionType === 'vmware') onAddVMware(vmwConfig);
            };

            // LW Dec 2026 - the reverse proxy switch (via_proxy) is the admins', for Proxmox VE only. With the
            // certificate check off TLS ends at the proxy, and nothing verifies the way from PegaProx to it
            const proxyTlsOpen = connectionType === 'proxmox' && !!config.via_proxy && !config.ssl_verification;
            const pickType = (id) => (id === 'vmware' && onEsxi ? onEsxi() : setConnectionType(id));
            const submitBlocked = loading || (connectionType === 'incus' && incusConfig.manual && !reconfigureConfig && !incusBody);
            const submitLabel = loading ? t('connecting') : reconfigureConfig ? (t('reconfigure') || 'Re-configure')
                : connectionType === 'pbs' ? (t('addPbsServer') || 'Add Backup Server')
                : connectionType === 'vmware' ? t('addEsxiServer')
                : connectionType === 'xcpng' ? (t('addXcpngPool') || 'Add XCP-ng Pool')
                : connectionType === 'incus' ? t('addIncusCluster')
                : t('addCluster');

            if (isCorporate) {
                return (
                    <CrAddClusterDialog form={{
                        connectionType, pickType, reconfigureConfig, isAdmin, error, onClose, onSubmit: handleSubmit, submitBlocked, submitLabel,
                        config, setConfig, xcpConfig, setXcpConfig, pbsConfig, setPbsConfig, vmwConfig, setVmwConfig,
                        incusConfig, setIncusConfig, moveIncus, probeIncus, incusProbe, incusTokenBlank, proxyTlsOpen,
                        showSshSettings, setShowSshSettings, showRoleRecipe, setShowRoleRecipe, showCapabilities, setShowCapabilities,
                        showPbsSshSettings, setShowPbsSshSettings, showAdvanced, setShowAdvanced,
                    }} />
                );
            }

            const fieldCls = 'w-full px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white placeholder-gray-500 focus:outline-none transition-colors';
            const advanced = (children, flag) => (
                <AddClusterAdvanced open={showAdvanced} onToggle={() => setShowAdvanced(!showAdvanced)} flag={flag}>{children}</AddClusterAdvanced>
            );
            // that it is not recommended whenever it is on, and that TLS ends at the proxy, for whoever edits such a cluster
            const proxyUnsafeNote = connectionType === 'proxmox' && !!config.via_proxy && (
                <div data-via-proxy-unsafe="" role="status" className="flex items-start gap-2 p-3 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                    <Icons.AlertTriangle className="w-4 h-4 text-yellow-400 shrink-0 mt-0.5" />
                    <p className="text-xs text-yellow-200">{t('clusterViaProxyUnsafe')}</p>
                </div>
            );
            const proxyTlsNote = proxyTlsOpen && (
                <div data-via-proxy-tls="" role="status" className="flex items-start gap-2 p-3 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                    <Icons.AlertTriangle className="w-4 h-4 text-yellow-400 shrink-0 mt-0.5" />
                    <p className="text-xs text-yellow-200">{t('clusterViaProxyTlsOpen')}</p>
                </div>
            );

            return (
                <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop bg-black/60" onClick={onClose}>
                    <div
                        className="w-full max-w-xl bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl animate-scale-in overflow-hidden max-h-[90vh] flex flex-col"
                        onClick={e => e.stopPropagation()} data-add-cluster={connectionType}
                    >
                        <div className="p-6 border-b border-proxmox-border flex-shrink-0">
                            <h2 className="text-xl font-bold text-white">{reconfigureConfig ? (t('reconfigureCluster') || 'Re-configure Cluster') : t('addCluster')}</h2>
                            <div className="flex flex-wrap gap-2 mt-3">
                                {[
                                    { id: 'proxmox', label: 'Proxmox VE', icon: Icons.Server, active: 'bg-orange-500/20 text-orange-400 border-orange-500/40', inactive: 'bg-proxmox-dark text-gray-500 border-transparent hover:text-gray-300 hover:border-proxmox-border' },
                                    { id: 'xcpng', label: 'XCP-ng (TP)', icon: Icons.Cpu, active: 'bg-cyan-500/20 text-cyan-400 border-cyan-500/40', inactive: 'bg-proxmox-dark text-gray-500 border-transparent hover:text-gray-300 hover:border-proxmox-border' },
                                    { id: 'pbs', label: 'PBS', icon: Icons.Shield, active: 'bg-blue-500/20 text-blue-400 border-blue-500/40', inactive: 'bg-proxmox-dark text-gray-500 border-transparent hover:text-gray-300 hover:border-proxmox-border' },
                                    { id: 'vmware', label: 'ESXi', icon: Icons.Cloud, active: 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40', inactive: 'bg-proxmox-dark text-gray-500 border-transparent hover:text-gray-300 hover:border-proxmox-border' },
                                    { id: 'incus', label: 'Incus (Tech Preview)', icon: Icons.Container, active: 'bg-purple-500/20 text-purple-400 border-purple-500/40', inactive: 'bg-proxmox-dark text-gray-500 border-transparent hover:text-gray-300 hover:border-proxmox-border' },
                                ].map(tab => (
                                    <button
                                        key={tab.id} data-add-tab={tab.id} type="button" aria-pressed={connectionType === tab.id}
                                        onClick={() => pickType(tab.id)}
                                        className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-all ${
                                            connectionType === tab.id ? tab.active : tab.inactive
                                        }`}
                                    >
                                        <tab.icon className="w-3.5 h-3.5" />
                                        {tab.label}
                                    </button>
                                ))}
                            </div>
                        </div>

                        {error && (
                            <div className="mx-6 mt-4 p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-red-400 text-sm flex-shrink-0">
                                {error}
                            </div>
                        )}

                        <form onSubmit={handleSubmit} className="flex flex-col flex-1 overflow-hidden">
                            <div className="p-6 space-y-6 overflow-y-auto flex-1">
                            {/* ===== PROXMOX VE FORM ===== */}
                            {connectionType === 'proxmox' && (<>
                            <AddClusterPart part="connection" icon={Icons.Globe} title={t('clusterPartConnection')}>
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('clusterName')}</label>
                                        <input type="text" value={config.name} onChange={e => setConfig({...config, name: e.target.value})} required
                                            className={`${fieldCls} focus:border-proxmox-orange`} placeholder="Production Cluster" />
                                    </div>
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('host')}</label>
                                        <input type="text" value={config.host} onChange={e => setConfig({...config, host: e.target.value})} required
                                            className={`${fieldCls} focus:border-proxmox-orange`} placeholder="proxmox.example.com" />
                                    </div>
                                    {/* MK May 2026 - the API port, 8006 unless PVE listens elsewhere. LW Dec 2026 - or the port of the
                                        reverse proxy in front of it (via_proxy, in the advanced part) */}
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('apiPort') || 'Proxmox API Port'}</label>
                                        <input type="number" value={config.api_port}
                                            onChange={e => setConfig({...config, api_port: parseInt(e.target.value) || 8006})}
                                            min="1" max="65535" className={`${fieldCls} focus:border-proxmox-orange`} placeholder="8006" />
                                        <p className="mt-1 text-xs text-gray-500">{t('clusterPortHint')}</p>
                                    </div>
                                    <div>
                                        <span className="block text-sm font-medium text-gray-300 mb-2">{t('certificate')}</span>
                                        <Toggle checked={config.ssl_verification} onChange={v => setConfig({...config, ssl_verification: v})} label={t('sslVerification')} />
                                        <p className="mt-2 text-xs text-gray-500">{t('crEsxiConnVerifyHint')}</p>
                                    </div>
                                </div>
                            </AddClusterPart>

                            <AddClusterPart part="login" icon={Icons.Key} title={t('clusterPartLogin')}>
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('username')}</label>
                                        <input type="text" value={config.user} onChange={e => setConfig({...config, user: e.target.value})} required
                                            className={`${fieldCls} focus:border-proxmox-orange`} placeholder="root@pam or user@pam!tokenid" />
                                        <p className="mt-1 text-xs text-gray-500">{t('apiTokenHint') || 'For API tokens use: user@realm!tokenid'}</p>
                                    </div>
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('passwordOrToken') || t('password')}</label>
                                        <input type="password" value={config.pass} onChange={e => setConfig({...config, pass: e.target.value})}
                                            className={`${fieldCls} focus:border-proxmox-orange`}
                                            placeholder={config.user.includes('!') ? 'Token Secret' : 'Password'} />
                                    </div>
                                </div>

                                {config.user.includes('!') && (
                                    <div className="p-4 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                                        <div className="flex items-start gap-3">
                                            <Icons.AlertTriangle className="w-5 h-5 text-yellow-400 shrink-0 mt-0.5" />
                                            <div>
                                                <p className="font-medium text-yellow-200">{t('apiTokenWarningTitle') || 'API Token Authentication'}</p>
                                                <p className="text-sm text-yellow-300/80 mt-1">{t('apiTokenWarningDesc')}</p>
                                            </div>
                                        </div>
                                    </div>
                                )}

                                {/* LW Oct 2026 - the least-privilege account or token, before the credentials are typed in */}
                                <div className="pt-4 border-t border-proxmox-border">
                                    <button type="button" data-pve-role-toggle onClick={() => setShowRoleRecipe(!showRoleRecipe)}
                                        className="flex items-center gap-2 text-sm text-gray-400 hover:text-white transition-colors">
                                        <Icons.ChevronRight className={`w-3 h-3 transform transition-transform ${showRoleRecipe ? 'rotate-90' : ''}`} />
                                        <Icons.Shield className="w-3.5 h-3.5" />
                                        {t('pveRoleShow')}
                                    </button>
                                    {showRoleRecipe && <div className="mt-4 p-4 bg-proxmox-dark/50 rounded-lg"><PveRoleRecipe /></div>}
                                </div>

                                <div className="pt-4 border-t border-proxmox-border">
                                    <button type="button" onClick={() => setShowSshSettings(!showSshSettings)}
                                        className="flex items-center gap-2 text-sm text-gray-400 hover:text-white transition-colors">
                                        <Icons.ChevronRight className={`w-3 h-3 transform transition-transform ${showSshSettings ? 'rotate-90' : ''}`} />
                                        {t('sshKeyOptional') || 'SSH Key (Optional)'}
                                    </button>
                                    {showSshSettings && (
                                        <div className="mt-4 space-y-4 p-4 bg-proxmox-dark/50 rounded-lg">
                                            <p className="text-xs text-gray-400">{t('sshKeyExplanation')}</p>
                                            <div>
                                                <label className="block text-xs text-gray-400 mb-1">{t('sshUser') || 'SSH User'}</label>
                                                <input type="text" data-ssh-user value={config.ssh_user || ''} onChange={e => setConfig({...config, ssh_user: e.target.value})}
                                                    placeholder="root" autoComplete="off" spellCheck={false}
                                                    className="w-full px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-proxmox-orange transition-colors text-sm" />
                                                <p className="text-xs text-gray-500 mt-1">{t('sshUserHint')}</p>
                                            </div>
                                            <textarea value={config.ssh_key} onChange={e => setConfig({...config, ssh_key: e.target.value})}
                                                className="w-full px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-proxmox-orange transition-colors font-mono text-xs"
                                                placeholder={reconfigureConfig?.has_ssh_key ? t('sshKeyStoredKeep') : '-----BEGIN OPENSSH PRIVATE KEY-----'} rows={4} />
                                            {reconfigureConfig?.has_ssh_key && (
                                                <label className="flex items-center gap-2 text-xs text-gray-400">
                                                    <input type="checkbox" data-ssh-key-remove checked={!!config.ssh_key_remove} disabled={!!(config.ssh_key || '').trim()}
                                                        onChange={e => setConfig({...config, ssh_key_remove: e.target.checked})} />
                                                    {t('sshKeyRemove')}
                                                </label>
                                            )}
                                            <div className="pt-2 border-t border-proxmox-border">
                                                <Toggle checked={config.ssh_disabled} onChange={v => setConfig({...config, ssh_disabled: v})} label={t('sshDisabled') || 'No SSH to this cluster'} />
                                                <p className="text-xs text-gray-400 mt-2">{t('sshDisabledDesc') || 'Blocks every SSH connection to this cluster\'s nodes, including the node shell and the VNC tunnel. Features that need a shell will say so.'}</p>
                                            </div>
                                        </div>
                                    )}
                                </div>

                                {reconfigureConfig && reconfigureConfig._cluster_id && (
                                    <NodeCredentialsSection clusterId={reconfigureConfig._cluster_id} focus={reconfigureConfig._focus === 'nodeCreds'} />
                                )}
                                {reconfigureConfig && reconfigureConfig._cluster_id && (
                                    <div className="pt-4 border-t border-proxmox-border">
                                        <button type="button" data-capabilities-toggle onClick={() => setShowCapabilities(!showCapabilities)}
                                            className="flex items-center gap-2 text-sm text-gray-400 hover:text-white transition-colors">
                                            <Icons.ChevronRight className={`w-3 h-3 transform transition-transform ${showCapabilities ? 'rotate-90' : ''}`} />
                                            {t('capabTitle')}
                                        </button>
                                        {showCapabilities && <div className="mt-4 p-4 bg-proxmox-dark/50 rounded-lg"><ClusterCapabilities clusterId={reconfigureConfig._cluster_id} /></div>}
                                    </div>
                                )}
                            </AddClusterPart>

                            {advanced(<>
                                {/* LW Dec 2026 - reached through a reverse proxy: admins only, the server audits every switch */}
                                {isAdmin && (
                                    <div data-via-proxy-block="" className="p-4 rounded-lg border border-proxmox-border bg-proxmox-dark/50 space-y-2">
                                        <div className="flex items-center gap-3">
                                            <button id="add-via-proxy" type="button" role="switch" aria-checked={!!config.via_proxy} data-via-proxy=""
                                                onClick={() => setConfig({...config, via_proxy: !config.via_proxy})}
                                                className={`toggle-switch flex-shrink-0 ${config.via_proxy ? 'active' : ''}`} />
                                            <label htmlFor="add-via-proxy" className="text-sm text-gray-300 cursor-pointer">{t('clusterViaProxy')}</label>
                                        </div>
                                        <p className="text-xs text-gray-400 pl-12">{t('clusterViaProxyHint')}</p>
                                        {proxyUnsafeNote}
                                        {proxyTlsNote}
                                    </div>
                                )}
                                {/* anyone else sees that it is on, and why there is no switch */}
                                {!isAdmin && config.via_proxy && (
                                    <div data-via-proxy-state="" className="p-4 rounded-lg border border-proxmox-border bg-proxmox-dark/50 space-y-2">
                                        <div className="flex items-start gap-2">
                                            <Icons.Info className="w-4 h-4 shrink-0 mt-0.5" />
                                            <p className="text-xs text-gray-400">{t('clusterViaProxyHint')} {t('clusterProxyNeedsAdmin')}</p>
                                        </div>
                                        {proxyUnsafeNote}
                                        {proxyTlsNote}
                                    </div>
                                )}
                                {/* MK Aug 2026 (#689) - optional FQDN suffix for "Open in Proxmox" node links */}
                                <div>
                                    <label className="block text-sm font-medium text-gray-300 mb-2">{t('nodeUiSuffix') || 'Node URL suffix'}</label>
                                    <input type="text" value={config.node_ui_suffix || ''}
                                        onChange={e => setConfig({...config, node_ui_suffix: e.target.value})}
                                        className={`${fieldCls} focus:border-proxmox-orange`} placeholder="example.local" />
                                    <p className="mt-1 text-xs text-gray-500">{t('nodeUiSuffixHint') || 'Optional. "Open in Proxmox" node links use <node>.<suffix>:8006 (e.g. pve01.example.local). Empty = use the node IP.'}</p>
                                </div>
                                <div className="space-y-4">
                                    <Slider label={t('migrationThreshold')} description={t('migrationThresholdDesc')} value={config.migration_threshold}
                                        onChange={v => setConfig({...config, migration_threshold: v})} min={5} max={100} />
                                    <Slider label={t('checkInterval')} description={t('checkIntervalDesc')} value={config.check_interval}
                                        onChange={v => setConfig({...config, check_interval: v})} min={60} max={3600} step={60} unit="s" />
                                </div>
                                <div className="flex flex-wrap gap-4 pt-4 border-t border-proxmox-border">
                                    <Toggle checked={config.auto_migrate} onChange={v => setConfig({...config, auto_migrate: v})} label={t('autoMigrate')} />
                                    <Toggle checked={config.dry_run} onChange={v => setConfig({...config, dry_run: v})} label={t('dryRunShort')} />
                                </div>
                                <div className="pt-4 border-t border-proxmox-border">
                                    <div className="flex items-start gap-3">
                                        <Toggle checked={config.balance_containers} onChange={v => setConfig({...config, balance_containers: v})} label={t('balanceContainers')} />
                                    </div>
                                    <div className="flex items-start gap-3 pt-3 mt-3 border-t border-gray-700/50">
                                        <Toggle checked={config.balance_local_disks} onChange={v => setConfig({...config, balance_local_disks: v})} label={t('balanceLocalDisks')} />
                                    </div>
                                    <div className="text-xs text-gray-500 mt-1">{t('balanceLocalDisksDesc')}</div>
                                </div>
                            </>, config.via_proxy ? t('clusterViaProxyFlag') : '')}
                            </>)}

                            {/* ===== XCP-ng FORM ===== */}
                            {connectionType === 'xcpng' && (<>
                            <AddClusterPart part="connection" icon={Icons.Globe} title={t('clusterPartConnection')}>
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('clusterName')}</label>
                                        <input type="text" value={xcpConfig.name} onChange={e => setXcpConfig({...xcpConfig, name: e.target.value})} required
                                            className={`${fieldCls} focus:border-cyan-400`} placeholder="XCP-ng Pool 1" />
                                    </div>
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('host')}</label>
                                        <input type="text" value={xcpConfig.host} onChange={e => setXcpConfig({...xcpConfig, host: e.target.value})} required
                                            className={`${fieldCls} focus:border-cyan-400`} placeholder="xcpng-master.example.com" />
                                    </div>
                                </div>
                                <div>
                                    <Toggle checked={xcpConfig.ssl_verification} onChange={v => setXcpConfig({...xcpConfig, ssl_verification: v})} label={t('sslVerification')} />
                                    <p className="mt-2 text-xs text-gray-500">{t('crEsxiConnVerifyHint')}</p>
                                </div>
                                <div className="p-3 bg-cyan-500/10 border border-cyan-500/20 rounded-lg">
                                    <p className="text-xs text-cyan-300/70">
                                        {t('xcpngConnectHint') || 'Connect to the pool master host. XAPI port 443 is used by default.'}
                                    </p>
                                    <p className="text-xs text-amber-400/80 mt-1.5 font-medium">Tech Preview - {t('xcpngTechPreviewNote') || 'Some features may be limited or subject to change.'}</p>
                                </div>
                            </AddClusterPart>

                            <AddClusterPart part="login" icon={Icons.Key} title={t('clusterPartLogin')}>
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('username')}</label>
                                        <input type="text" value={xcpConfig.user} onChange={e => setXcpConfig({...xcpConfig, user: e.target.value})} required
                                            className={`${fieldCls} focus:border-cyan-400`} placeholder="root" />
                                    </div>
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('password')}</label>
                                        <input type="password" value={xcpConfig.pass} onChange={e => setXcpConfig({...xcpConfig, pass: e.target.value})} required
                                            className={`${fieldCls} focus:border-cyan-400`} placeholder="Password" />
                                    </div>
                                </div>
                            </AddClusterPart>

                            {advanced(<>
                                <div className="space-y-4">
                                    <Slider label={t('migrationThreshold')} description={t('migrationThresholdDesc')} value={xcpConfig.migration_threshold}
                                        onChange={v => setXcpConfig({...xcpConfig, migration_threshold: v})} min={5} max={100} />
                                    <Slider label={t('checkInterval')} description={t('checkIntervalDesc')} value={xcpConfig.check_interval}
                                        onChange={v => setXcpConfig({...xcpConfig, check_interval: v})} min={60} max={3600} step={60} unit="s" />
                                </div>
                                <div className="flex flex-wrap gap-4 pt-4 border-t border-proxmox-border">
                                    <Toggle checked={xcpConfig.auto_migrate} onChange={v => setXcpConfig({...xcpConfig, auto_migrate: v})} label={t('autoMigrate')} />
                                    <Toggle checked={xcpConfig.dry_run} onChange={v => setXcpConfig({...xcpConfig, dry_run: v})} label={t('dryRunShort')} />
                                </div>
                            </>)}
                            </>)}

                            {/* ===== INCUS FORM ===== LW Dec 2026 (#542): no password, PegaProx gets a certificate
                                of its own and pins the server's. The token goes to our server only, never back */}
                            {connectionType === 'incus' && (<>
                            <AddClusterPart part="connection" icon={Icons.Globe} title={t('clusterPartConnection')}>
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('clusterName')}</label>
                                        <input type="text" value={incusConfig.name} onChange={e => setIncusConfig({...incusConfig, name: e.target.value})} required data-incus-name=""
                                            className={`${fieldCls} focus:border-proxmox-orange`} placeholder={t('incusNamePlaceholder')} />
                                    </div>
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('host')}</label>
                                        <input type="text" value={incusConfig.host} onChange={e => moveIncus({ host: e.target.value })} required data-incus-host=""
                                            autoComplete="off" spellCheck={false}
                                            className={`${fieldCls} focus:border-proxmox-orange`} placeholder="incus1.example.com" />
                                    </div>
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('port')}</label>
                                        <input type="number" value={incusConfig.api_port} onChange={e => moveIncus({ api_port: parseInt(e.target.value) || 8443 })}
                                            min="1" max="65535" data-incus-port=""
                                            className="w-full px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white focus:outline-none focus:border-proxmox-orange transition-colors" />
                                        <p className="mt-1 text-xs text-gray-500">{t('incusPortHint')}</p>
                                    </div>
                                </div>
                                {reconfigureConfig && reconfigureConfig.incus && reconfigureConfig.incus.server_fingerprint && (
                                    <div className="text-xs text-gray-400" data-incus-pinned="">
                                        <div>{t('incusPinnedCert')}</div>
                                        <code className="block mt-1 font-mono text-gray-300 break-all">{reconfigureConfig.incus.server_fingerprint}</code>
                                    </div>
                                )}
                            </AddClusterPart>

                            <AddClusterPart part="login" icon={Icons.Key} title={t('clusterPartLogin')}>
                                {(!incusConfig.manual || reconfigureConfig) && (
                                    <div data-incus-token-section="">
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('incusTrustToken')}</label>
                                        <p className="text-xs text-gray-400">{reconfigureConfig ? t('incusTokenReenrolHint') : t('incusTokenHint')}</p>
                                        <code className="block my-2 p-2 bg-proxmox-darker border border-proxmox-border rounded text-xs font-mono text-gray-200 select-all">incus config trust add pegaprox</code>
                                        <textarea value={incusConfig.trust_token} onChange={e => setIncusConfig({...incusConfig, trust_token: e.target.value})}
                                            ref={el => { if (el) el.setCustomValidity(incusTokenBlank ? t('incusTokenBlank') : ''); }}
                                            required={!reconfigureConfig} rows={3} autoComplete="off" spellCheck={false} data-incus-token=""
                                            className="w-full px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-proxmox-orange transition-colors font-mono text-xs break-all"
                                            placeholder={reconfigureConfig ? t('incusTokenKeepPlaceholder') : t('incusTokenPlaceholder')} />
                                        <p className="mt-1 text-xs text-gray-500">{t('incusTokenPinHint')}</p>
                                    </div>
                                )}

                                {!reconfigureConfig && (
                                    <div className="pt-4 border-t border-proxmox-border">
                                        <button type="button" data-incus-manual-toggle="" onClick={() => setIncusConfig({...incusConfig, manual: !incusConfig.manual, confirmed: false})}
                                            className="flex items-center gap-2 text-sm text-gray-400 hover:text-white transition-colors">
                                            <Icons.ChevronRight className={`w-3 h-3 transform transition-transform ${incusConfig.manual ? 'rotate-90' : ''}`} />
                                            <Icons.Key className="w-3.5 h-3.5" />
                                            {t('incusManualToggle')}
                                        </button>
                                        {incusConfig.manual && (
                                            <IncusManualPanel probe={incusProbe} onProbe={probeIncus} confirmed={incusConfig.confirmed}
                                                onConfirm={v => setIncusConfig(c => ({ ...c, confirmed: v }))} />
                                        )}
                                    </div>
                                )}
                            </AddClusterPart>

                            <div className="p-3 bg-purple-500/10 border border-purple-500/20 rounded-lg">
                                <p className="text-xs text-amber-400/80 font-medium">{t('incusTechPreviewNote')}</p>
                            </div>
                            </>)}

                            {/* ===== PBS FORM ===== */}
                            {connectionType === 'pbs' && (<>
                            <AddClusterPart part="connection" icon={Icons.Globe} title={t('clusterPartConnection')}>
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('name')}</label>
                                        <input type="text" value={pbsConfig.name} onChange={e => setPbsConfig({...pbsConfig, name: e.target.value})} required
                                            className="w-full px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-blue-400 transition-colors"
                                            placeholder="Backup Server 1" />
                                    </div>
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('host')}</label>
                                        <input type="text" value={pbsConfig.host} onChange={e => setPbsConfig({...pbsConfig, host: e.target.value})} required
                                            className="w-full px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-blue-400 transition-colors"
                                            placeholder="pbs.example.com" />
                                    </div>
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">Port</label>
                                        <input type="number" value={pbsConfig.port} onChange={e => setPbsConfig({...pbsConfig, port: parseInt(e.target.value) || 8007})}
                                            className="w-full px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white focus:outline-none focus:border-blue-400 transition-colors" />
                                    </div>
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">Fingerprint ({t('optional') || 'Optional'})</label>
                                        <input type="text" value={pbsConfig.fingerprint} onChange={e => setPbsConfig({...pbsConfig, fingerprint: e.target.value})}
                                            className="w-full px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-blue-400 transition-colors font-mono text-xs"
                                            placeholder="XX:XX:XX:..." />
                                    </div>
                                </div>
                            </AddClusterPart>

                            <AddClusterPart part="login" icon={Icons.Key} title={t('clusterPartLogin')}>
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('username')}</label>
                                        <input type="text" value={pbsConfig.user} onChange={e => setPbsConfig({...pbsConfig, user: e.target.value})} required
                                            className="w-full px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-blue-400 transition-colors"
                                            placeholder="root@pam" />
                                        {/* LW Oct 2026 (#805) - a token goes in like on the PVE tab, the backend reads the '!' */}
                                        <p className="mt-1 text-xs text-gray-500">{t('apiTokenHint') || 'For API tokens use: user@realm!tokenid'}</p>
                                    </div>
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('passwordOrToken') || t('password')}</label>
                                        <input type="password" value={pbsConfig.password} onChange={e => setPbsConfig({...pbsConfig, password: e.target.value})} required
                                            className="w-full px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-blue-400 transition-colors"
                                            placeholder={pbsConfig.user.includes('!') ? 'Token Secret' : 'Password'} />
                                    </div>
                                </div>

                                {/* NS Apr 2026: SSH settings - needed for running apt upgrade on the PBS host */}
                                <div className="pt-4 border-t border-proxmox-border">
                                    <button type="button" onClick={() => setShowPbsSshSettings(!showPbsSshSettings)}
                                        className="flex items-center gap-2 text-sm text-gray-400 hover:text-white transition-colors">
                                        <Icons.ChevronRight className={`w-3 h-3 transform transition-transform ${showPbsSshSettings ? 'rotate-90' : ''}`} />
                                        {t('sshKeyOptional') || 'SSH (Optional - needed for remote update)'}
                                    </button>
                                    {showPbsSshSettings && (
                                        <div className="mt-4 space-y-3 p-4 bg-proxmox-dark/50 rounded-lg">
                                            <p className="text-xs text-gray-400">
                                                {t('pbsSshHint') || 'SSH is only used for the Update Manager (apt dist-upgrade). If left blank, PegaProx falls back to the PBS web password. Use a dedicated key if your PBS has password-login disabled.'}
                                            </p>
                                            <div className="grid grid-cols-2 gap-3">
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">{t('sshUser') || 'SSH User'}</label>
                                                    <input type="text" value={pbsConfig.ssh_user} onChange={e => setPbsConfig({...pbsConfig, ssh_user: e.target.value})}
                                                        placeholder="root"
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" />
                                                </div>
                                                <div>
                                                    <label className="block text-xs text-gray-400 mb-1">{t('sshPort') || 'SSH Port'}</label>
                                                    <input type="number" value={pbsConfig.ssh_port} onChange={e => setPbsConfig({...pbsConfig, ssh_port: parseInt(e.target.value) || 22})}
                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" />
                                                </div>
                                            </div>
                                            <div>
                                                <label className="block text-xs text-gray-400 mb-1">{t('sshPrivateKey') || 'SSH Private Key'}</label>
                                                <textarea value={pbsConfig.ssh_key} onChange={e => setPbsConfig({...pbsConfig, ssh_key: e.target.value})}
                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white placeholder-gray-500 font-mono text-xs"
                                                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" rows={4} />
                                            </div>
                                        </div>
                                    )}
                                </div>
                            </AddClusterPart>

                            {advanced(
                                <div>
                                    <label className="block text-sm font-medium text-gray-300 mb-2">{t('notes') || 'Notes'} ({t('optional') || 'Optional'})</label>
                                    <input type="text" value={pbsConfig.notes} onChange={e => setPbsConfig({...pbsConfig, notes: e.target.value})}
                                        className="w-full px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-blue-400 transition-colors"
                                        placeholder="Backup for production cluster" />
                                </div>
                            )}
                            </>)}

                            {/* ===== VMWARE FORM ===== */}
                            {connectionType === 'vmware' && (<>
                            <AddClusterPart part="connection" icon={Icons.Globe} title={t('clusterPartConnection')}>
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('name')}</label>
                                        <input type="text" value={vmwConfig.name} onChange={e => setVmwConfig({...vmwConfig, name: e.target.value})} required
                                            className={`${fieldCls} focus:border-emerald-400`} placeholder={t('esxiServerNameExamplePlaceholder')} />
                                    </div>
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('host')}</label>
                                        <input type="text" value={vmwConfig.host} onChange={e => setVmwConfig({...vmwConfig, host: e.target.value})} required
                                            className={`${fieldCls} focus:border-emerald-400`} placeholder="esxi.example.com" />
                                    </div>
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('port')}</label>
                                        <input type="number" value={vmwConfig.port} onChange={e => setVmwConfig({...vmwConfig, port: parseInt(e.target.value) || 443})}
                                            className="w-full px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white focus:outline-none focus:border-emerald-400 transition-colors" />
                                    </div>
                                    <div>
                                        <span className="block text-sm font-medium text-gray-300 mb-2">{t('certificate')}</span>
                                        <Toggle checked={vmwConfig.ssl_verify} onChange={v => setVmwConfig({...vmwConfig, ssl_verify: v})} label={t('sslVerification')} />
                                    </div>
                                </div>
                            </AddClusterPart>

                            <AddClusterPart part="login" icon={Icons.Key} title={t('clusterPartLogin')}>
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('username')}</label>
                                        <input type="text" value={vmwConfig.username} onChange={e => setVmwConfig({...vmwConfig, username: e.target.value})} required
                                            className={`${fieldCls} focus:border-emerald-400`} placeholder="root" />
                                    </div>
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">{t('password')}</label>
                                        <input type="password" value={vmwConfig.password} onChange={e => setVmwConfig({...vmwConfig, password: e.target.value})} required
                                            className={`${fieldCls} focus:border-emerald-400`} placeholder={t('password')} />
                                    </div>
                                </div>
                            </AddClusterPart>

                            {advanced(
                                <div>
                                    <label className="block text-sm font-medium text-gray-300 mb-2">{t('notes')} ({t('optional')})</label>
                                    <input type="text" value={vmwConfig.notes} onChange={e => setVmwConfig({...vmwConfig, notes: e.target.value})}
                                        className={`${fieldCls} focus:border-emerald-400`} placeholder={t('esxiServerNotesPlaceholder')} />
                                </div>
                            )}
                            </>)}
                            </div>

                            <div className="flex gap-3 px-6 py-4 border-t border-proxmox-border flex-shrink-0">
                                <button type="button" onClick={onClose}
                                    className="flex-1 px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-gray-300 font-medium hover:bg-proxmox-hover transition-colors">
                                    {t('cancel')}
                                </button>
                                <button type="submit" disabled={submitBlocked}
                                    className={`flex-1 px-4 py-2.5 rounded-lg text-white font-medium transition-colors disabled:opacity-50 disabled:cursor-not-allowed ${
                                        connectionType === 'pbs' ? 'bg-blue-500 hover:bg-blue-600'
                                        : connectionType === 'vmware' ? 'bg-emerald-500 hover:bg-emerald-600'
                                        : connectionType === 'xcpng' ? 'bg-cyan-500 hover:bg-cyan-600'
                                        : connectionType === 'incus' ? 'bg-purple-500 hover:bg-purple-600'
                                        : 'bg-proxmox-orange hover:bg-orange-600'
                                    }`}>
                                    {submitLabel}
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            );
        }

        // LW Dec 2026 - a part of the add dialog in Modern, under its title
        function AddClusterPart({ part, icon: Icon, title, children }) {
            return (
                <section data-add-part={part} className="space-y-4">
                    <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
                        <Icon className="w-4 h-4 text-gray-500" />{title}
                    </h3>
                    {children}
                </section>
            );
        }

        // the advanced part, folded until it is asked for; flag names what is switched on in it
        function AddClusterAdvanced({ open, onToggle, flag, children }) {
            const { t } = useTranslation();
            return (
                <section data-add-part="advanced" className="pt-5 border-t border-proxmox-border">
                    <button type="button" data-add-advanced="" aria-expanded={open} onClick={onToggle}
                        className="flex items-center gap-2 text-sm font-semibold text-gray-300 hover:text-white transition-colors">
                        <Icons.ChevronRight className={`w-3 h-3 transform transition-transform ${open ? 'rotate-90' : ''}`} />
                        <Icons.Settings className="w-4 h-4 text-gray-500" />
                        {t('advanced')}
                        {flag && <span className="ml-1 px-2 py-0.5 rounded-full text-xs font-medium bg-orange-500/10 text-orange-300 border border-orange-500/30">{flag}</span>}
                    </button>
                    {open && <div className="mt-4 space-y-5">{children}</div>}
                </section>
            );
        }

        // LW Dec 2026 - the add dialog of Corporate Redesigned: the parts of Modern's in the kit of the redesign.
        // AddClusterModal keeps every value, check and request, this draws them. The form is the dialog, so the
        // submit button in the footer belongs to it; the layer is a modal-backdrop too, the phone drawer closes for it
        let crAcSeq = 0;
        const CR_AC_TYPES = [
            { id: 'proxmox', label: 'Proxmox VE', icon: 'Server', desc: 'pveClusterDesc' },
            { id: 'xcpng', label: 'XCP-ng', icon: 'Cpu', desc: 'xcpngDesc' },
            { id: 'pbs', label: 'PBS', icon: 'Shield', desc: 'pbsDesc' },
            { id: 'vmware', label: 'ESXi', icon: 'Cloud', desc: 'vmwareDesc' },
            { id: 'incus', label: 'Incus', icon: 'Container', desc: 'incusDesc' },
        ];

        function CrAddClusterDialog({ form }) {
            const { t } = useTranslation();
            const f = form;
            const ref = useRef(null);
            const errRef = useRef(null);
            const back = useRef(typeof document !== 'undefined' ? document.activeElement : null);
            const [titleId] = useState(() => `cr-ac-title-${++crAcSeq}`);
            useEffect(() => {
                if (ref.current) ref.current.focus({ preventScroll: true });
                return () => crFocusBack(back.current);
            }, []);
            // the refusal sits at the end of the body, where the button that sent the form is
            useEffect(() => { if (f.error && errRef.current) errRef.current.scrollIntoView({ block: 'nearest' }); }, [f.error]);
            const onKey = (e) => {
                if (e.key === 'Tab') {
                    // crKeepTab focuses without scrolling, and the body scrolls on its own: the field Tab
                    // lands on is brought into it, or one types into a field out of sight. A switch of the
                    // kit hides its input, its label is what shows
                    crKeepTab(e, ref.current);
                    const at = document.activeElement;
                    const shown = at && (at.closest('label') || at);
                    if (shown && ref.current && ref.current.contains(shown) && shown.scrollIntoView) shown.scrollIntoView({ block: 'nearest' });
                    return;
                }
                if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); f.onClose(); }
            };
            const rc = f.reconfigureConfig;
            const type = f.connectionType;
            const kind = CR_AC_TYPES.find(x => x.id === type) || CR_AC_TYPES[0];
            // the cluster being changed: where it is now (XCP-ng names no port)
            const sub = !rc || !rc.host ? '' : rc.cluster_type === 'xcpng' ? rc.host
                : `${rc.host}:${rc.api_port || (rc.cluster_type === 'incus' ? 8443 : 8006)}`;
            return (
                <div className="cr-sb-layer modal-backdrop cr-ac-layer" onClick={(e) => { if (e.target === e.currentTarget) f.onClose(); }}>
                    <form className="cr-sb-dialog cr-upd-dialog cr-ac-dialog" role="dialog" aria-modal="true" aria-labelledby={titleId}
                        tabIndex={-1} ref={ref} onKeyDown={onKey} onSubmit={f.onSubmit} data-cr-add-cluster={type}>
                        <header className="cr-sp-head">
                            <div className="cr-sp-titles">
                                <h2 className="cr-sp-title" id={titleId}>{rc ? t('reconfigureCluster') : t('addCluster')}</h2>
                                {sub && <div className="cr-sp-sub">{sub}</div>}
                            </div>
                            <button type="button" className="cr-icon-btn" onClick={f.onClose} aria-label={t('close')} title={`${t('close')} (Esc)`}>
                                <span className="cr-ico" aria-hidden="true"><Icons.X /></span>
                            </button>
                        </header>
                        <div className="cr-sb-dbody">
                            <CrVcSection id="add-type" title={t('clusterType')}>
                                <div className="cr-seg cr-ac-types" role="group" aria-label={t('clusterType')}>
                                    {CR_AC_TYPES.map(x => {
                                        const Icon = Icons[x.icon];
                                        return (
                                            <button key={x.id} type="button" aria-pressed={type === x.id} data-add-tab={x.id}
                                                className={type === x.id ? 'active' : undefined} onClick={() => f.pickType(x.id)}>
                                                <Icon className="w-3.5 h-3.5" />{x.label}
                                            </button>
                                        );
                                    })}
                                </div>
                                <p className="cr-vc-hint" data-add-type-desc="">{t(kind.desc)}</p>
                            </CrVcSection>
                            {type === 'proxmox' && <CrAcPve f={f} />}
                            {type === 'xcpng' && <CrAcXcp f={f} />}
                            {type === 'pbs' && <CrAcPbs f={f} />}
                            {type === 'vmware' && <CrAcEsxi f={f} />}
                            {type === 'incus' && <CrAcIncus f={f} />}
                            {f.error && (
                                <div ref={errRef} className="cr-callout cr-callout-error" role="alert" data-add-error="">
                                    <Icons.AlertCircle className="w-4 h-4" />
                                    <div>{f.error}</div>
                                </div>
                            )}
                        </div>
                        <footer className="cr-sp-foot cr-sb-dfoot">
                            <CrButton onClick={f.onClose} data-add-cancel="">{t('cancel')}</CrButton>
                            <button type="submit" className="cr-btn cr-btn-primary" disabled={f.submitBlocked} data-add-submit="">{f.submitLabel}</button>
                        </footer>
                    </form>
                </div>
            );
        }

        // a text or number field of the dialog: label, control, hint
        function CrAcField({ id, label, hint, wide, children }) {
            return <CrVcField label={label} htmlFor={`cr-ac-${id}`} hint={hint} wide={wide}>{children}</CrVcField>;
        }
        const crAcInput = (id, extra) => ({ id: `cr-ac-${id}`, className: 'cr-input cr-vc-input', 'data-add-field': id, ...(extra || {}) });

        // a fold inside a part (the role recipe, SSH, what works); hook: the data-* its button has always had
        function CrAcFold({ id, title, icon: Icon, open, onToggle, hook, children }) {
            return (
                <div className="cr-vc-adv" data-cr-ac-fold={id} data-open={open ? '1' : '0'}>
                    <button type="button" className="cr-vc-fold cr-vc-adv-head" aria-expanded={!!open} onClick={onToggle} {...(hook || {})}>
                        {open ? <Icons.ChevronDown className="w-3.5 h-3.5" /> : <Icons.ChevronRight className="w-3.5 h-3.5" />}
                        {Icon && <Icon className="w-3.5 h-3.5" />}
                        <span>{title}</span>
                    </button>
                    {open && <div className="cr-vc-adv-body">{children}</div>}
                </div>
            );
        }

        // the advanced part: a section whose head folds it; flag names what is switched on in it
        function CrAcAdvanced({ f, flag, children }) {
            const { t } = useTranslation();
            const open = f.showAdvanced;
            return (
                <section className="cr-vc-sec" data-cr-vc-sec="add-advanced" data-add-part="advanced">
                    <header className="cr-vc-sec-head">
                        <button type="button" className="cr-vc-fold" aria-expanded={!!open} onClick={() => f.setShowAdvanced(!open)} data-add-advanced="">
                            {open ? <Icons.ChevronDown className="w-3.5 h-3.5" /> : <Icons.ChevronRight className="w-3.5 h-3.5" />}
                            <span className="cr-vc-sec-title">{t('advanced')}</span>
                        </button>
                        {flag && <span className="cr-vc-chip cr-vc-chip-warn" data-add-advanced-flag="">{flag}</span>}
                    </header>
                    {open && <div className="cr-vc-sec-body">{children}</div>}
                </section>
            );
        }

        // a range of the dialog with its value beside the label
        function CrAcRange({ id, label, hint, value, onChange, min, max, step = 1, unit }) {
            return (
                <div className="cr-vc-field cr-ac-range" data-add-range={id}>
                    <div className="cr-vc-label-row">
                        <label className="cr-vc-label" htmlFor={`cr-ac-${id}`}>{label}</label>
                        <span className="cr-ac-range-val">{value}{unit}</span>
                    </div>
                    <input id={`cr-ac-${id}`} type="range" min={min} max={max} step={step} value={value} onChange={e => onChange(Number(e.target.value))} />
                    {hint && <p className="cr-vc-hint">{hint}</p>}
                </div>
            );
        }

        function CrAcPve({ f }) {
            const { t } = useTranslation();
            const c = f.config, rc = f.reconfigureConfig;
            const set = (patch) => f.setConfig({ ...c, ...patch });
            const token = c.user.includes('!');
            // that it is not recommended whenever it is on, and that TLS ends at the proxy, for whoever edits such a cluster
            const unsafeNote = !!c.via_proxy && (
                <div className="cr-callout cr-callout-warning" role="status" data-via-proxy-unsafe="">
                    <Icons.AlertTriangle className="w-4 h-4" />
                    <div>{t('clusterViaProxyUnsafe')}</div>
                </div>
            );
            const tlsNote = f.proxyTlsOpen && (
                <div className="cr-callout cr-callout-warning" role="status" data-via-proxy-tls="">
                    <Icons.AlertTriangle className="w-4 h-4" />
                    <div>{t('clusterViaProxyTlsOpen')}</div>
                </div>
            );
            return (<>
                <CrVcSection id="add-connection" title={t('clusterPartConnection')}>
                    <div className="cr-vc-grid cr-ac-grid">
                        <CrAcField id="name" label={t('clusterName')}>
                            <input type="text" {...crAcInput('name')} required value={c.name} onChange={e => set({ name: e.target.value })} placeholder="Production Cluster" />
                        </CrAcField>
                        <CrAcField id="host" label={t('host')}>
                            <input type="text" {...crAcInput('host')} required value={c.host} onChange={e => set({ host: e.target.value })}
                                placeholder="proxmox.example.com" spellCheck={false} autoComplete="off" />
                        </CrAcField>
                        <CrAcField id="port" label={t('port')}>
                            <input type="number" {...crAcInput('port')} min="1" max="65535" value={c.api_port}
                                onChange={e => set({ api_port: parseInt(e.target.value) || 8006 })} placeholder="8006" />
                        </CrAcField>
                    </div>
                    <p className="cr-vc-hint">{t('clusterPortHint')}</p>
                    <CrEwSwitch field="add-verify" checked={!!c.ssl_verification} onChange={v => set({ ssl_verification: v })}
                        label={t('crEsxiConnVerify')} hint={t('crEsxiConnVerifyHint')} hook={{ 'data-add-field': 'ssl_verification' }} />
                </CrVcSection>

                <CrVcSection id="add-login" title={t('clusterPartLogin')}>
                    <div className="cr-vc-grid cr-vc-grid-2">
                        <CrAcField id="user" label={t('username')} hint={t('apiTokenHint')}>
                            <input type="text" {...crAcInput('user')} required value={c.user} onChange={e => set({ user: e.target.value })}
                                placeholder="root@pam or user@pam!tokenid" spellCheck={false} autoComplete="off" />
                        </CrAcField>
                        <CrAcField id="pass" label={t('passwordOrToken')}>
                            <input type="password" {...crAcInput('pass')} value={c.pass} onChange={e => set({ pass: e.target.value })}
                                placeholder={token ? 'Token Secret' : 'Password'} autoComplete="new-password" />
                        </CrAcField>
                    </div>
                    {token && (
                        <div className="cr-callout cr-callout-warning" data-add-token-note="">
                            <Icons.AlertTriangle className="w-4 h-4" />
                            <div><p><strong>{t('apiTokenWarningTitle')}</strong></p><p>{t('apiTokenWarningDesc')}</p></div>
                        </div>
                    )}
                    <CrAcFold id="role" title={t('pveRoleShow')} icon={Icons.Shield} open={f.showRoleRecipe}
                        onToggle={() => f.setShowRoleRecipe(!f.showRoleRecipe)} hook={{ 'data-pve-role-toggle': '' }}>
                        <div className="cr-ac-embed"><PveRoleRecipe /></div>
                    </CrAcFold>
                    <CrAcFold id="ssh" title={t('sshKeyOptional')} open={f.showSshSettings} onToggle={() => f.setShowSshSettings(!f.showSshSettings)}>
                        <p className="cr-vc-hint">{t('sshKeyExplanation')}</p>
                        <div className="cr-vc-grid cr-vc-grid-2">
                            <CrAcField id="ssh-user" label={t('sshUser')} hint={t('sshUserHint')}>
                                <input type="text" {...crAcInput('ssh-user', { 'data-ssh-user': '' })} value={c.ssh_user || ''} onChange={e => set({ ssh_user: e.target.value })}
                                    placeholder="root" autoComplete="off" spellCheck={false} />
                            </CrAcField>
                        </div>
                        <CrAcField id="ssh-key" label={t('sshPrivateKey')}>
                            <textarea id="cr-ac-ssh-key" className="cr-input cr-mono cr-ac-textarea" rows={4} value={c.ssh_key} onChange={e => set({ ssh_key: e.target.value })}
                                placeholder={rc && rc.has_ssh_key ? t('sshKeyStoredKeep') : '-----BEGIN OPENSSH PRIVATE KEY-----'} spellCheck={false} />
                        </CrAcField>
                        {rc && rc.has_ssh_key && (
                            <label className="cr-switch">
                                <input type="checkbox" data-ssh-key-remove="" checked={!!c.ssh_key_remove} disabled={!!(c.ssh_key || '').trim()}
                                    onChange={e => set({ ssh_key_remove: e.target.checked })} />
                                <span>{t('sshKeyRemove')}</span>
                            </label>
                        )}
                        <CrEwSwitch field="add-ssh-disabled" checked={!!c.ssh_disabled} onChange={v => set({ ssh_disabled: v })}
                            label={t('sshDisabled')} hint={t('sshDisabledDesc')} />
                    </CrAcFold>
                    {rc && rc._cluster_id && (
                        <div className="cr-ac-embed"><NodeCredentialsSection clusterId={rc._cluster_id} focus={rc._focus === 'nodeCreds'} /></div>
                    )}
                    {rc && rc._cluster_id && (
                        <CrAcFold id="capabilities" title={t('capabTitle')} open={f.showCapabilities}
                            onToggle={() => f.setShowCapabilities(!f.showCapabilities)} hook={{ 'data-capabilities-toggle': '' }}>
                            <div className="cr-ac-embed"><ClusterCapabilities clusterId={rc._cluster_id} /></div>
                        </CrAcFold>
                    )}
                </CrVcSection>

                <CrAcAdvanced f={f} flag={c.via_proxy ? t('clusterViaProxyFlag') : ''}>
                    {f.isAdmin && (
                        <div className="cr-ac-proxy" data-via-proxy-block="">
                            <CrEwSwitch field="add-via-proxy" checked={!!c.via_proxy} onChange={v => set({ via_proxy: v })}
                                label={t('clusterViaProxy')} hint={t('clusterViaProxyHint')} hook={{ 'data-via-proxy': '' }} />
                            {unsafeNote}
                            {tlsNote}
                        </div>
                    )}
                    {/* anyone else sees that it is on, and why there is no switch */}
                    {!f.isAdmin && c.via_proxy && (
                        <div className="cr-ac-proxy" data-via-proxy-state="">
                            <div className="cr-callout cr-callout-info">
                                <Icons.Info className="w-4 h-4" />
                                <div>{t('clusterViaProxyHint')} {t('clusterProxyNeedsAdmin')}</div>
                            </div>
                            {unsafeNote}
                            {tlsNote}
                        </div>
                    )}
                    <CrAcField id="node-ui-suffix" label={t('nodeUiSuffix')} hint={t('nodeUiSuffixHint')}>
                        <input type="text" {...crAcInput('node-ui-suffix')} value={c.node_ui_suffix || ''} onChange={e => set({ node_ui_suffix: e.target.value })}
                            placeholder="example.local" spellCheck={false} />
                    </CrAcField>
                    <div className="cr-vc-grid cr-vc-grid-2">
                        <CrAcRange id="threshold" label={t('migrationThreshold')} hint={t('migrationThresholdDesc')} value={c.migration_threshold}
                            onChange={v => set({ migration_threshold: v })} min={5} max={100} unit="%" />
                        <CrAcRange id="interval" label={t('checkInterval')} hint={t('checkIntervalDesc')} value={c.check_interval}
                            onChange={v => set({ check_interval: v })} min={60} max={3600} step={60} unit="s" />
                    </div>
                    <div className="cr-vc-switches">
                        <CrCwToggle field="add-auto-migrate" checked={!!c.auto_migrate} onChange={v => set({ auto_migrate: v })} label={t('autoMigrate')} />
                        <CrCwToggle field="add-dry-run" checked={!!c.dry_run} onChange={v => set({ dry_run: v })} label={t('dryRunShort')} />
                        <CrCwToggle field="add-balance-ct" checked={!!c.balance_containers} onChange={v => set({ balance_containers: v })} label={t('balanceContainers')} />
                        <CrCwToggle field="add-balance-local" checked={!!c.balance_local_disks} onChange={v => set({ balance_local_disks: v })} label={t('balanceLocalDisks')} />
                    </div>
                    <p className="cr-vc-hint">{t('balanceLocalDisksDesc')}</p>
                </CrAcAdvanced>
            </>);
        }

        function CrAcXcp({ f }) {
            const { t } = useTranslation();
            const c = f.xcpConfig;
            const set = (patch) => f.setXcpConfig({ ...c, ...patch });
            return (<>
                <CrVcSection id="add-connection" title={t('clusterPartConnection')}>
                    <div className="cr-vc-grid cr-vc-grid-2">
                        <CrAcField id="name" label={t('clusterName')}>
                            <input type="text" {...crAcInput('name')} required value={c.name} onChange={e => set({ name: e.target.value })} placeholder="XCP-ng Pool 1" />
                        </CrAcField>
                        <CrAcField id="host" label={t('host')}>
                            <input type="text" {...crAcInput('host')} required value={c.host} onChange={e => set({ host: e.target.value })}
                                placeholder="xcpng-master.example.com" spellCheck={false} autoComplete="off" />
                        </CrAcField>
                    </div>
                    <CrEwSwitch field="add-verify" checked={!!c.ssl_verification} onChange={v => set({ ssl_verification: v })}
                        label={t('crEsxiConnVerify')} hint={t('crEsxiConnVerifyHint')} hook={{ 'data-add-field': 'ssl_verification' }} />
                    <div className="cr-callout cr-callout-info">
                        <Icons.Info className="w-4 h-4" />
                        <div><p>{t('xcpngConnectHint')}</p><p>Tech Preview - {t('xcpngTechPreviewNote')}</p></div>
                    </div>
                </CrVcSection>
                <CrVcSection id="add-login" title={t('clusterPartLogin')}>
                    <div className="cr-vc-grid cr-vc-grid-2">
                        <CrAcField id="user" label={t('username')}>
                            <input type="text" {...crAcInput('user')} required value={c.user} onChange={e => set({ user: e.target.value })} placeholder="root" autoComplete="off" />
                        </CrAcField>
                        <CrAcField id="pass" label={t('password')}>
                            <input type="password" {...crAcInput('pass')} required value={c.pass} onChange={e => set({ pass: e.target.value })} placeholder="Password" autoComplete="new-password" />
                        </CrAcField>
                    </div>
                </CrVcSection>
                <CrAcAdvanced f={f}>
                    <div className="cr-vc-grid cr-vc-grid-2">
                        <CrAcRange id="threshold" label={t('migrationThreshold')} hint={t('migrationThresholdDesc')} value={c.migration_threshold}
                            onChange={v => set({ migration_threshold: v })} min={5} max={100} unit="%" />
                        <CrAcRange id="interval" label={t('checkInterval')} hint={t('checkIntervalDesc')} value={c.check_interval}
                            onChange={v => set({ check_interval: v })} min={60} max={3600} step={60} unit="s" />
                    </div>
                    <div className="cr-vc-switches">
                        <CrCwToggle field="add-auto-migrate" checked={!!c.auto_migrate} onChange={v => set({ auto_migrate: v })} label={t('autoMigrate')} />
                        <CrCwToggle field="add-dry-run" checked={!!c.dry_run} onChange={v => set({ dry_run: v })} label={t('dryRunShort')} />
                    </div>
                </CrAcAdvanced>
            </>);
        }

        function CrAcPbs({ f }) {
            const { t } = useTranslation();
            const c = f.pbsConfig;
            const set = (patch) => f.setPbsConfig({ ...c, ...patch });
            return (<>
                <CrVcSection id="add-connection" title={t('clusterPartConnection')}>
                    <div className="cr-vc-grid cr-ac-grid">
                        <CrAcField id="name" label={t('name')}>
                            <input type="text" {...crAcInput('name')} required value={c.name} onChange={e => set({ name: e.target.value })} placeholder="Backup Server 1" />
                        </CrAcField>
                        <CrAcField id="host" label={t('host')}>
                            <input type="text" {...crAcInput('host')} required value={c.host} onChange={e => set({ host: e.target.value })}
                                placeholder="pbs.example.com" spellCheck={false} autoComplete="off" />
                        </CrAcField>
                        <CrAcField id="port" label={t('port')}>
                            <input type="number" {...crAcInput('port')} value={c.port} onChange={e => set({ port: parseInt(e.target.value) || 8007 })} />
                        </CrAcField>
                    </div>
                    <CrAcField id="fingerprint" label={`${t('pbsFingerprint')} (${t('optional')})`}>
                        <input type="text" {...crAcInput('fingerprint')} className="cr-input cr-vc-input cr-mono" value={c.fingerprint}
                            onChange={e => set({ fingerprint: e.target.value })} placeholder="XX:XX:XX:..." spellCheck={false} />
                    </CrAcField>
                </CrVcSection>
                <CrVcSection id="add-login" title={t('clusterPartLogin')}>
                    <div className="cr-vc-grid cr-vc-grid-2">
                        <CrAcField id="user" label={t('username')} hint={t('apiTokenHint')}>
                            <input type="text" {...crAcInput('user')} required value={c.user} onChange={e => set({ user: e.target.value })} placeholder="root@pam" autoComplete="off" />
                        </CrAcField>
                        <CrAcField id="pass" label={t('passwordOrToken')}>
                            <input type="password" {...crAcInput('pass')} required value={c.password} onChange={e => set({ password: e.target.value })}
                                placeholder={c.user.includes('!') ? 'Token Secret' : 'Password'} autoComplete="new-password" />
                        </CrAcField>
                    </div>
                    <CrAcFold id="pbs-ssh" title={t('sshKeyOptional')} open={f.showPbsSshSettings} onToggle={() => f.setShowPbsSshSettings(!f.showPbsSshSettings)}>
                        <p className="cr-vc-hint">{t('pbsSshHint')}</p>
                        <div className="cr-vc-grid cr-vc-grid-2">
                            <CrAcField id="pbs-ssh-user" label={t('sshUser')}>
                                <input type="text" {...crAcInput('pbs-ssh-user')} value={c.ssh_user} onChange={e => set({ ssh_user: e.target.value })} placeholder="root" autoComplete="off" />
                            </CrAcField>
                            <CrAcField id="pbs-ssh-port" label={t('sshPort')}>
                                <input type="number" {...crAcInput('pbs-ssh-port')} value={c.ssh_port} onChange={e => set({ ssh_port: parseInt(e.target.value) || 22 })} />
                            </CrAcField>
                        </div>
                        <CrAcField id="pbs-ssh-key" label={t('sshPrivateKey')}>
                            <textarea id="cr-ac-pbs-ssh-key" className="cr-input cr-mono cr-ac-textarea" rows={4} value={c.ssh_key} onChange={e => set({ ssh_key: e.target.value })}
                                placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" spellCheck={false} />
                        </CrAcField>
                    </CrAcFold>
                </CrVcSection>
                <CrAcAdvanced f={f}>
                    <CrAcField id="notes" label={`${t('notes')} (${t('optional')})`}>
                        <input type="text" {...crAcInput('notes')} value={c.notes} onChange={e => set({ notes: e.target.value })} placeholder="Backup for production cluster" />
                    </CrAcField>
                </CrAcAdvanced>
            </>);
        }

        // only where the ESXi tab cannot hand over to the connection dialog of the redesign (no onEsxi)
        function CrAcEsxi({ f }) {
            const { t } = useTranslation();
            const c = f.vmwConfig;
            const set = (patch) => f.setVmwConfig({ ...c, ...patch });
            return (<>
                <CrVcSection id="add-connection" title={t('clusterPartConnection')}>
                    <div className="cr-vc-grid cr-ac-grid">
                        <CrAcField id="name" label={t('name')}>
                            <input type="text" {...crAcInput('name')} required value={c.name} onChange={e => set({ name: e.target.value })} placeholder={t('esxiServerNameExamplePlaceholder')} />
                        </CrAcField>
                        <CrAcField id="host" label={t('host')}>
                            <input type="text" {...crAcInput('host')} required value={c.host} onChange={e => set({ host: e.target.value })}
                                placeholder="esxi.example.com" spellCheck={false} autoComplete="off" />
                        </CrAcField>
                        <CrAcField id="port" label={t('port')}>
                            <input type="number" {...crAcInput('port')} value={c.port} onChange={e => set({ port: parseInt(e.target.value) || 443 })} />
                        </CrAcField>
                    </div>
                    <CrEwSwitch field="add-verify" checked={!!c.ssl_verify} onChange={v => set({ ssl_verify: v })}
                        label={t('crEsxiConnVerify')} hint={t('crEsxiConnVerifyHint')} hook={{ 'data-add-field': 'ssl_verify' }} />
                </CrVcSection>
                <CrVcSection id="add-login" title={t('clusterPartLogin')}>
                    <div className="cr-vc-grid cr-vc-grid-2">
                        <CrAcField id="user" label={t('username')}>
                            <input type="text" {...crAcInput('user')} required value={c.username} onChange={e => set({ username: e.target.value })} placeholder="root" autoComplete="off" />
                        </CrAcField>
                        <CrAcField id="pass" label={t('password')}>
                            <input type="password" {...crAcInput('pass')} required value={c.password} onChange={e => set({ password: e.target.value })}
                                placeholder={t('password')} autoComplete="new-password" />
                        </CrAcField>
                    </div>
                </CrVcSection>
                <CrAcAdvanced f={f}>
                    <CrAcField id="notes" label={`${t('notes')} (${t('optional')})`}>
                        <input type="text" {...crAcInput('notes')} value={c.notes} onChange={e => set({ notes: e.target.value })} placeholder={t('esxiServerNotesPlaceholder')} />
                    </CrAcField>
                </CrAcAdvanced>
            </>);
        }

        // no password and no certificate switch: PegaProx gets a certificate of its own and pins the server's (#542)
        function CrAcIncus({ f }) {
            const { t } = useTranslation();
            const c = f.incusConfig, rc = f.reconfigureConfig;
            return (<>
                <CrVcSection id="add-connection" title={t('clusterPartConnection')}>
                    <div className="cr-vc-grid cr-ac-grid">
                        <CrAcField id="name" label={t('clusterName')}>
                            <input type="text" {...crAcInput('name', { 'data-incus-name': '' })} required value={c.name}
                                onChange={e => f.setIncusConfig({ ...c, name: e.target.value })} placeholder={t('incusNamePlaceholder')} />
                        </CrAcField>
                        <CrAcField id="host" label={t('host')}>
                            <input type="text" {...crAcInput('host', { 'data-incus-host': '' })} required value={c.host}
                                onChange={e => f.moveIncus({ host: e.target.value })} placeholder="incus1.example.com" spellCheck={false} autoComplete="off" />
                        </CrAcField>
                        <CrAcField id="port" label={t('port')}>
                            <input type="number" {...crAcInput('port', { 'data-incus-port': '' })} min="1" max="65535" value={c.api_port}
                                onChange={e => f.moveIncus({ api_port: parseInt(e.target.value) || 8443 })} />
                        </CrAcField>
                    </div>
                    <p className="cr-vc-hint">{t('incusPortHint')}</p>
                    {rc && rc.incus && rc.incus.server_fingerprint && (
                        <div className="cr-ac-pinned" data-incus-pinned="">
                            <div className="cr-vc-label">{t('incusPinnedCert')}</div>
                            <code className="cr-mono">{rc.incus.server_fingerprint}</code>
                        </div>
                    )}
                </CrVcSection>
                <CrVcSection id="add-login" title={t('clusterPartLogin')}>
                    {(!c.manual || rc) && (
                        <div className="cr-vc-field" data-incus-token-section="">
                            <label className="cr-vc-label" htmlFor="cr-ac-incus-token">{t('incusTrustToken')}</label>
                            <p className="cr-vc-hint">{rc ? t('incusTokenReenrolHint') : t('incusTokenHint')}</p>
                            <code className="cr-mono cr-ac-cmd">incus config trust add pegaprox</code>
                            <textarea id="cr-ac-incus-token" className="cr-input cr-mono cr-ac-textarea" value={c.trust_token}
                                onChange={e => f.setIncusConfig({ ...c, trust_token: e.target.value })}
                                ref={el => { if (el) el.setCustomValidity(f.incusTokenBlank ? t('incusTokenBlank') : ''); }}
                                required={!rc} rows={3} autoComplete="off" spellCheck={false} data-incus-token=""
                                placeholder={rc ? t('incusTokenKeepPlaceholder') : t('incusTokenPlaceholder')} />
                            <p className="cr-vc-hint">{t('incusTokenPinHint')}</p>
                        </div>
                    )}
                    {!rc && (
                        <CrAcFold id="incus-manual" title={t('incusManualToggle')} icon={Icons.Key} open={c.manual}
                            onToggle={() => f.setIncusConfig({ ...c, manual: !c.manual, confirmed: false })} hook={{ 'data-incus-manual-toggle': '' }}>
                            <div className="cr-ac-embed">
                                <IncusManualPanel probe={f.incusProbe} onProbe={f.probeIncus} confirmed={c.confirmed}
                                    onConfirm={v => f.setIncusConfig(x => ({ ...x, confirmed: v }))} />
                            </div>
                        </CrAcFold>
                    )}
                    <div className="cr-callout cr-callout-warning">
                        <Icons.AlertTriangle className="w-4 h-4" />
                        <div>{t('incusTechPreviewNote')}</div>
                    </div>
                </CrVcSection>
            </>);
        }

        // User Profile Modal with Password Change and 2FA Setup
        function UserProfileModal({ isOpen, onClose, addToast }) {
            const { t, languageLocked } = useTranslation();
            const { getAuthHeaders, user, updatePreferences, updateCurrentUser, layoutLock } = useAuth();
            const { isCorporate } = useLayout();
            const layerRef = React.useRef(null);
            useEscapeToClose(isOpen, onClose, layerRef);
            const [activeTab, setActiveTab] = useState('appearance');
            const [loading, setLoading] = useState(false);
            const [selectedTheme, setSelectedTheme] = useState(user?.theme || 'proxmoxDark');
            const [avatarUploading, setAvatarUploading] = useState(false);
            const avatarInputRef = React.useRef(null);
            
            // Password change
            const [currentPassword, setCurrentPassword] = useState('');
            const [newPassword, setNewPassword] = useState('');
            const [confirmPassword, setConfirmPassword] = useState('');
            
            // 2FA setup
            const [twoFAStatus, setTwoFAStatus] = useState({ enabled: false, available: false });
            const [setupData, setSetupData] = useState(null);
            const [totpCode, setTotpCode] = useState('');
            const [disablePassword, setDisablePassword] = useState('');
            
            // MK: Feb 2026 - API Token management
            const [tokens, setTokens] = useState([]);
            const [tokensLoading, setTokensLoading] = useState(false);
            const [newTokenName, setNewTokenName] = useState('');
            const [newTokenRole, setNewTokenRole] = useState('');
            const [newTokenExpiry, setNewTokenExpiry] = useState('');
            const [createdToken, setCreatedToken] = useState(null);
            const [tokenCopied, setTokenCopied] = useState(false);
            
            // Password Policy state - NS Jan 2026
            const [passwordPolicy, setPasswordPolicy] = useState({
                min_length: 8,
                require_uppercase: true,
                require_lowercase: true,
                require_numbers: true,
                require_special: false
            });

            // MK Apr 2026 — Stable VNC Mode toggle was reading localStorage on
            // each render but had no React state, so flipping it didn't trigger
            // a re-render and the knob/colour stayed on the previous value
            // until the modal was reopened. Mirror localStorage in state.
            const [stableVncOn, setStableVncOn] = useState(
                typeof window !== 'undefined' &&
                window.localStorage &&
                window.localStorage.getItem('pegaprox-vnc-stable-mode') === '1'
            );
            
            // Generate password policy hint text
            const getPasswordPolicyHint = () => {
                const hints = [];
                hints.push(`${t('minChars') || 'Min.'} ${passwordPolicy.min_length} ${t('characters') || 'characters'}`);
                if (passwordPolicy.require_uppercase) hints.push(t('uppercase') || 'uppercase');
                if (passwordPolicy.require_lowercase) hints.push(t('lowercase') || 'lowercase');
                if (passwordPolicy.require_numbers) hints.push(t('numbers') || 'number');
                if (passwordPolicy.require_special) hints.push(t('specialChar') || 'special char');
                return hints.join(', ');
            };
            
            // Fetch password policy
            const fetchPasswordPolicy = async () => {
                try {
                    const r = await fetch(`${API_URL}/password-policy`, { credentials: 'include', headers: getAuthHeaders() });
                    if (r.ok) {
                        const data = await r.json();
                        setPasswordPolicy(data);
                    }
                } catch (e) {
                    console.error('Failed to fetch password policy:', e);
                }
            };
            
            useEffect(() => {
                if (isOpen) {
                    fetch2FAStatus();
                    fetchPasswordPolicy();
                    fetchTokens();  // MK: Load API tokens
                }
            }, [isOpen]);

            const handleAvatarSelected = async (e) => {
                const file = e.target.files?.[0];
                if (!file) return;

                if (!file.type || !['image/png', 'image/jpeg', 'image/webp', 'image/gif'].includes(file.type)) {
                    addToast('Please choose a PNG, JPEG, GIF, or WebP image', 'error');
                    e.target.value = '';
                    return;
                }

                if (file.size > 512 * 1024) {
                    addToast('Avatar image must be 512 KB or smaller', 'error');
                    e.target.value = '';
                    return;
                }

                setAvatarUploading(true);
                try {
                    const avatarDataUrl = await new Promise((resolve, reject) => {
                        const reader = new FileReader();
                        reader.onload = () => resolve(reader.result);
                        reader.onerror = () => reject(new Error('Failed to read image'));
                        reader.readAsDataURL(file);
                    });

                    const response = await fetch(`${API_URL}/user/avatar`, {
                        method: 'PUT',
                        credentials: 'include',
                        headers: {
                            'Content-Type': 'application/json',
                            ...getAuthHeaders()
                        },
                        body: JSON.stringify({ avatar: avatarDataUrl })
                    });

                    const data = await response.json().catch(() => ({}));
                    if (response.ok) {
                        updateCurrentUser({ avatar_url: data.avatar_url || '' });
                        addToast('Avatar updated', 'success');
                    } else {
                        addToast(data.error || 'Failed to update avatar', 'error');
                    }
                } catch (err) {
                    addToast(err.message || 'Failed to update avatar', 'error');
                }
                setAvatarUploading(false);
                e.target.value = '';
            };

            const handleAvatarRemove = async () => {
                setAvatarUploading(true);
                try {
                    const response = await fetch(`${API_URL}/user/avatar`, {
                        method: 'DELETE',
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    const data = await response.json().catch(() => ({}));
                    if (response.ok) {
                        updateCurrentUser({ avatar_url: '' });
                        addToast('Avatar removed', 'success');
                    } else {
                        addToast(data.error || 'Failed to remove avatar', 'error');
                    }
                } catch (err) {
                    addToast(err.message || 'Failed to remove avatar', 'error');
                }
                setAvatarUploading(false);
            };
            
            // LW: Feb 2026 - API Token management functions
            const fetchTokens = async () => {
                setTokensLoading(true);
                try {
                    const response = await fetch(`${API_URL}/auth/tokens`, {
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if (response.ok) {
                        const data = await response.json();
                        setTokens(data.tokens || []);
                    }
                } catch (e) { console.error('fetchTokens error:', e); }
                finally { setTokensLoading(false); }
            };
            
            const createToken = async () => {
                if (!newTokenName.trim()) return;
                setLoading(true);
                try {
                    const body = { name: newTokenName.trim() };
                    if (newTokenRole) body.role = newTokenRole;
                    if (newTokenExpiry) body.expires_days = parseInt(newTokenExpiry);
                    
                    const response = await fetch(`${API_URL}/auth/tokens`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
                        body: JSON.stringify(body)
                    });
                    const data = await response.json();
                    if (data.success) {
                        setCreatedToken(data.token);
                        setNewTokenName(''); setNewTokenRole(''); setNewTokenExpiry('');
                        fetchTokens();
                        if (addToast) addToast('Token created - copy it now, it won\'t be shown again!', 'warning');
                    } else {
                        if (addToast) addToast(data.error || 'Failed to create token', 'error');
                    }
                } catch (e) { if (addToast) addToast('Network error', 'error'); }
                finally { setLoading(false); }
            };
            
            const revokeToken = async (tokenId) => {
                try {
                    const response = await fetch(`${API_URL}/auth/tokens/${tokenId}`, {
                        method: 'DELETE',
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if (response.ok) {
                        fetchTokens();
                        if (addToast) addToast('Token revoked', 'success');
                    }
                } catch (e) { if (addToast) addToast('Failed to revoke token', 'error'); }
            };
            
            const copyToken = (token) => {
                navigator.clipboard.writeText(token).then(() => {
                    setTokenCopied(true);
                    setTimeout(() => setTokenCopied(false), 3000);
                });
            };
            
            const fetch2FAStatus = async () => {
                try {
                    const response = await fetch(`${API_URL}/auth/2fa/status`, {
                        credentials: 'include',  // MK: Fix - need cookies for session auth
                        headers: getAuthHeaders()
                    });
                    if (response && response.ok) {
                        setTwoFAStatus(await response.json());
                    }
                } catch (err) {
                    console.error('fetching 2FA status:', err);
                }
            };
            
            const handleChangePassword = async (e) => {
                e.preventDefault();
                if (newPassword !== confirmPassword) {
                    addToast(t('passwordsDoNotMatch'), 'error');
                    return;
                }
                if (newPassword.length < 4) {
                    addToast(t('passwordTooShort'), 'error');
                    return;
                }
                
                setLoading(true);
                try {
                    const response = await fetch(`${API_URL}/auth/change-password`, {
                        method: 'POST',
                        credentials: 'include',  // MK: Fix - need cookies for session auth
                        headers: {
                            'Content-Type': 'application/json',
                            ...getAuthHeaders()
                        },
                        body: JSON.stringify({
                            current_password: currentPassword,
                            new_password: newPassword
                        })
                    });
                    
                    if (response && response.ok) {
                        const data = await response.json().catch(() => ({}));
                        setCurrentPassword(''); setNewPassword(''); setConfirmPassword('');
                        // NS 2026-04-24 — server now invalidates ALL user sessions on password
                        // change (incl. the current one). Force a hard redirect to login so the
                        // user can't keep clicking in a dead UI.
                        if (data.relogin_required) {
                            addToast(t('passwordChangedReloginRequired') || 'Password changed — please sign in again.', 'success');
                            // give the toast a breath, then hard-reload to wash out in-memory state
                            setTimeout(() => { window.location.href = '/'; }, 1200);
                        } else {
                            addToast(t('passwordResetSuccess'), 'success');
                        }
                    } else {
                        const data = await response.json();
                        addToast(data.error || 'Error', 'error');
                    }
                } catch (err) {
                    addToast(t('connectionError'), 'error');
                }
                setLoading(false);
            };
            
            const handleSetup2FA = async () => {
                setLoading(true);
                try {
                    const response = await fetch(`${API_URL}/auth/2fa/setup`, {
                        method: 'POST',
                        credentials: 'include',  // MK: Fix - need cookies for session auth
                        headers: getAuthHeaders()
                    });
                    
                    if (response && response.ok) {
                        setSetupData(await response.json());
                    } else {
                        const data = await response.json();
                        addToast(data.error || 'Error', 'error');
                    }
                } catch (err) {
                    addToast(t('connectionError'), 'error');
                }
                setLoading(false);
            };
            
            const handleVerify2FA = async () => {
                if (totpCode.length !== 6) return;
                
                setLoading(true);
                try {
                    const response = await fetch(`${API_URL}/auth/2fa/verify`, {
                        method: 'POST',
                        credentials: 'include',  // MK: Fix - need cookies for session auth
                        headers: {
                            'Content-Type': 'application/json',
                            ...getAuthHeaders()
                        },
                        body: JSON.stringify({ code: totpCode })
                    });
                    
                    if (response && response.ok) {
                        addToast(t('twoFactorEnabled'), 'success');
                        setSetupData(null);
                        setTotpCode('');
                        fetch2FAStatus();
                    } else {
                        const data = await response.json();
                        addToast(data.error || t('invalid2FACode'), 'error');
                    }
                } catch (err) {
                    addToast(t('connectionError'), 'error');
                }
                setLoading(false);
            };
            
            const handleDisable2FA = async () => {
                if (!disablePassword) {
                    addToast(t('currentPassword') + ' required', 'error');
                    return;
                }
                
                setLoading(true);
                try {
                    const response = await fetch(`${API_URL}/auth/2fa/disable`, {
                        method: 'POST',
                        credentials: 'include',  // MK: Fix - need cookies for session auth
                        headers: {
                            'Content-Type': 'application/json',
                            ...getAuthHeaders()
                        },
                        body: JSON.stringify({ password: disablePassword })
                    });
                    
                    if (response && response.ok) {
                        addToast(t('twoFactorDisabled'), 'success');
                        setDisablePassword('');
                        fetch2FAStatus();
                    } else {
                        const data = await response.json();
                        addToast(data.error || 'Error', 'error');
                    }
                } catch (err) {
                    addToast(t('connectionError'), 'error');
                }
                setLoading(false);
            };
            
            if (!isOpen) return null;

            // LW: corporate corporate chrome – flat tabs, soft borders, no orange
            const overlayCls = isCorporate
                ? "corp-vm-modal-overlay"
                : "fixed inset-0 z-[60] flex items-center justify-center p-4 bg-black/80";
            const panelCls = isCorporate
                ? "corp-vm-modal"
                : "w-full max-w-2xl max-h-[90vh] bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl overflow-hidden flex flex-col";
            const tabsWrapCls = isCorporate ? "corp-vm-modal-tabs" : "flex border-b border-proxmox-border";
            const tabCls = (active) => isCorporate
                ? `corp-vm-modal-tab${active ? ' active' : ''}`
                : `flex-1 px-4 py-3 text-sm font-medium transition-colors flex items-center justify-center gap-2 ${active ? 'text-proxmox-orange border-b-2 border-proxmox-orange' : 'text-gray-400 hover:text-white'}`;

            return(
                <div ref={layerRef} className={overlayCls} onClick={onClose}>
                    <div
                        className={panelCls}
                        onClick={e => e.stopPropagation()}
                        style={isCorporate ? {maxWidth: '760px', width: '100%'} : undefined}
                    >
                        {/* Header */}
                        {isCorporate ? (
                            <div className="corp-vm-modal-header">
                                <div className="flex items-center gap-3 min-w-0 flex-1">
                                    <UserAvatar user={user} sizeClass="w-9 h-9" textClass="text-sm" />
                                    <div className="min-w-0">
                                        <div className="corp-vm-modal-title truncate">{t('myProfile')}</div>
                                        <div className="corp-vm-modal-meta truncate">{user?.display_name || user?.username}</div>
                                    </div>
                                </div>
                                <div className="corp-vm-modal-actions">
                                    <button onClick={onClose} className="corp-vm-btn corp-vm-btn-ghost" title={t('close') || 'Close'}>
                                        <Icons.X />
                                    </button>
                                </div>
                            </div>
                        ) : (
                            <div className="flex items-center justify-between p-6 border-b border-proxmox-border">
                                <div className="flex items-center gap-3">
                                    <UserAvatar user={user} sizeClass="w-10 h-10" textClass="text-base" />
                                    <div>
                                        <h2 className="text-xl font-bold text-white">{t('myProfile')}</h2>
                                        <p className="text-sm text-gray-400">{user?.display_name || user?.username}</p>
                                    </div>
                                </div>
                                <button onClick={onClose} className="p-2 rounded-lg hover:bg-proxmox-dark text-gray-400 hover:text-white">
                                    <Icons.X />
                                </button>
                            </div>
                        )}

                        {/* Tabs */}
                        <div className={tabsWrapCls}>
                            <button
                                onClick={() => setActiveTab('appearance')}
                                className={tabCls(activeTab === 'appearance')}
                            >
                                <Icons.Palette />
                                {t('appearance') || 'Appearance'}
                            </button>
                            <button
                                onClick={() => setActiveTab('security')}
                                className={tabCls(activeTab === 'security')}
                            >
                                <Icons.Lock />
                                {t('security')}
                            </button>
                            <button
                                onClick={() => setActiveTab('tokens')}
                                className={tabCls(activeTab === 'tokens')}
                            >
                                <Icons.Key />
                                API Tokens
                            </button>
                            <button
                                onClick={() => setActiveTab('sessions')}
                                className={tabCls(activeTab === 'sessions')}
                            >
                                <Icons.Monitor />
                                {t('activeSessions') || 'Sessions'}
                            </button>
                        </div>
                        
                        {/* Content */}
                        <div className={isCorporate ? "corp-vm-modal-body" : "flex-1 overflow-auto p-6"}>
                            {/* Appearance Tab */}
                            {activeTab === 'appearance' && (
                                <div className="space-y-6">
                                    <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                                        <div className="flex items-center gap-4">
                                            <UserAvatar user={user} sizeClass="w-16 h-16" textClass="text-xl" />
                                            <div className="flex-1 min-w-0">
                                                <h3 className="text-white font-medium">{t('profilePicture') || 'Profile Picture'}</h3>
                                                <p className="text-sm text-gray-400">
                                                    {t('profilePictureDesc') || 'Upload a personal avatar for the dashboard and user management overview.'}
                                                </p>
                                                <p className="text-xs text-gray-500 mt-1">PNG, JPEG, GIF, or WebP up to 512 KB.</p>
                                            </div>
                                        </div>
                                        <div className="flex flex-wrap gap-2 mt-4">
                                            <input
                                                ref={avatarInputRef}
                                                type="file"
                                                accept="image/png,image/jpeg,image/gif,image/webp"
                                                onChange={handleAvatarSelected}
                                                className="hidden"
                                            />
                                            <button
                                                onClick={() => avatarInputRef.current?.click()}
                                                disabled={avatarUploading}
                                                className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm font-medium disabled:opacity-50 flex items-center gap-2"
                                            >
                                                {avatarUploading ? <Icons.Loader className="w-4 h-4 animate-spin" /> : <Icons.Upload className="w-4 h-4" />}
                                                {user?.avatar_url ? (t('changeAvatar') || 'Change Avatar') : (t('uploadAvatar') || 'Upload Avatar')}
                                            </button>
                                            {user?.avatar_url && (
                                                <button
                                                    onClick={handleAvatarRemove}
                                                    disabled={avatarUploading}
                                                    className="px-4 py-2 bg-red-500/10 border border-red-500/20 text-red-400 hover:bg-red-500/20 rounded-lg text-sm font-medium disabled:opacity-50"
                                                >
                                                    {t('removeAvatar') || 'Remove Avatar'}
                                                </button>
                                            )}
                                        </div>
                                    </div>

                                    {/* #742: the theme grid is hidden in the Corporate layout — corporate
                                        light/dark is driven by the toggle in the top bar, so the personal
                                        themes here don't apply there and would look "ignored".
                                        isCorporate is the layout in use, a pinned one included (#1189) */}
                                    {!isCorporate && (<>
                                    <div>
                                        <h3 className="text-lg font-semibold text-white mb-2 flex items-center gap-2">
                                            <Icons.Palette />
                                            {t('chooseTheme') || 'Choose Your Theme'}
                                        </h3>
                                        <p className="text-sm text-gray-400 mb-4">
                                            {t('themePersonal') || 'Select a theme that suits your style. This setting is personal and only affects your account.'}
                                        </p>
                                    </div>
                                    
                                    <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
                                        {Object.entries(PEGAPROX_THEMES).map(([key, theme]) => {
                                            const isActive = (user?.theme || 'proxmoxDark') === key;
                                            return (
                                                <button
                                                    key={key}
                                                    onClick={async () => {
                                                        setSelectedTheme(key);
                                                        const result = await updatePreferences({ theme: key });
                                                        if (result.success) {
                                                            addToast(`${t('themeChanged') || 'Theme changed to'} ${theme.name}`, 'success');
                                                        } else {
                                                            addToast(t('themeChangeFailed') || 'Failed to save theme', 'error');
                                                        }
                                                    }}
                                                    className={`p-3 rounded-xl border-2 transition-all hover:scale-105 ${
                                                        isActive 
                                                            ? 'border-proxmox-orange ring-2 ring-proxmox-orange/30' 
                                                            : 'border-proxmox-border hover:border-gray-500'
                                                    }`}
                                                    title={theme.description || theme.name}
                                                >
                                                    <div 
                                                        className="h-16 rounded-lg mb-2 relative overflow-hidden"
                                                        style={{ 
                                                            background: theme.colors.darker,
                                                            border: `1px solid ${theme.colors.border}`
                                                        }}
                                                    >
                                                        <div className="absolute left-0 top-0 bottom-0 w-4" style={{ background: theme.colors.dark }} />
                                                        <div 
                                                            className="absolute right-2 top-2 bottom-2 left-6 rounded"
                                                            style={{ 
                                                                background: theme.colors.card,
                                                                border: `1px solid ${theme.colors.border}`
                                                            }}
                                                        >
                                                            <div 
                                                                className="w-3/4 h-1.5 rounded-full m-1.5"
                                                                style={{ background: theme.colors.primary }}
                                                            />
                                                        </div>
                                                        {isActive && (
                                                            <div className="absolute top-1 right-1 bg-proxmox-orange rounded-full p-0.5">
                                                                <Icons.Check className="w-3 h-3 text-white" />
                                                            </div>
                                                        )}
                                                    </div>
                                                    <div className="flex items-center justify-center gap-1.5">
                                                        <span className="text-lg">{theme.icon}</span>
                                                        <span className="text-xs font-medium">{theme.name}</span>
                                                    </div>
                                                </button>
                                            );
                                        })}
                                    </div>
                                    </>)}
                                    
                                    {/* LW: Feb 2026 - Layout Selector (Modern vs Corporate) */}
                                    <div className="pt-4 border-t border-proxmox-border">
                                        <h3 className="text-sm font-semibold text-white mb-1 flex items-center gap-2">
                                            <Icons.Grid className="w-4 h-4" />
                                            {t('layoutStyle') || 'Layout Style'}
                                        </h3>
                                        {/* LW Oct 2026 (#1189) - pinned for everyone, so no cards to pick from */}
                                        {layoutLock ? (
                                            <p className="text-xs text-gray-400" data-ui-lock="layout">
                                                {t('uiLayoutLockedHint') || 'Layout set by your administrator'}
                                            </p>
                                        ) : (<>
                                        <p className="text-xs text-gray-400 mb-3">
                                            {t('layoutStyleDesc') || 'Choose between modern dashboard or corporate enterprise style.'}
                                        </p>
                                        {/* LW Dec 2026 - Corporate Redesigned took the place of classic Corporate, which is gone with 1.6 */}
                                        <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
                                            {/* Modern layout card */}
                                            <button
                                                onClick={async () => {
                                                    const result = await updatePreferences({ ui_layout: 'modern', theme: 'proxmoxDark' });
                                                    if (result.success) addToast(`${t('layoutStyle')}: ${t('layoutModern') || 'Modern'}`, 'success');
                                                }}
                                                className={`p-3 rounded-xl border-2 transition-all hover:scale-105 text-left ${
                                                    (user?.ui_layout || 'modern') === 'modern'
                                                        ? 'border-proxmox-orange ring-2 ring-proxmox-orange/30'
                                                        : 'border-proxmox-border hover:border-gray-500'
                                                }`}
                                            >
                                                <div className="h-16 rounded-lg mb-2 relative overflow-hidden bg-proxmox-dark border border-proxmox-border">
                                                    {/* Modern preview: gradient sidebar, rounded cards */}
                                                    <div className="absolute left-0 top-0 bottom-0 w-5 bg-gradient-to-b from-proxmox-orange/30 to-purple-500/20" />
                                                    <div className="absolute right-1.5 top-1.5 left-7 h-2 rounded-full bg-proxmox-orange/40" />
                                                    <div className="absolute right-1.5 top-5 left-7 bottom-1.5 rounded-lg bg-proxmox-card border border-proxmox-border">
                                                        <div className="flex gap-1 p-1">
                                                            <div className="w-2 h-1.5 rounded-full bg-proxmox-orange/50" />
                                                            <div className="w-2 h-1.5 rounded-full bg-gray-600" />
                                                            <div className="w-2 h-1.5 rounded-full bg-gray-600" />
                                                        </div>
                                                    </div>
                                                    {(user?.ui_layout || 'modern') === 'modern' && (
                                                        <div className="absolute top-1 right-1 bg-proxmox-orange rounded-full p-0.5">
                                                            <Icons.Check className="w-3 h-3 text-white" />
                                                        </div>
                                                    )}
                                                </div>
                                                <div className="text-center">
                                                    <span className="text-xs font-medium">{t('layoutModern') || 'Modern'}</span>
                                                    <p className="text-[10px] text-gray-500 mt-0.5">{t('layoutModernDesc') || 'Cards, animations, gradients'}</p>
                                                </div>
                                            </button>
                                            {/* LW Oct 2026 - Corporate Redesigned: Corporate with the redesigned skin */}
                                            <button
                                                data-layout-pick="corporate-redesigned"
                                                onClick={async () => {
                                                    const corpTheme = localStorage.getItem('corp-theme') === 'light' ? 'corporateLight' : 'corporateDark';
                                                    const result = await updatePreferences({ ui_layout: 'corporate-redesigned', theme: corpTheme });
                                                    if (result.success) addToast(`${t('layoutStyle')}: ${t('layoutCorporateRedesigned')}`, 'success');
                                                }}
                                                className={`p-3 rounded-xl border-2 transition-all hover:scale-105 text-left ${
                                                    user?.ui_layout === 'corporate-redesigned'
                                                        ? 'border-proxmox-orange ring-2 ring-proxmox-orange/30'
                                                        : 'border-proxmox-border hover:border-gray-500'
                                                }`}
                                            >
                                                <div className="h-16 rounded mb-2 relative overflow-hidden border" style={{ background: '#17242c', borderColor: '#344954' }}>
                                                    {/* the picture: slim header, inventory rail, dense rows */}
                                                    <div className="absolute left-0 right-0 top-0 h-2" style={{ background: '#1c2c35', borderBottom: '1px solid #344954' }}>
                                                        <div className="absolute top-0.5 left-1 w-3 h-1" style={{ background: '#55b6d0' }} />
                                                    </div>
                                                    <div className="absolute left-0 top-2 bottom-0 w-5" style={{ background: '#1c2c35', borderRight: '1px solid #344954' }}>
                                                        <div className="mt-1 ml-1 space-y-1">
                                                            <div className="w-3 h-0.5" style={{ background: '#55b6d0' }} />
                                                            <div className="w-2.5 h-0.5 ml-1" style={{ background: '#718792' }} />
                                                            <div className="w-2.5 h-0.5 ml-1" style={{ background: '#718792' }} />
                                                        </div>
                                                    </div>
                                                    <div className="absolute right-1.5 left-7 bottom-1.5 space-y-1" style={{ top: 14, background: '#20333e', border: '1px solid #293d47' }}>
                                                        <div className="h-1" style={{ background: '#263c47' }} />
                                                        <div className="mx-1 h-0.5" style={{ background: '#344954' }} />
                                                        <div className="mx-1 h-0.5" style={{ background: '#344954' }} />
                                                        <div className="mx-1 h-0.5" style={{ background: '#344954' }} />
                                                    </div>
                                                    {user?.ui_layout === 'corporate-redesigned' && (
                                                        <div className="absolute top-1 right-1 bg-proxmox-orange rounded-full p-0.5">
                                                            <Icons.Check className="w-3 h-3 text-white" />
                                                        </div>
                                                    )}
                                                </div>
                                                <div className="text-center">
                                                    <span className="text-xs font-medium">{t('layoutCorporateRedesigned')}</span>
                                                    <p className="text-[10px] text-gray-500 mt-0.5">{t('layoutCorporateRedesignedDesc')}</p>
                                                </div>
                                            </button>
                                            {/* Cloud layout card (Preview) — NS 2026-06-05 */}
                                            <button
                                                onClick={async () => {
                                                    const result = await updatePreferences({ ui_layout: 'cloud', theme: 'cloud' });
                                                    if (result.success) addToast(`${t('layoutStyle')}: Cloud`, 'success');
                                                }}
                                                className={`p-3 rounded-xl border-2 transition-all hover:scale-105 text-left ${
                                                    user?.ui_layout === 'cloud'
                                                        ? 'border-proxmox-orange ring-2 ring-proxmox-orange/30'
                                                        : 'border-proxmox-border hover:border-gray-500'
                                                }`}
                                            >
                                                <div className="h-16 rounded-lg mb-2 relative overflow-hidden border" style={{ background: '#0a1628', borderColor: '#1e3a52' }}>
                                                    {/* Cloud preview: airy card grid, teal accent */}
                                                    <div className="absolute inset-1.5 grid grid-cols-2 gap-1">
                                                        <div className="rounded" style={{ background: '#16304a', border: '1px solid #1e3a52' }} />
                                                        <div className="rounded" style={{ background: '#16304a', border: '1px solid #1e3a52' }} />
                                                        <div className="rounded" style={{ background: '#16304a', border: '1px solid #1e3a52' }} />
                                                        <div className="rounded flex items-center justify-center" style={{ background: '#16304a', border: '1px solid #22d3ee' }}>
                                                            <div className="w-3 h-0.5 rounded-full" style={{ background: '#22d3ee' }} />
                                                        </div>
                                                    </div>
                                                    {user?.ui_layout === 'cloud' && (
                                                        <div className="absolute top-1 right-1 bg-proxmox-orange rounded-full p-0.5">
                                                            <Icons.Check className="w-3 h-3 text-white" />
                                                        </div>
                                                    )}
                                                </div>
                                                <div className="text-center">
                                                    <span className="text-xs font-medium inline-flex items-center justify-center gap-1">☁️ Cloud <span className="text-[8px] px-1 rounded" style={{ background: 'rgba(34,211,238,0.15)', color: '#22d3ee' }}>PREVIEW</span></span>
                                                    <p className="text-[10px] text-gray-500 mt-0.5">{t('layoutCloudDesc') || 'Airy card grid, teal'}</p>
                                                </div>
                                            </button>
                                        </div>
                                        </>)}
                                    </div>

                                    {/* NS: TaskBar Auto-Expand Setting - Feb 2026 */}
                                    <div className="pt-4 border-t border-proxmox-border">
                                        <div className="flex items-center justify-between">
                                            <div className="flex items-center gap-3">
                                                <div className="p-2 rounded-lg bg-blue-500/10">
                                                    <Icons.Layers className="w-5 h-5 text-blue-400" />
                                                </div>
                                                <div>
                                                    <p className="text-sm font-medium text-white">{t('taskbarAutoExpand') || 'TaskBar Auto-Expand'}</p>
                                                    <p className="text-xs text-gray-400">{t('taskbarAutoExpandDesc') || 'Automatically expand TaskBar when new tasks start'}</p>
                                                </div>
                                            </div>
                                            <button
                                                onClick={async () => {
                                                    // NS: Toggle current value - if true/undefined -> false, if false -> true
                                                    const currentValue = user?.taskbar_auto_expand !== false;
                                                    const newValue = !currentValue;
                                                    console.log('TaskBar auto-expand toggle:', currentValue, '->', newValue);
                                                    const result = await updatePreferences({ taskbar_auto_expand: newValue });
                                                    if (result.success) {
                                                        addToast(newValue ? (t('taskbarAutoExpandEnabled') || 'TaskBar auto-expand enabled') : (t('taskbarAutoExpandDisabled') || 'TaskBar auto-expand disabled'), 'success');
                                                    }
                                                }}
                                                className={`relative w-12 h-6 rounded-full transition-colors ${
                                                    user?.taskbar_auto_expand !== false ? 'bg-proxmox-orange' : 'bg-gray-600'
                                                }`}
                                            >
                                                <span className={`absolute top-1 w-4 h-4 rounded-full bg-white transition-transform ${
                                                    user?.taskbar_auto_expand !== false ? 'left-7' : 'left-1'
                                                }`} />
                                            </button>
                                        </div>
                                    </div>

                                    {/* NS Jul 2026 — show VMIDs in the corporate sidebar tree */}
                                    {isCorporate && (
                                    <div className="pt-4 border-t border-proxmox-border">
                                        <div className="flex items-center justify-between">
                                            <div className="flex items-center gap-3">
                                                <div className="p-2 rounded-lg bg-blue-500/10">
                                                    <Icons.Tag className="w-5 h-5 text-blue-400" />
                                                </div>
                                                <div>
                                                    <p className="text-sm font-medium text-white">{t('showVmidSidebar') || 'Show VM IDs in sidebar'}</p>
                                                    <p className="text-xs text-gray-400">{t('showVmidSidebarDesc') || 'Show the VMID next to each guest name in the sidebar tree'}</p>
                                                </div>
                                            </div>
                                            <button
                                                onClick={async () => {
                                                    const newValue = !(user?.sidebar_show_vmid === true);
                                                    const result = await updatePreferences({ sidebar_show_vmid: newValue });
                                                    if (result.success) addToast(newValue ? (t('showVmidSidebarOn') || 'VM IDs shown in sidebar') : (t('showVmidSidebarOff') || 'VM IDs hidden'), 'success');
                                                }}
                                                className={`relative w-12 h-6 rounded-full transition-colors ${user?.sidebar_show_vmid === true ? 'bg-proxmox-orange' : 'bg-gray-600'}`}
                                            >
                                                <span className={`absolute top-1 w-4 h-4 rounded-full bg-white transition-transform ${user?.sidebar_show_vmid === true ? 'left-7' : 'left-1'}`} />
                                            </button>
                                        </div>
                                    </div>
                                    )}

                                    {/* NS Jun 2026 — language moved from corporate header into profile prefs */}
                                    {/* #1167: a pinned language says so here in every layout, no header has a switcher then */}
                                    {(isCorporate || languageLocked) && (
                                        <div className="pt-4 border-t border-proxmox-border">
                                            <div className="flex items-center justify-between">
                                                <div className="flex items-center gap-3">
                                                    <Icons.Globe className="w-5 h-5 text-gray-400" />
                                                    <div>
                                                        <p className="text-sm font-medium text-white">{t('languagePreference') || 'Language'}</p>
                                                        <p className="text-xs text-gray-500">{t('languagePreferenceDesc') || 'Interface language for your account'}</p>
                                                    </div>
                                                </div>
                                                {languageLocked
                                                    ? <span className="text-xs text-gray-400" data-ui-lock="language">{t('uiLanguageLockedHint') || 'Set by your administrator'}</span>
                                                    : <LanguageSwitcher />}
                                            </div>
                                        </div>
                                    )}

                                    {/* NS: 24h/12h time format toggle (#215) */}
                                    <div className="pt-4 border-t border-proxmox-border">
                                        <div className="flex items-center justify-between">
                                            <div className="flex items-center gap-3">
                                                <Icons.Clock className="w-5 h-5 text-gray-400" />
                                                <div>
                                                    <p className="text-sm font-medium text-white">{t('timeFormat') || 'Time Format'}</p>
                                                    <p className="text-xs text-gray-500">{t('timeFormatDesc') || '24-hour or 12-hour clock'}</p>
                                                </div>
                                            </div>
                                            <select
                                                value={localStorage.getItem('pegaprox-time-format') || '24h'}
                                                onChange={e => { localStorage.setItem('pegaprox-time-format', e.target.value); addToast(t('timeFormatChanged') || 'Time format updated', 'success'); }}
                                                className="px-3 py-1.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm"
                                            >
                                                <option value="24h">24h (14:30)</option>
                                                <option value="12h">12h (2:30 PM)</option>
                                            </select>
                                        </div>
                                    </div>

                                    {/* NS Apr 2026 (#342) — disable modern-layout noise overlay */}
                                    <div className="pt-4 border-t border-proxmox-border">
                                        <div className="flex items-center justify-between">
                                            <div className="flex items-center gap-3">
                                                <Icons.Eye className="w-5 h-5 text-gray-400" />
                                                <div>
                                                    <p className="text-sm font-medium text-white">{t('disableNoiseOverlay') || 'Disable noise overlay'}</p>
                                                    <p className="text-xs text-gray-500">{t('disableNoiseOverlayDesc') || 'Removes the subtle dithering texture on the modern layout'}</p>
                                                </div>
                                            </div>
                                            <button
                                                onClick={() => {
                                                    const off = localStorage.getItem('pegaprox-noise') !== 'off';
                                                    localStorage.setItem('pegaprox-noise', off ? 'off' : 'on');
                                                    if (off) document.body.setAttribute('data-noise', 'off');
                                                    else document.body.removeAttribute('data-noise');
                                                    addToast(t('settingsSaved') || 'Saved', 'success');
                                                }}
                                                className={`relative w-12 h-6 rounded-full transition-colors ${
                                                    localStorage.getItem('pegaprox-noise') === 'off' ? 'bg-emerald-500' : 'bg-proxmox-dark border border-proxmox-border'
                                                }`}
                                            >
                                                <div className={`absolute top-0.5 w-5 h-5 rounded-full bg-white transition-transform ${
                                                    localStorage.getItem('pegaprox-noise') === 'off' ? 'left-7' : 'left-1'
                                                }`} />
                                            </button>
                                        </div>
                                    </div>

                                    {/* MK Apr 2026 — Stable VNC Mode (D). Adds an inner AES-256-GCM layer
                                        that survives middlebox TLS-inspection / EDR byte-mangling. Off by
                                        default (small CPU overhead) — opt-in for environments where the
                                        VNC console fails with "Authentication failed" or randomly disconnects. */}
                                    <div className="pt-4 border-t border-proxmox-border">
                                        <div className="flex items-center justify-between">
                                            <div className="flex items-center gap-3">
                                                <Icons.Lock className="w-5 h-5 text-gray-400" />
                                                <div>
                                                    <p className="text-sm font-medium text-white">{t('stableVncMode') || 'Stable VNC Mode'}</p>
                                                    <p className="text-xs text-gray-500">{t('stableVncModeDesc') || 'Wraps VNC frames in AES-256-GCM. Use if your network has HTTPS inspection (CrowdStrike, Palo Alto, Zscaler, …) interfering with the VNC console.'}</p>
                                                </div>
                                            </div>
                                            <button
                                                onClick={() => {
                                                    const next = !stableVncOn;
                                                    setStableVncOn(next);
                                                    localStorage.setItem('pegaprox-vnc-stable-mode', next ? '1' : '0');
                                                    addToast((t('settingsSaved') || 'Saved') + (next ? ' — ' + (t('stableVncModeNote') || 'next VNC connect uses encrypted tunnel') : ''), 'success');
                                                }}
                                                // MK Apr 2026 — flex-shrink-0 + ml-4: long description text was
                                                // squeezing the toggle; the knob looked off-position because the
                                                // button itself was being compressed below 48×24.
                                                className={`flex-shrink-0 ml-4 relative w-12 h-6 rounded-full transition-colors ${
                                                    stableVncOn ? 'bg-emerald-500' : 'bg-proxmox-dark border border-proxmox-border'
                                                }`}
                                            >
                                                <div className={`absolute top-0.5 w-5 h-5 rounded-full bg-white transition-transform ${
                                                    stableVncOn ? 'left-7' : 'left-1'
                                                }`} />
                                            </button>
                                        </div>
                                    </div>

                                    {/* LW Apr 2026 (#299) — default nodes collapsed in cluster overview */}
                                    <div className="pt-4 border-t border-proxmox-border">
                                        <div className="flex items-center justify-between">
                                            <div className="flex items-center gap-3">
                                                <Icons.Server className="w-5 h-5 text-gray-400" />
                                                <div>
                                                    <p className="text-sm font-medium text-white">{t('collapseNodesDefault') || 'Collapse nodes by default'}</p>
                                                    <p className="text-xs text-gray-500">{t('collapseNodesDefaultDesc') || 'Cluster overview starts with every node minimized'}</p>
                                                </div>
                                            </div>
                                            <button
                                                onClick={() => {
                                                    const cur = localStorage.getItem('pegaprox-nodes-default-collapsed') === '1';
                                                    const next = !cur;
                                                    localStorage.setItem('pegaprox-nodes-default-collapsed', next ? '1' : '0');
                                                    // wipe the per-node overrides so the new default takes effect immediately
                                                    localStorage.removeItem('pegaprox-collapsed-nodes');
                                                    // poke the dashboard to re-sync state without requiring a refresh
                                                    try { window.dispatchEvent(new CustomEvent('pegaprox-node-collapse-pref', { detail: next })); } catch(_) {}
                                                    addToast(next ? (t('collapseNodesOn') || 'Nodes will start collapsed') : (t('collapseNodesOff') || 'Nodes will start expanded'), 'success');
                                                }}
                                                className={`relative w-12 h-6 rounded-full transition-colors ${localStorage.getItem('pegaprox-nodes-default-collapsed') === '1' ? 'bg-proxmox-orange' : 'bg-proxmox-border'}`}
                                            >
                                                <span className={`absolute top-1 w-4 h-4 rounded-full bg-white transition-transform ${
                                                    localStorage.getItem('pegaprox-nodes-default-collapsed') === '1' ? 'left-7' : 'left-1'
                                                }`} />
                                            </button>
                                        </div>
                                    </div>

                                    <p className="text-xs text-gray-500 text-center">
                                        {t('themeNote') || 'Theme changes are applied immediately and saved to your account.'}
                                    </p>
                                </div>
                            )}
                            
                            {activeTab === 'security' && (
                                <div className="space-y-6">
                                    {/* Password Change — only for local users (#164) */}
                                    <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                                        <h3 className="text-white font-medium mb-4 flex items-center gap-2">
                                            <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z" />
                                            </svg>
                                            {t('resetPassword')}
                                        </h3>
                                        {user?.auth_source && user.auth_source !== 'local' ? (
                                            <div className="text-sm text-gray-400 py-2">
                                                <p>{t('passwordManagedExternally') || `Your password is managed by ${user.auth_source === 'ldap' ? 'LDAP / Active Directory' : user.auth_source === 'entra' ? 'Microsoft Entra ID' : 'your identity provider'}.`}</p>
                                                <p className="text-xs text-gray-500 mt-1">{t('passwordManagedExternallyHint') || 'Please change your password directly in your directory service.'}</p>
                                            </div>
                                        ) : (
                                        <form onSubmit={handleChangePassword} className="space-y-3">
                                            <input
                                                type="password"
                                                value={currentPassword}
                                                onChange={e => setCurrentPassword(e.target.value)}
                                                placeholder={t('currentPassword')}
                                                className="w-full px-3 py-2 bg-proxmox-darker border border-proxmox-border rounded-lg text-white text-sm"
                                                required
                                            />
                                            <input
                                                type="password"
                                                value={newPassword}
                                                onChange={e => setNewPassword(e.target.value)}
                                                placeholder={t('newPassword')}
                                                className="w-full px-3 py-2 bg-proxmox-darker border border-proxmox-border rounded-lg text-white text-sm"
                                                required
                                            />
                                            <p className="text-xs text-gray-500 -mt-1 mb-1">{getPasswordPolicyHint()}</p>
                                            <input
                                                type="password"
                                                value={confirmPassword}
                                                onChange={e => setConfirmPassword(e.target.value)}
                                                placeholder={t('confirmPassword')}
                                                className="w-full px-3 py-2 bg-proxmox-darker border border-proxmox-border rounded-lg text-white text-sm"
                                                required
                                            />
                                            <button
                                                type="submit"
                                                disabled={loading}
                                                className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm font-medium disabled:opacity-50"
                                            >
                                                {t('resetPassword')}
                                            </button>
                                        </form>
                                        )}
                                    </div>
                                    
                                    {/* 2FA Section */}
                                    <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                                        <h3 className="text-white font-medium mb-4 flex items-center gap-2">
                                            <Icons.Shield />
                                            {t('twoFactorAuth')}
                                        </h3>
                                        
                                        {!twoFAStatus.available ? (
                                            <p className="text-gray-400 text-sm">
                                                2FA nicht verfügbar. Server benötigt: pip install pyotp qrcode[pil]
                                            </p>
                                        ) : twoFAStatus.enabled ? (
                                            <div className="space-y-3">
                                                <div className="flex items-center gap-2 text-green-400">
                                                    <Icons.Check />
                                                    <span>{t('twoFactorEnabled')}</span>
                                                </div>
                                                <div className="flex gap-2">
                                                    <input
                                                        type="password"
                                                        value={disablePassword}
                                                        onChange={e => setDisablePassword(e.target.value)}
                                                        placeholder={t('currentPassword')}
                                                        className="flex-1 px-3 py-2 bg-proxmox-darker border border-proxmox-border rounded-lg text-white text-sm"
                                                    />
                                                    <button
                                                        onClick={handleDisable2FA}
                                                        disabled={loading || !disablePassword}
                                                        className="px-4 py-2 bg-red-600 hover:bg-red-700 rounded-lg text-sm font-medium disabled:opacity-50"
                                                    >
                                                        {t('disable2FA')}
                                                    </button>
                                                </div>
                                            </div>
                                        ) : setupData ? (
                                            <div className="space-y-4">
                                                <p className="text-gray-400 text-sm">{t('scan2FACode')}</p>
                                                <div className="flex justify-center">
                                                    <img src={setupData.qr_code} alt="QR Code" className="rounded-lg" />
                                                </div>
                                                <div className="text-center">
                                                    <p className="text-xs text-gray-500 mb-1">{t('secretKey')}:</p>
                                                    <code className="text-xs text-proxmox-orange bg-proxmox-darker px-2 py-1 rounded">
                                                        {setupData.secret}
                                                    </code>
                                                </div>
                                                <div className="flex gap-2">
                                                    <input
                                                        type="text"
                                                        value={totpCode}
                                                        onChange={e => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                                                        placeholder={t('enter2FACode')}
                                                        maxLength={6}
                                                        className="flex-1 px-3 py-2 bg-proxmox-darker border border-proxmox-border rounded-lg text-white text-center text-lg tracking-widest"
                                                    />
                                                    <button
                                                        onClick={handleVerify2FA}
                                                        disabled={loading || totpCode.length !== 6}
                                                        className="px-4 py-2 bg-green-600 hover:bg-green-700 rounded-lg text-sm font-medium disabled:opacity-50"
                                                    >
                                                        {t('verify2FA')}
                                                    </button>
                                                </div>
                                                <button
                                                    onClick={() => setSetupData(null)}
                                                    className="text-sm text-gray-400 hover:text-white"
                                                >
                                                    {t('cancel')}
                                                </button>
                                            </div>
                                        ) : (
                                            <button
                                                onClick={handleSetup2FA}
                                                disabled={loading}
                                                className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm font-medium disabled:opacity-50"
                                            >
                                                {t('setup2FA')}
                                            </button>
                                        )}
                                    </div>

                                    {/* NS Apr 2026 — WebAuthn / FIDO2 hardware keys. 2nd-factor only;
                                        TOTP stays parallel. */}
                                    <HardwareKeysPanel t={t} addToast={addToast} getAuthHeaders={getAuthHeaders} />
                                </div>
                            )}

                            {/* MK: Feb 2026 - API Tokens Tab */}
                            {activeTab === 'tokens' && (
                                <div className="space-y-4">
                                    {/* Created Token Banner - only shown once after creation */}
                                    {createdToken && (
                                        <div className="p-4 bg-yellow-500/10 border border-yellow-500/40 rounded-xl">
                                            <div className="flex items-start gap-2 mb-2">
                                                <Icons.AlertTriangle className="w-5 h-5 text-yellow-400 shrink-0 mt-0.5" />
                                                <p className="text-yellow-400 font-medium text-sm">{t('copyTokenNow') || 'Copy your token now - it won\'t be shown again!'}</p>
                                            </div>
                                            <div className="flex items-center gap-2 mt-2">
                                                <code className="flex-1 bg-proxmox-dark px-3 py-2 rounded text-sm text-green-400 font-mono break-all select-all border border-proxmox-border">{createdToken}</code>
                                                <button onClick={() => copyToken(createdToken)} className="px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded hover:bg-proxmox-hover text-sm shrink-0">
                                                    {tokenCopied ? <Icons.CheckCircle className="w-4 h-4 text-green-400" /> : <Icons.Copy className="w-4 h-4 text-gray-400" />}
                                                </button>
                                            </div>
                                            <button onClick={() => setCreatedToken(null)} className="text-xs text-gray-500 hover:text-gray-300 mt-2">Dismiss</button>
                                        </div>
                                    )}
                                    
                                    {/* Create New Token */}
                                    <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                                        <h3 className="text-white font-medium mb-3 flex items-center gap-2">
                                            <Icons.Plus className="w-4 h-4 text-proxmox-orange" />
                                            Create API Token
                                        </h3>
                                        <div className="space-y-3">
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">Token Name</label>
                                                <input
                                                    type="text"
                                                    value={newTokenName}
                                                    onChange={e => setNewTokenName(e.target.value)}
                                                    placeholder="e.g. ci-pipeline, monitoring, backup-script"
                                                    maxLength={64}
                                                    className="w-full px-3 py-2 bg-proxmox-secondary border border-proxmox-border rounded-lg text-white text-sm"
                                                />
                                            </div>
                                            <div className={`grid ${user?.role === 'admin' ? 'grid-cols-2' : 'grid-cols-1'} gap-3`}>
                                                {/* NS: Only admins can pick a different role - everyone else gets their own */}
                                                {user?.role === 'admin' && (
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Role</label>
                                                    <select
                                                        value={newTokenRole}
                                                        onChange={e => setNewTokenRole(e.target.value)}
                                                        className="w-full px-3 py-2 bg-proxmox-secondary border border-proxmox-border rounded-lg text-white text-sm"
                                                    >
                                                        <option value="">Same as my role</option>
                                                        <option value="viewer">Viewer</option>
                                                        <option value="user">User</option>
                                                        <option value="admin">Admin</option>
                                                    </select>
                                                </div>
                                                )}
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">Expires (optional)</label>
                                                    <select
                                                        value={newTokenExpiry}
                                                        onChange={e => setNewTokenExpiry(e.target.value)}
                                                        className="w-full px-3 py-2 bg-proxmox-secondary border border-proxmox-border rounded-lg text-white text-sm"
                                                    >
                                                        <option value="">Never</option>
                                                        <option value="7">7 days</option>
                                                        <option value="30">30 days</option>
                                                        <option value="90">90 days</option>
                                                        <option value="180">180 days</option>
                                                        <option value="365">1 year</option>
                                                    </select>
                                                </div>
                                            </div>
                                            <button
                                                onClick={createToken}
                                                disabled={loading || !newTokenName.trim()}
                                                className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 disabled:opacity-50 rounded-lg text-white text-sm flex items-center gap-2"
                                            >
                                                {loading ? <Icons.Loader className="w-4 h-4 animate-spin" /> : <Icons.Key className="w-4 h-4" />}
                                                Generate Token
                                            </button>
                                        </div>
                                    </div>
                                    
                                    {/* Existing Tokens */}
                                    <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                                        <h3 className="text-white font-medium mb-3 flex items-center gap-2">
                                            <Icons.Key className="w-4 h-4 text-blue-400" />
                                            Your Tokens
                                            <span className="text-xs text-gray-500 ml-auto">{tokens.filter(t => !t.revoked).length} active</span>
                                        </h3>
                                        {tokensLoading ? (
                                            <div className="text-center py-4"><Icons.Loader className="w-5 h-5 animate-spin text-gray-400 mx-auto" /></div>
                                        ) : tokens.length === 0 ? (
                                            <p className="text-gray-500 text-sm text-center py-4">No API tokens yet</p>
                                        ) : (
                                            <div className="space-y-2">
                                                {tokens.map(token => (
                                                    <div key={token.id} className={`flex items-center gap-3 p-3 rounded-lg border ${token.revoked ? 'border-red-500/20 bg-red-500/5 opacity-50' : 'border-proxmox-border bg-proxmox-secondary'}`}>
                                                        <div className="flex-1 min-w-0">
                                                            <div className="flex items-center gap-2 flex-wrap">
                                                                <span className="text-white text-sm font-medium">{token.name}</span>
                                                                <code className="text-xs text-gray-500 font-mono">pgx_{token.token_prefix}_...</code>
                                                                <span className={`text-xs px-1.5 py-0.5 rounded ${
                                                                    token.role === 'admin' ? 'bg-red-500/20 text-red-400' :
                                                                    token.role === 'user' ? 'bg-blue-500/20 text-blue-400' :
                                                                    'bg-gray-500/20 text-gray-400'
                                                                }`}>{token.role}</span>
                                                                {token.revoked ? <span className="text-xs text-red-400">revoked</span> : null}
                                                            </div>
                                                            <div className="text-xs text-gray-500 mt-1 flex gap-3 flex-wrap">
                                                                <span>Created: {new Date(token.created_at).toLocaleDateString()}</span>
                                                                {token.expires_at && <span className={new Date(token.expires_at) < new Date() ? 'text-red-400' : ''}>
                                                                    Expires: {new Date(token.expires_at).toLocaleDateString()}
                                                                </span>}
                                                                {token.last_used_at ? (
                                                                    <span>Last used: {new Date(token.last_used_at).toLocaleDateString()} from {token.last_used_ip}</span>
                                                                ) : <span className="text-gray-600">Never used</span>}
                                                            </div>
                                                        </div>
                                                        {!token.revoked && (
                                                            <button
                                                                onClick={() => { if (confirm(`Revoke token "${token.name}"? This cannot be undone.`)) revokeToken(token.id); }}
                                                                className="px-3 py-1.5 bg-red-500/10 text-red-400 rounded-lg text-xs hover:bg-red-500/20 border border-red-500/20 shrink-0"
                                                            >
                                                                Revoke
                                                            </button>
                                                        )}
                                                    </div>
                                                ))}
                                            </div>
                                        )}
                                    </div>
                                    
                                    {/* Usage Info */}
                                    <div className="bg-proxmox-dark/50 border border-proxmox-border rounded-xl p-4 text-sm text-gray-400 space-y-2">
                                        <h4 className="text-gray-300 font-medium flex items-center gap-2"><Icons.Info className="w-4 h-4" /> Usage</h4>
                                        <p>Use API tokens for scripts, CI/CD pipelines, and monitoring integrations:</p>
                                        <code className="block bg-proxmox-dark px-3 py-2 rounded text-xs font-mono text-green-400 border border-proxmox-border">
                                            curl -H "Authorization: Bearer pgx_..." {window.location.origin}/api/clusters
                                        </code>
                                    </div>
                                </div>
                            )}

                            {/* NS Apr 2026 — active-sessions self-service tab */}
                            {activeTab === 'sessions' && (
                                <UserSessionsPanel t={t} addToast={addToast} getAuthHeaders={getAuthHeaders} />
                            )}
                        </div>
                    </div>
                </div>
            );
        }

        // NS Apr 2026 — compact panel showing the caller's own sessions with a revoke button.
        // Kept as its own component so the hooks don't leak into SettingsModal's render.
        // NS Apr 2026 — Hardware Keys (WebAuthn/FIDO2) registration + listing.
        // ─ CBOR-like binary blobs come back as base64url. `fido2` sends/receives them
        //   as byte strings; browsers work with ArrayBuffers. These two helpers convert
        //   between base64url and ArrayBuffer on the wire.
        function _b64urlToBuf(s) {
            const pad = '='.repeat((4 - s.length % 4) % 4);
            const b64 = (s + pad).replace(/-/g, '+').replace(/_/g, '/');
            const bin = atob(b64);
            const buf = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
            return buf.buffer;
        }
        function _bufToB64url(buf) {
            const bin = String.fromCharCode(...new Uint8Array(buf));
            return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        }

        function HardwareKeysPanel({ t, addToast, getAuthHeaders }) {
            // a key is bound to the host the browser sees: no standby enrols one, forwarding
            // or not (#625). Removing one goes through like any other change
            const { haStandby } = useAuth();
            const [available, setAvailable] = useState(true);   // optimistic; will flip if server says no
            const [hostUsable, setHostUsable] = useState(true);
            const [hostReason, setHostReason] = useState(null);
            const [creds, setCreds] = useState([]);
            const [loading, setLoading] = useState(false);
            const [registering, setRegistering] = useState(false);

            // LW Apr 2026 — WebAuthn forbids IP literals as RP IDs; detect and warn up-front
            useEffect(() => {
                fetch(`${API_URL}/webauthn/available`, { credentials: 'include' })
                    .then(r => r.ok ? r.json() : null)
                    .then(d => { if (d) { setHostUsable(!!d.host_usable); setHostReason(d.host_reason); } })
                    .catch(() => {});
            }, []);

            const fmtTs = (ts) => ts ? new Date(ts).toLocaleString() : '—';

            const load = async () => {
                setLoading(true);
                try {
                    const r = await fetch(`${API_URL}/webauthn/credentials`, { credentials: 'include', headers: getAuthHeaders() });
                    if (r.ok) {
                        const d = await r.json();
                        setAvailable(!!d.available);
                        setCreds(d.credentials || []);
                    }
                } catch (e) { console.error('webauthn list:', e); }
                setLoading(false);
            };
            useEffect(() => { load(); }, []);

            const register = async () => {
                if (!('credentials' in navigator) || !navigator.credentials.create) {
                    addToast?.(t('browserNoWebauthn') || 'Browser does not support WebAuthn', 'error');
                    return;
                }
                const name = (window.prompt(t('hardwareKeyNamePrompt') || 'Name this key (e.g. "YubiKey 5C Nano, office")', 'Security Key') || '').trim();
                if (!name) return;
                setRegistering(true);
                try {
                    // 1) begin
                    const beginRes = await fetch(`${API_URL}/webauthn/register/begin`, {
                        method: 'POST', credentials: 'include', headers: {...getAuthHeaders(), 'Content-Type': 'application/json'}
                    });
                    if (!beginRes.ok) {
                        const e = await beginRes.json().catch(() => ({}));
                        throw new Error(e.error || `begin failed (${beginRes.status})`);
                    }
                    const opts = await beginRes.json();
                    // server's JSON still has base64url for id/challenge fields — convert
                    const pko = opts.publicKey || opts;
                    const publicKey = {
                        ...pko,
                        challenge: _b64urlToBuf(pko.challenge),
                        user: { ...pko.user, id: _b64urlToBuf(pko.user.id) },
                        excludeCredentials: (pko.excludeCredentials || []).map(c => ({ ...c, id: _b64urlToBuf(c.id) })),
                    };
                    // 2) browser ceremony
                    const cred = await navigator.credentials.create({ publicKey });
                    if (!cred) throw new Error('cancelled');
                    const response = {
                        id: cred.id,
                        rawId: _bufToB64url(cred.rawId),
                        type: cred.type,
                        response: {
                            clientDataJSON: _bufToB64url(cred.response.clientDataJSON),
                            attestationObject: _bufToB64url(cred.response.attestationObject),
                        },
                        transports: (cred.response.getTransports && cred.response.getTransports()) || [],
                        name,
                    };
                    // 3) finish
                    const finishRes = await fetch(`${API_URL}/webauthn/register/finish`, {
                        method: 'POST', credentials: 'include',
                        headers: {...getAuthHeaders(), 'Content-Type': 'application/json'},
                        body: JSON.stringify(response),
                    });
                    const d = await finishRes.json().catch(() => ({}));
                    if (!finishRes.ok) throw new Error(d.error || `finish failed (${finishRes.status})`);
                    addToast?.(t('hardwareKeyAdded') || `Security key "${name}" added`, 'success');
                    load();
                } catch (e) {
                    console.error('webauthn register:', e);
                    addToast?.((e && e.message) || 'Registration failed', 'error');
                }
                setRegistering(false);
            };

            const del = async (c) => {
                if (!window.confirm(t('confirmRemoveKey') || `Remove "${c.name}"?`)) return;
                const r = await fetch(`${API_URL}/webauthn/credentials/${c.id}`, {
                    method: 'DELETE', credentials: 'include', headers: getAuthHeaders()
                });
                if (r.ok) { addToast?.(t('hardwareKeyRemoved') || 'Key removed', 'success'); load(); }
                else addToast?.('Delete failed', 'error');
            };

            if (!available) {
                return (
                    <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                        <h3 className="text-white font-medium mb-2 flex items-center gap-2">
                            <Icons.Key /> {t('hardwareKeys') || 'Hardware Keys'}
                        </h3>
                        <p className="text-sm text-gray-400">{t('webauthnUnavailable') || 'WebAuthn is not available on this server (fido2 library not installed).'}</p>
                    </div>
                );
            }

            return (
                <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                    <div className="flex items-center justify-between mb-3">
                        <h3 className="text-white font-medium flex items-center gap-2">
                            <Icons.Key /> {t('hardwareKeys') || 'Hardware Keys'}
                            <span className="text-xs text-gray-500 ml-1">({creds.length})</span>
                        </h3>
                        {!haStandby && (
                        <button onClick={register} disabled={registering || !hostUsable}
                            className="px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm font-medium disabled:opacity-50 flex items-center gap-2">
                            {registering ? <Icons.RotateCw className="w-3.5 h-3.5 animate-spin" /> : <Icons.Plus className="w-3.5 h-3.5" />}
                            {t('addHardwareKey') || 'Add Security Key'}
                        </button>
                        )}
                    </div>
                    {haStandby && <HaSettingsOnActive className="mb-3" />}
                    {!hostUsable && hostReason === 'ip_literal' && (
                        <div className="mb-3 p-3 rounded-lg flex items-start gap-2" style={{background: 'rgba(239, 192, 6, 0.08)', borderLeft: '3px solid #efc006'}}>
                            <Icons.AlertTriangle className="w-4 h-4 flex-shrink-0 mt-0.5" style={{color: '#efc006'}} />
                            <div className="text-xs text-yellow-300">
                                <div className="font-medium">{t('webauthnIpHostTitle') || 'WebAuthn cannot be used with IP addresses'}</div>
                                <div className="text-gray-400 mt-0.5">
                                    {t('webauthnIpHostDesc') || 'Open PegaProx via its hostname (e.g. https://localhost:5000 or https://your-server.local:5000) to register a security key. IP addresses like 127.0.0.1 are not allowed by the WebAuthn spec.'}
                                </div>
                            </div>
                        </div>
                    )}
                    <p className="text-xs text-gray-500 mb-3">
                        {t('hardwareKeysDesc') || 'YubiKey, Nitrokey, Touch ID, Windows Hello. Use as second factor during login. Register multiple keys so you have a backup.'}
                    </p>
                    {loading && creds.length === 0 ? (
                        <div className="text-center py-4"><Icons.RotateCw className="w-4 h-4 animate-spin text-gray-400 mx-auto" /></div>
                    ) : creds.length === 0 ? (
                        <p className="text-gray-500 text-sm text-center py-4">{t('noHardwareKeys') || 'No hardware keys registered yet.'}</p>
                    ) : (
                        <div className="space-y-2">
                            {creds.map(c => (
                                <div key={c.id} className="flex items-center gap-3 p-3 bg-proxmox-secondary border border-proxmox-border rounded-lg">
                                    <div className="p-2 rounded-lg bg-blue-500/10">
                                        <Icons.Key className="w-4 h-4 text-blue-400" />
                                    </div>
                                    <div className="flex-1 min-w-0">
                                        <div className="text-sm text-white font-medium truncate">{c.name}</div>
                                        <div className="text-xs text-gray-500 flex flex-wrap gap-3">
                                            <span>{t('added') || 'Added'}: {fmtTs(c.created_at)}</span>
                                            <span>{t('lastUsed') || 'Last used'}: {c.last_used_at ? fmtTs(c.last_used_at) : (t('never') || 'Never')}</span>
                                            {c.transports?.length > 0 && <span className="text-gray-400">{c.transports.join(', ')}</span>}
                                        </div>
                                    </div>
                                    <button onClick={() => del(c)}
                                        className="px-2 py-1 bg-red-500/10 hover:bg-red-500/20 text-red-400 rounded text-xs flex items-center gap-1">
                                        <Icons.Trash /> {t('remove') || 'Remove'}
                                    </button>
                                </div>
                            ))}
                        </div>
                    )}
                </div>
            );
        }

        function UserSessionsPanel({ t, addToast, getAuthHeaders }) {
            const [sessions, setSessions] = useState([]);
            const [loading, setLoading] = useState(false);

            const load = async () => {
                setLoading(true);
                try {
                    const r = await fetch(`${API_URL}/user/sessions`, { credentials: 'include', headers: getAuthHeaders() });
                    if (r.ok) {
                        const d = await r.json();
                        setSessions(d.sessions || []);
                    }
                } catch (e) { console.error('sessions load:', e); }
                setLoading(false);
            };
            useEffect(() => { load(); }, []);

            const revoke = async (s) => {
                if (s.is_current && !window.confirm(t('confirmRevokeCurrent') || 'Revoking this session will log you out. Continue?')) return;
                const r = await fetch(`${API_URL}/user/sessions/${encodeURIComponent(s.revoke_token)}`, {
                    method: 'DELETE', credentials: 'include', headers: getAuthHeaders()
                });
                const d = await r.json().catch(() => ({}));
                if (r.ok) {
                    addToast?.(t('sessionRevoked') || 'Session revoked', 'success');
                    if (d.self_logout) { window.location.href = '/'; return; }
                    load();
                } else {
                    addToast?.(d.error || 'Revoke failed', 'error');
                }
            };

            const fmtAgent = (ua) => {
                if (!ua) return '—';
                // naive UA shortener: pick a browser family or fallback to first 60 chars
                const m = ua.match(/(Firefox|Chrome|Safari|Edge|Opera|curl|python-requests)[\/\s]?([\d.]*)/i);
                return m ? `${m[1]} ${m[2] || ''}`.trim() : ua.substring(0, 60);
            };

            return (
                <div className="space-y-4">
                    <div className="flex items-center justify-between">
                        <div>
                            <h3 className="text-lg font-semibold text-white">{t('activeSessions') || 'Active Sessions'}</h3>
                            <p className="text-sm text-gray-400 mt-1">{t('activeSessionsDesc') || 'Where you are currently signed in. Revoke any session you no longer recognize.'}</p>
                        </div>
                        <button onClick={load} className="px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover border border-proxmox-border rounded-lg text-sm flex items-center gap-2">
                            <Icons.RefreshCw className={loading ? 'animate-spin' : ''} />
                            {t('refresh') || 'Refresh'}
                        </button>
                    </div>
                    {loading && sessions.length === 0 ? (
                        <div className="flex items-center justify-center py-8 text-gray-500">
                            <Icons.RotateCw className="w-5 h-5 animate-spin" />
                        </div>
                    ) : sessions.length === 0 ? (
                        <div className="text-center text-gray-500 py-8">{t('noSessions') || 'No active sessions.'}</div>
                    ) : (
                        <div className="space-y-2">
                            {sessions.map(s => (
                                <div key={s.revoke_token} className="bg-proxmox-dark border border-proxmox-border rounded-lg p-3 flex items-center gap-3">
                                    <div className={`p-2 rounded-lg ${s.is_current ? 'bg-green-500/10' : 'bg-gray-500/10'}`}>
                                        <Icons.Monitor className={`w-5 h-5 ${s.is_current ? 'text-green-400' : 'text-gray-400'}`} />
                                    </div>
                                    <div className="flex-1 min-w-0">
                                        <div className="flex items-center gap-2">
                                            <span className="font-mono text-sm text-white">{s.ip || '—'}</span>
                                            {s.is_current && <span className="text-[10px] px-1.5 py-0.5 rounded bg-green-500/20 text-green-400">{t('currentSession') || 'this browser'}</span>}
                                            {s.remember && <span className="text-[10px] px-1.5 py-0.5 rounded bg-blue-500/20 text-blue-400">{t('rememberMe') || 'remember me'}</span>}
                                        </div>
                                        <div className="text-xs text-gray-400 truncate" title={s.user_agent}>{fmtAgent(s.user_agent)}</div>
                                        <div className="text-xs text-gray-500">
                                            {t('lastActive') || 'Last active'}: {s.last_activity ? new Date(s.last_activity * 1000).toLocaleString() : '—'}
                                        </div>
                                    </div>
                                    <button onClick={() => revoke(s)}
                                        className="px-3 py-1.5 bg-red-500/10 hover:bg-red-500/20 text-red-400 rounded-lg text-sm flex items-center gap-1.5"
                                        title={t('revokeSession') || 'Revoke this session'}>
                                        <Icons.Trash />
                                        {t('revoke') || 'Revoke'}
                                    </button>
                                </div>
                            ))}
                        </div>
                    )}
                </div>
            );
        }

        // ═══════════════════════════════════════════════
        // LW Dec 2026 (#542) - Incus: the create wizard
        // A container or a VM from an image the cluster has, from the catalogue of an image remote
        // (pulled through the Incus server first, as its own task, then made from the local image the
        // pull left) or, a VM, empty with an ISO volume of a pool to boot. Incus places the guest itself
        // unless a member is picked. The reads and the run are useIncusCreate's, the same for every
        // layout: IncusCreateModal draws them in Modern and Cloud, CrIncusCreateGuest (cr_create.js) in
        // Corporate Redesigned. A list that was not read shows '-' and why, never "none".
        // ═══════════════════════════════════════════════

        // an instance name as Incus takes it (shared/validate.IsHostname): no number, no dash at either end
        const INCUS_CW_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
        const INCUS_CW_TYPE = { qemu: 'virtual-machine', lxc: 'container' };
        const INCUS_CW_STEPS = ['source', 'resources', 'options', 'confirm'];
        const INCUS_CW_STEP_WORD = { source: 'incusCwStepSource', resources: 'incusCwStepResources', options: 'incusCwStepOptions',
                                     confirm: 'incusCwStepConfirm' };
        // the step of a body field the server refused (CreateRefused names it)
        const INCUS_CW_FIELD_STEP = { image: 'source', iso: 'source', install: 'source', name: 'resources', placement: 'resources',
                                      cores: 'resources', memory: 'resources', disk_size: 'resources', storage: 'resources',
                                      network: 'resources', cloudinit_user_data: 'options', cloudinit_network_config: 'options',
                                      start: 'options', project: 'source' };
        const INCUS_CW_POLL_MS = 1500;
        // how often the row of an ended pull is read for its fingerprint
        const INCUS_CW_PULL_READS = 4;
        // a task is followed this long; it goes on after that and stays in Tasks
        const INCUS_CW_FOLLOW_MS = 30 * 60 * 1000;
        // LW Dec 2026 - one read of a task's state or log that does not answer in this long counts as failed, so
        // a request that hangs cannot hold the follow past its end or its five failures
        const INCUS_CW_READ_MS = 20000;
        const INCUS_CW_CI_MAX = 65536;
        const INCUS_CW_GIB = 1073741824;
        // a typed catalogue search waits this long before it goes out
        const INCUS_CW_QUERY_MS = 350;
        // what the server answers a read it did not get (unread_failure): shown as not read, not as empty
        const INCUS_UNREAD_STATUS = [502, 503, 504];

        function incusT(t, key, args) {
            let s = t(key);
            Object.keys(args || {}).forEach(a => { s = s.split(`{${a}}`).join(String(args[a])); });
            return s;
        }

        // one request below /api: {ok, status, data, code, error}; error is the server's sentence. The CSRF
        // check of the server takes the header where a proxy drops the Origin
        // timeout (ms): a request still without its whole answer then is given up, as one that got none
        async function incusApi(getAuthHeaders, method, path, body, timeout) {
            const ctl = timeout && typeof AbortController !== 'undefined' ? new AbortController() : null;
            const timer = ctl ? setTimeout(() => ctl.abort(), timeout) : null;
            const none = { ok: false, status: 0, data: null, code: '', error: '' };
            try {
                const res = await fetch(`${API_URL}${path}`, {
                    method, credentials: 'include', signal: ctl ? ctl.signal : undefined,
                    headers: { ...getAuthHeaders(), 'X-Requested-With': 'XMLHttpRequest',
                               ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
                    body: body !== undefined ? JSON.stringify(body) : undefined,
                });
                const data = await res.json().catch(() => null);
                if (ctl && ctl.signal.aborted) return none;
                const said = !!data && typeof data === 'object' && !Array.isArray(data);
                return { ok: res.ok, status: res.status, data, code: said && typeof data.code === 'string' ? data.code : '',
                         error: said ? PegaProxApiErrors.said(data, '') : '' };
            } catch (e) {
                return none;
            } finally {
                if (timer) clearTimeout(timer);
            }
        }

        // a list read as the views keep it: ok with its rows, unread (the server could not read it) or
        // error (refused), each with the reason
        function incusReadState(r, t, rows) {
            if (r.ok) return { state: 'ok', rows: rows === undefined ? (Array.isArray(r.data) ? r.data : []) : rows, why: '' };
            const why = r.error || (r.status ? `HTTP ${r.status}` : t('connectionError'));
            return { state: INCUS_UNREAD_STATUS.includes(r.status) || !r.status ? 'unread' : 'error', rows: [], why };
        }

        const incusGib = (bytes) => (bytes == null || !Number.isFinite(Number(bytes)) ? null : Math.round(Number(bytes) / INCUS_CW_GIB * 10) / 10);

        // the local images of the cluster (get_templates) of one type, as the wizard lists them
        function incusLocalImages(rows, kind) {
            const want = INCUS_CW_TYPE[kind];
            const out = [];
            (Array.isArray(rows) ? rows : []).forEach(r => {
                if (!r || typeof r !== 'object') return;
                const fp = typeof r.fingerprint === 'string' && r.fingerprint ? r.fingerprint : '';
                if (!fp) return;
                // image_type in Incus' words, type in those of the template lists (lxc, qemu)
                const type = INCUS_CW_TYPE[r.type] || (Object.values(INCUS_CW_TYPE).includes(r.image_type) ? r.image_type : '');
                if (type !== want) return;
                // LW Dec 2026 - the create names no project yet and makes the guest in default, where it looks the
                // image up (core/incus_lifecycle.py): an image of another project is not one it can take
                if ((typeof r.project === 'string' && r.project ? r.project : 'default') !== 'default') return;
                const aliases = (Array.isArray(r.aliases) ? r.aliases : [r.alias]).filter(a => typeof a === 'string' && a);
                const what = [r.os, r.release, r.variant].filter(x => typeof x === 'string' && x).join(' ');
                out.push({ key: fp, fingerprint: fp, aliases, type, label: aliases[0] || fp.slice(0, 12),
                           desc: (typeof r.description === 'string' && r.description) || what,
                           arch: r.architecture || r.arch || '', size: r.size == null ? null : Number(r.size),
                           // an image no online member holds cannot be copied to the new guest now
                           usable: r.usable !== false, why: typeof r.why === 'string' ? r.why : '' });
            });
            return out.sort((a, b) => a.label.localeCompare(b.label, undefined, { numeric: true }));
        }

        // the images of a catalogue answer (incus_catalog.catalog_images); remote: the one the answer is of, a pick
        // of the row pulls from there
        function incusCatalogRows(images, remote) {
            return (Array.isArray(images) ? images : []).filter(r => r && typeof r.alias === 'string' && r.alias)
                .map(r => ({ key: `${r.alias}|${r.type}|${r.architecture || r.arch || ''}`, alias: r.alias, type: r.type, remote,
                             aliases: Array.isArray(r.aliases) ? r.aliases : [r.alias],
                             desc: [r.os, r.release, r.variant].filter(x => typeof x === 'string' && x).join(' '),
                             arch: r.architecture || r.arch || '', size: r.size == null ? null : Number(r.size),
                             version: typeof r.version === 'string' ? r.version : '' }));
        }

        // node: the member the wizard was opened on (its menu), else Incus places the guest
        function incusCwStart(vmType, node) {
            const kind = vmType === 'lxc' ? 'lxc' : 'qemu';
            return { kind, src: 'local', pick: null, name: '', placement: node || 'auto', cores: '1', memory: kind === 'qemu' ? '1024' : '512',
                     disk: '10', storage: '', network: '', userData: '', netConfig: '', start: false, remote: '', q: '' };
        }

        // the body of POST .../nodes/<node>/qemu|lxc (core/incus_lifecycle.py create_vm, create_container);
        // image: the fingerprint of the local image, the one a pull left where there was one
        function incusCwBody(f, image) {
            const b = { name: String(f.name || '').trim(), cores: Number(f.cores), memory: Number(f.memory), disk_size: Number(f.disk),
                        placement: f.placement || 'auto' };
            if (f.storage) b.storage = f.storage;
            if (f.network) b.network = f.network;
            if (f.pick && f.pick.src === 'iso') {
                b.install = 'iso';
                b.iso = f.pick.volid;
            } else {
                b.install = 'image';
                b.image = image || (f.pick && f.pick.fingerprint) || '';
            }
            if (String(f.userData || '').trim()) b.cloudinit_user_data = f.userData;
            if (String(f.netConfig || '').trim()) b.cloudinit_network_config = f.netConfig;
            if (f.start) b.start = true;
            return b;
        }

        // what keeps a step from going on: [{field, key}] (x: members)
        function incusCwCheck(step, f, x) {
            const bad = [];
            const whole = (v, lo, hi) => /^[0-9]+$/.test(String(v).trim()) && Number(v) >= lo && Number(v) <= hi;
            if (step === 'source') {
                if (!f.pick) bad.push({ field: 'image', key: f.src === 'iso' ? 'incusCwPickIso' : 'incusCwPickImage' });
                else if (f.pick.src === 'iso' && f.kind !== 'qemu') bad.push({ field: 'iso', key: 'incusCwIsoVmOnly' });
                else if (f.pick.src !== 'iso' && f.pick.type !== INCUS_CW_TYPE[f.kind]) bad.push({ field: 'image', key: 'incusCwPickImage' });
            }
            if (step === 'resources') {
                const name = String(f.name || '').trim();
                if (!name) bad.push({ field: 'name', key: 'incusCwNameNeeded' });
                else if (!INCUS_CW_NAME.test(name) || /^[0-9]+$/.test(name)) bad.push({ field: 'name', key: 'incusCwNameBad' });
                if (f.placement !== 'auto') {
                    const m = (x.members || []).find(r => r.node === f.placement);
                    if (!m || m.status !== 'online') bad.push({ field: 'placement', key: 'incusCwMemberOffline' });
                }
                // the bounds of core/incus_lifecycle.py create_spec
                if (!whole(f.cores, 1, 4096)) bad.push({ field: 'cores', key: 'incusCwCoresBad' });
                if (!whole(f.memory, 16, 67108864)) bad.push({ field: 'memory', key: 'incusCwMemoryBad' });
                if (!whole(f.disk, 1, 1048576)) bad.push({ field: 'disk_size', key: 'incusCwDiskBad' });
            }
            if (step === 'options') {
                if (String(f.userData || '').length > INCUS_CW_CI_MAX) bad.push({ field: 'cloudinit_user_data', key: 'incusCwCiTooLong' });
                if (String(f.netConfig || '').length > INCUS_CW_CI_MAX) bad.push({ field: 'cloudinit_network_config', key: 'incusCwCiTooLong' });
            }
            return bad;
        }

        // the progress a task log names ("Progress: ..." of incus_tasks.get_task_log), null for none
        function incusProgressLine(data) {
            const lines = data && Array.isArray(data.lines) ? data.lines : String((data && data.log) || '').split('\n');
            for (let i = lines.length - 1; i >= 0; i--) {
                const ln = typeof lines[i] === 'string' ? lines[i] : '';
                if (ln.startsWith('Progress: ')) return ln.slice(10).trim();
            }
            return null;
        }

        // follows a task until it ends: {state: ok | failed | lost | refused | timeout | gone, error}
        async function incusFollow(getAuthHeaders, clusterId, node, upid, onProgress, alive) {
            const base = `/clusters/${encodeURIComponent(clusterId)}/nodes/${encodeURIComponent(node)}/tasks/${encodeURIComponent(upid)}`;
            const end = Date.now() + INCUS_CW_FOLLOW_MS;
            let fails = 0;
            let n = 0;
            while (alive()) {
                const r = await incusApi(getAuthHeaders, 'GET', `${base}/status`, undefined, INCUS_CW_READ_MS);
                if (!alive()) return { state: 'gone' };
                if (r.ok && r.data && r.data.status === 'stopped') {
                    return r.data.exitstatus === 'OK' ? { state: 'ok' } : { state: 'failed', error: String(r.data.exitstatus || '') };
                }
                // LW Dec 2026 - the task reads take node.view, which an account that may create need not hold
                if (r.status === 403) return { state: 'refused', error: r.error };
                fails = r.ok ? 0 : fails + 1;
                // a task the server cannot read five times in a row is left to the Tasks view
                if (fails >= 5) return { state: 'lost', error: r.error };
                if (r.ok && n++ % 2 === 0) {
                    const lg = await incusApi(getAuthHeaders, 'GET', `${base}/log`, undefined, INCUS_CW_READ_MS);
                    const p = lg.ok ? incusProgressLine(lg.data) : null;
                    if (p !== null && alive()) onProgress(p);
                }
                if (Date.now() > end) return { state: 'timeout' };
                await new Promise(res => setTimeout(res, INCUS_CW_POLL_MS));
            }
            return { state: 'gone' };
        }

        // a name from an alias: debian/13/cloud -> debian-13-cloud
        function incusCwSuggest(label) {
            const s = String(label || '').toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^[-0-9]+|-+$/g, '').replace(/-{2,}/g, '-');
            return s.slice(0, 50).replace(/-+$/, '');
        }

        // the reads and the run of the wizard, for every layout
        // onCreated({ clusterId, name, node }): the guest is made, for the dashboard to read the guest list again
        function useIncusCreate({ clusterId, vmType, nodes, initialNode, onCreated }) {
            const { t } = useTranslation();
            const { getAuthHeaders, isAdmin, user, haReadOnly } = useAuth();
            const holds = (p) => !haReadOnly && (!!isAdmin || (Array.isArray(user && user.permissions) && user.permissions.includes(p)));
            const incus = { cluster_type: 'incus' };
            const cbase = `/clusters/${encodeURIComponent(clusterId)}`;
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const [f, setF] = useState(() => incusCwStart(vmType, initialNode));
            const set = (k, v) => setF(o => ({ ...o, [k]: v }));
            const setMany = (patch) => setF(o => ({ ...o, ...patch }));

            // the members, and the one the per-member reads ask: the picked one, else the first online
            const [members, setMembers] = useState({ state: 'loading', rows: [] });
            const readMembers = () => {
                incusApi(getAuthHeaders, 'GET', `${cbase}/nodes-status`).then(r => {
                    if (!alive.current) return;
                    const rows = r.ok && Array.isArray(r.data) ? r.data.filter(n => n && typeof n.node === 'string') : null;
                    setMembers(rows ? { state: 'ok', rows: rows.slice().sort((a, b) => a.node.localeCompare(b.node, undefined, { numeric: true })) }
                        : { state: 'error', rows: (nodes || []).map(n => ({ node: n, status: 'online' })) });
                });
            };
            useEffect(readMembers, [clusterId]);
            const online = members.rows.filter(m => m.status === 'online');
            const readNode = f.placement !== 'auto' ? f.placement : ((online[0] || members.rows[0] || {}).node || '');

            // LW Dec 2026 - phase 3b: the project the guest goes to. GET .../incus/projects lists those the caller may
            // make guests in (core/incus_projects.py create_projects: a caller confined to projects the ones it holds a
            // grant on), whose images each takes and whether the caller may pull into it, and the server checks the
            // project of the pull and of the create against the same grants. A picker only where there is more than
            // one; the local images listed are those the project takes, and the pull and the create go to it. A list
            // that was not read is said, and then no project is sent and the server takes its default, as before 3b
            const projectsOn = incusCan(incus, 'projects');
            const [projects, setProjects] = useState({ state: projectsOn ? 'loading' : 'off', rows: [], why: '', dflt: null });
            const readProjects = () => {
                if (!projectsOn) return;
                setProjects(p => ({ ...p, state: 'loading' }));
                incusApi(getAuthHeaders, 'GET', `${cbase}/incus/projects`).then(r => {
                    if (!alive.current) return;
                    const rows = r.ok && r.data && Array.isArray(r.data.projects) ? incusCwProjects(r.data.projects) : null;
                    const dflt = r.ok && r.data && typeof r.data.default === 'string' ? r.data.default : null;
                    setProjects(r.ok && !rows ? { state: 'unread', rows: [], why: t('incusNotRead'), dflt: null }
                        : { ...incusReadState(r, t, rows || undefined), dflt });
                });
            };
            useEffect(readProjects, [clusterId]);
            const project = projects.state === 'ok' ? (f.project || '') : '';
            // an image of one project is none of another's: a local pick goes with the project it was of, and a
            // catalogue pick where the caller may not pull into the new one. LW Dec 2026 - an ISO volume is a
            // project's as well (its pool/name is looked up in the project of the create), so it goes too
            const setProject = (p) => setF(o => {
                if (o.project === p) return o;
                const row = projects.rows.find(x => x.name === p);
                const keep = o.pick && o.pick.src === 'catalog' && (!row || row.pull);
                return { ...o, project: p, pick: keep ? o.pick : null, src: o.src === 'catalog' && row && !row.pull ? 'local' : o.src };
            });
            useEffect(() => {
                if (projects.state !== 'ok') return;
                const names = projects.rows.map(p => p.name);
                // the one the server names, the only one there is, else the caller picks. LW Dec 2026 - with the rules
                // of a pick above: the catalogue opened while the list was read is no source in a project without a pull
                if (!names.includes(f.project)) setProject(names.includes(projects.dflt) ? projects.dflt : names.length === 1 ? names[0] : '');
            }, [projects]);
            const projectRow = projects.rows.find(p => p.name === project);
            // the project whose images a guest of the project is made from (default where it has no images of its own)
            const imageProject = project ? ((projectRow && projectRow.images) || project) : 'default';
            // a caller confined to projects pulls only into one with images of its own: an image of another lands in
            // the images of default, which the whole cluster shares
            const pullHere = !projectRow || projectRow.pull;

            // what the member says: the local images, the pools, the networks and (a VM) the ISO volumes
            const [rd, setRd] = useState({});
            const rdTok = useRef(0);
            const readOne = (key, path, pick) => {
                const my = rdTok.current;
                setRd(o => ({ ...o, [key]: { state: 'loading', rows: (o[key] && o[key].rows) || [], why: '' } }));
                incusApi(getAuthHeaders, 'GET', path).then(r => {
                    if (!alive.current || rdTok.current !== my) return;
                    setRd(o => ({ ...o, [key]: incusReadState(r, t, r.ok ? pick(r.data) : undefined) }));
                });
            };
            const readNodeLists = () => {
                if (!readNode) return;
                rdTok.current++;
                const nb = `${cbase}/nodes/${encodeURIComponent(readNode)}`;
                const list = (d) => (Array.isArray(d) ? d : []);
                readOne('images', `${nb}/templates`, list);
                readOne('storages', `${nb}/storage?content=${f.kind === 'qemu' ? 'images' : 'rootdir'}`, list);
                readOne('networks', `${nb}/networks`, list);
                if (f.kind === 'qemu' && incusCan(incus, 'iso')) readOne('isos', `${nb}/isos`, list);
            };
            useEffect(readNodeLists, [readNode, f.kind]);

            // the catalogue: the remotes once, the images of one remote for the search typed
            const catalogAll = incusCan(incus, 'catalog') && holds('vm.create');
            const catalogOn = catalogAll && pullHere;
            const [remotes, setRemotes] = useState({ state: 'idle', rows: [], why: '' });
            const readRemotes = () => {
                setRemotes({ state: 'loading', rows: [], why: '' });
                incusApi(getAuthHeaders, 'GET', `${cbase}/incus/catalog/remotes`).then(r => {
                    if (!alive.current) return;
                    const rows = r.ok && r.data && Array.isArray(r.data.remotes) ? r.data.remotes.filter(x => x && typeof x.name === 'string') : [];
                    setRemotes(incusReadState(r, t, rows));
                });
            };
            useEffect(() => { if (catalogOn && f.src === 'catalog' && remotes.state === 'idle') readRemotes(); }, [f.src]);
            const remote = f.remote || (remotes.rows[0] && remotes.rows[0].name) || '';
            const [catalog, setCatalog] = useState({ state: 'idle', rows: [], why: '', answer: null });
            const catTok = useRef(0);
            const readCatalog = () => {
                if (!remote) return;
                const my = ++catTok.current;
                setCatalog(c => ({ ...c, state: 'loading' }));
                const qs = new URLSearchParams({ remote, type: INCUS_CW_TYPE[f.kind] });
                if (f.q.trim()) qs.set('q', f.q.trim());
                incusApi(getAuthHeaders, 'GET', `${cbase}/incus/catalog?${qs.toString()}`).then(r => {
                    if (!alive.current || catTok.current !== my) return;
                    const st = incusReadState(r, t, r.ok && r.data ? incusCatalogRows(r.data.images, remote) : undefined);
                    setCatalog({ ...st, answer: r.ok ? r.data : null, remote });
                });
            };
            useEffect(() => {
                if (f.src !== 'catalog' || !remote) return undefined;
                const timer = setTimeout(readCatalog, catalog.state === 'idle' ? 0 : INCUS_CW_QUERY_MS);
                return () => clearTimeout(timer);
            }, [f.src, remote, f.q, f.kind]);

            // LW Dec 2026 - what another remote answered is not offered while the one picked now is read
            const catalogShown = catalog.state === 'idle' || catalog.remote === remote ? catalog
                : { state: 'loading', rows: [], why: '', answer: null, remote };
            // none before a project is picked where the caller has to pick one
            const images = projects.state === 'ok' && !project ? [] : incusProjectImages(rd.images && rd.images.rows, f.kind, imageProject);
            const storages = ((rd.storages && rd.storages.rows) || []).filter(s => s && typeof s.storage === 'string');
            // a guest of anyone but an administrator joins a managed network only (core/incus_policy.py)
            const networks = ((rd.networks && rd.networks.rows) || []).filter(n => n && typeof (n.name || n.iface) === 'string'
                && n.managed !== false && (isAdmin || n.user_may_join !== false));
            // LW Dec 2026 - the ISO volumes the project of the guest takes: its own where it holds some (a project with
            // features.storage.volumes), else those of default; none before a project is picked where one has to be
            const isoRows = ((rd.isos && rd.isos.rows) || []).filter(s => s && typeof s.volid === 'string');
            const isoOf = (s) => (typeof s.project === 'string' && s.project) || 'default';
            const isoProject = isoRows.some(s => isoOf(s) === project) ? project : 'default';
            const isos = projects.state !== 'ok' ? isoRows : !project ? [] : isoRows.filter(s => isoOf(s) === isoProject);
            const srcs = [{ id: 'local', on: true }, { id: 'catalog', on: catalogOn },
                          { id: 'iso', on: f.kind === 'qemu' && incusCan(incus, 'iso') }].filter(s => s.on).map(s => s.id);

            // another type takes the picked image away (a VM boots no container image)
            const setKind = (kind) => setF(o => (o.kind === kind ? o : { ...o, kind, pick: null, src: o.src === 'iso' && kind !== 'qemu' ? 'local' : o.src,
                                                                          memory: o.memory === (o.kind === 'qemu' ? '1024' : '512') ? (kind === 'qemu' ? '1024' : '512') : o.memory }));
            const setSrc = (src) => setF(o => (o.src === src ? o : { ...o, src, pick: null }));
            const pickLocal = (img) => setMany({ pick: { src: 'local', fingerprint: img.fingerprint, type: img.type, label: img.label },
                                                 name: f.name || incusCwSuggest(img.label) });
            const pickCatalog = (img) => setMany({ pick: { src: 'catalog', remote: img.remote, alias: img.alias, type: img.type, label: img.alias, size: img.size },
                                                   name: f.name || incusCwSuggest(img.alias) });
            const pickIso = (volid) => setMany({ pick: volid ? { src: 'iso', volid, type: 'virtual-machine', label: volid } : null });

            const x = { members: members.rows };
            const errsOf = (step) => {
                const bad = incusCwCheck(step, f, x);
                // no create while the projects are being read, nor in none where the list came and is empty
                if (step === 'source' && projects.state === 'loading') bad.unshift({ field: 'project', key: 'incusCwProjectsLoading' });
                if (step === 'source' && projects.state === 'ok' && !project) {
                    bad.unshift({ field: 'project', key: projects.rows.length ? 'incusCwPickProject' : 'incusCwNoProject' });
                }
                return bad;
            };

            // the run: the pull first where the image is a remote's, then the create, each a task
            const [run, setRun] = useState(null);
            const patchRun = (part, patch) => setRun(r => (r ? { ...r, [part]: r[part] ? { ...r[part], ...patch } : r[part] } : r));
            const [srvErr, setSrvErr] = useState(null);
            const fail = (error, field) => {
                setRun(r => (r ? { ...r, state: 'failed', error } : r));
                if (field) setSrvErr({ error, field });
            };
            const go = async () => {
                if (run && run.state === 'running') return;
                const pick = f.pick;
                const urlNode = f.placement !== 'auto' ? f.placement : readNode;
                setSrvErr(null);
                setRun({ state: 'running', error: '', pull: pick.src === 'catalog' ? { state: 'running', progress: '', task: '' } : null,
                         create: { state: 'waiting', progress: '', task: '' } });
                let image = pick.src === 'local' ? pick.fingerprint : '';
                if (pick.src === 'catalog') {
                    const r = await incusApi(getAuthHeaders, 'POST', `${cbase}/incus/catalog/pull`,
                        { remote: pick.remote, alias: pick.alias, type: pick.type, ...(project ? { project } : {}) });
                    if (!alive.current) return;
                    // one pull of an alias at a time: the one on its way is followed instead
                    const running = !r.ok && r.code === 'INCUS_PULL_RUNNING' && r.data && typeof r.data.task === 'string';
                    const task = r.ok && r.data && typeof r.data.task === 'string' ? r.data.task : running ? r.data.task : '';
                    // LW Dec 2026 - a pull Incus answered at once has no task to follow: its answer names the image it
                    // left, or names none, and then that image is in the local list (read again) to be picked there
                    const atOnce = !task && r.ok && !!r.data && r.data.success === true && r.data.task == null;
                    const said = atOnce && r.data.data && typeof r.data.data.fingerprint === 'string' ? r.data.data.fingerprint : '';
                    if (atOnce) {
                        if (!/^[0-9a-f]{64}$/.test(said)) {
                            patchRun('pull', { state: 'ok' });
                            fail(t('incusCwPullNoImage'));
                            readNodeLists();
                            return;
                        }
                        image = said;
                    } else if (!task) {
                        patchRun('pull', { state: 'failed' });
                        fail(PegaProxApiErrors.coded(r.data, t, r.status ? t('incusCwPullFailed') : t('connectionError')));
                        return;
                    } else {
                        const node = (r.ok && r.data && typeof r.data.node === 'string' && r.data.node) || urlNode;
                        patchRun('pull', { task, joined: running });
                        const end = await incusFollow(getAuthHeaders, clusterId, node, task, (p) => patchRun('pull', { progress: p }), () => alive.current);
                        if (!alive.current) return;
                        // refused the task, not the pull: the row of the pull says how it ended as well (the server's
                        // done-hook writes it), so the row is what is followed then, to its end
                        const byRow = end.state === 'refused';
                        if (end.state !== 'ok' && !byRow) {
                            patchRun('pull', { state: end.state === 'failed' ? 'failed' : 'unknown' });
                            fail(end.state === 'failed' ? (end.error || t('incusCwPullFailed')) : t('incusCwTaskLost'));
                            return;
                        }
                        // the row of the pull gets its fingerprint when the end of the task is handled: read it
                        // again a few times while it is not final yet
                        let row = null;
                        let unread = 0;
                        const until = Date.now() + INCUS_CW_FOLLOW_MS;
                        for (let tries = 0; byRow ? Date.now() < until && unread < 5 : tries < INCUS_CW_PULL_READS; tries++) {
                            if (tries) await new Promise(res => setTimeout(res, INCUS_CW_POLL_MS));
                            const pl = await incusApi(getAuthHeaders, 'GET', `${cbase}/incus/catalog/pulls`);
                            if (!alive.current) return;
                            unread = pl.ok ? 0 : unread + 1;
                            row = pl.ok && pl.data && Array.isArray(pl.data.pulls) ? pl.data.pulls.find(p => p && p.upid === task) : null;
                            if (row && (typeof row.fingerprint === 'string' && row.fingerprint || row.state === 'failed')) break;
                            if (byRow && row && (row.state === 'OK' || row.state === 'unknown')) break;
                        }
                        if (byRow && !(row && (row.fingerprint || row.state === 'failed' || row.state === 'OK'))) {
                            patchRun('pull', { state: 'unknown' });
                            fail(t('incusCwTaskLost'));
                            return;
                        }
                        image = row && typeof row.fingerprint === 'string' ? row.fingerprint : '';
                        if (!image) {
                            patchRun('pull', { state: 'failed' });
                            fail(row && row.state === 'failed' && row.error ? String(row.error) : t('incusCwPullNoImage'));
                            return;
                        }
                    }
                    patchRun('pull', { state: 'ok' });
                    // pulled once: a create that is refused and sent again takes the local image
                    setMany({ pick: { src: 'local', fingerprint: image, type: pick.type, label: pick.label } });
                }
                patchRun('create', { state: 'running' });
                const body = incusCwBody(f, image);
                if (project) body.project = project;
                const c = await incusApi(getAuthHeaders, 'POST', `${cbase}/nodes/${encodeURIComponent(urlNode)}/${f.kind}`, body);
                if (!alive.current) return;
                if (!c.ok) {
                    patchRun('create', { state: 'failed' });
                    const d = c.data && typeof c.data === 'object' ? c.data : {};
                    fail(PegaProxApiErrors.coded(d, t, c.status ? t('creationFailed') : t('connectionError')), typeof d.field === 'string' ? d.field : '');
                    return;
                }
                const ctask = c.data && typeof c.data.task === 'string' ? c.data.task : '';
                // LW Dec 2026 - what the server warns of (user data for an image that may not run cloud-init) stays
                // in the run, beside its end
                const warned = c.data && Array.isArray(c.data.warnings) ? c.data.warnings.filter(w => typeof w === 'string' && w) : [];
                if (warned.length) setRun(r => (r ? { ...r, warnings: warned } : r));
                const made = () => {
                    setRun(r => ({ ...r, state: 'done' }));
                    if (!onCreated) return;
                    try {
                        onCreated({ clusterId, name: String(f.name || '').trim(), node: (c.data && c.data.node) || urlNode });
                    } catch (e) {
                        console.error('after the create:', e);
                    }
                };
                if (!ctask) {
                    patchRun('create', { state: 'ok' });
                    made();
                    return;
                }
                patchRun('create', { task: ctask });
                const cnode = (c.data && typeof c.data.node === 'string' && c.data.node) || urlNode;
                const end = await incusFollow(getAuthHeaders, clusterId, cnode, ctask, (p) => patchRun('create', { progress: p }), () => alive.current);
                if (!alive.current) return;
                if (end.state === 'ok') {
                    patchRun('create', { state: 'ok' });
                    made();
                    return;
                }
                patchRun('create', { state: end.state === 'failed' ? 'failed' : 'unknown' });
                fail(end.state === 'failed' ? (end.error || t('creationFailed')) : t(end.state === 'refused' ? 'incusCwTaskNotSeen' : 'incusCwTaskLost'));
            };
            // back to the draft after a failed run: a server refusal of a field opens its step
            const edit = () => { if (!run || run.state !== 'running') setRun(null); };

            return { t, f, set, setMany, setKind, setSrc, pickLocal, pickCatalog, pickIso, members, online, readNode, readMembers,
                     rd, readNodeLists, images, storages, networks, isos, srcs, catalogOn, remotes, readRemotes, remote, catalog: catalogShown,
                     readCatalog, errsOf, run, go, edit, srvErr, setSrvErr, canStart: holds('vm.start'), isAdmin: !!isAdmin,
                     projects, readProjects, project, setProject, pullHere, catalogAll };
        }

        // LW Dec 2026 - phase 3b: the projects of a GET .../incus/projects answer (name; images, the project whose local
        // images a create there takes; pull, whether this caller may pull into it), sorted, default first
        function incusCwProjects(rows) {
            const out = [];
            (Array.isArray(rows) ? rows : []).forEach(r => {
                const name = r && typeof r === 'object' && typeof r.name === 'string' ? r.name : '';
                if (!name || out.some(p => p.name === name)) return;
                out.push({ name, images: typeof r.images === 'string' && r.images ? r.images : name, pull: r.pull !== false });
            });
            return out.sort((a, b) => (a.name === 'default' ? -1 : b.name === 'default' ? 1 : a.name.localeCompare(b.name, undefined, { numeric: true })));
        }

        // the local images a guest of `project` is made from. incusLocalImages keeps those of default, so the rows of
        // the project's image store go through it as such
        function incusProjectImages(rows, kind, project) {
            const own = (Array.isArray(rows) ? rows : []).filter(r => r && typeof r === 'object'
                && (typeof r.project === 'string' && r.project ? r.project : 'default') === project);
            return incusLocalImages(own.map(r => ({ ...r, project: 'default' })), kind);
        }

        // the project of the guest in the Source step, the same in every layout (kit: Corporate Redesigned)
        function IncusCwProject({ w, kit = false }) {
            const { t, projects } = w;
            if (projects.state === 'off') return null;
            if (projects.state === 'unread' || projects.state === 'error') {
                const read = { why: `${t('incusCwProjectsUnread')}: ${projects.why || t('incusNotRead')}` };
                if (kit) return <CrIncusUnread id="projects" read={read} onRetry={w.readProjects} />;
                return (
                    <div className="p-3 bg-yellow-500/10 border border-yellow-500/30 rounded-lg text-sm text-yellow-400" data-incus-cw-unread="projects">
                        <span className="font-mono mr-2">-</span>{read.why}
                        <button type="button" onClick={w.readProjects} className="ml-3 underline" data-incus-cw-retry="projects">{t('retry')}</button>
                    </div>
                );
            }
            if (projects.state === 'loading') {
                return <p className={kit ? 'cr-vc-hint' : 'text-sm text-gray-400'} data-incus-cw-loading="projects">{t('loading')}</p>;
            }
            if (!projects.rows.length) {
                return <p className={kit ? 'cr-vc-error' : 'text-sm text-red-400'} role="alert" data-incus-cw-error="project">{t('incusCwNoProject')}</p>;
            }
            if (projects.rows.length === 1) {
                return (
                    <div>
                        <p className={kit ? 'cr-vc-hint' : 'text-xs text-gray-400'} data-incus-cw-project-one={w.project}>{incusT(t, 'incusCwInProject', { project: w.project })}</p>
                        {w.catalogAll && !w.pullHere && <p className={kit ? 'cr-vc-hint' : 'mt-1 text-xs text-gray-400'} data-incus-cw-no-pull={w.project}>{t('incusCwNoPullHere')}</p>}
                    </div>
                );
            }
            const options = [...(w.project ? [] : [<option key="" value="">{t('incusCwPickProject')}</option>]),
                             ...projects.rows.map(p => <option key={p.name} value={p.name}>{p.name}</option>)];
            const noPull = w.catalogAll && !w.pullHere
                ? <p className={kit ? 'cr-vc-hint' : 'mt-1 text-xs text-gray-400'} data-incus-cw-no-pull={w.project}>{t('incusCwNoPullHere')}</p> : null;
            if (kit) {
                return (
                    <CrVcField label={t('incusProject')} htmlFor="incus-cw-project" hint={t('incusCwProjectHint')}>
                        <select className="cr-select cr-vc-input" value={w.project} onChange={e => w.setProject(e.target.value)}
                            data-incus-cw-project="" id="incus-cw-project">{options}</select>
                        {noPull}
                    </CrVcField>
                );
            }
            return (
                <div>
                    <label className="block text-sm text-gray-300 mb-1" htmlFor="incus-cw-project">{t('incusProject')}</label>
                    <select value={w.project} onChange={e => w.setProject(e.target.value)} id="incus-cw-project" data-incus-cw-project=""
                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm">{options}</select>
                    <p className="mt-1 text-xs text-gray-500">{t('incusCwProjectHint')}</p>
                    {noPull}
                </div>
            );
        }

        // the lines of the Confirm step, the same in every layout: [k, label, value]
        function incusCwSummary(w) {
            const { t, f } = w;
            const p = f.pick || {};
            const image = p.src === 'catalog' ? incusT(t, 'incusCwFromRemote', { image: p.alias, remote: p.remote })
                : p.src === 'iso' ? incusT(t, 'incusCwFromIso', { iso: p.volid }) : (p.label || '-');
            return [
                ['type', t('type'), t(f.kind === 'qemu' ? 'incusTypeVm' : 'incusTypeContainer')],
                // LW Dec 2026 - phase 3b: the project, where the list was read
                ...(w.project ? [['project', t('incusProject'), w.project]] : []),
                ['image', t('incusCwImage'), image],
                ['name', t('name'), String(f.name || '').trim() || '-'],
                ['placement', t('incusCwPlacement'), f.placement === 'auto' ? t('incusCwPlacementAuto') : f.placement],
                ['cores', t('cores'), f.cores],
                ['memory', t('incusCwMemory'), `${f.memory} MiB`],
                ['disk', t('incusCwRootSize'), `${f.disk} GiB`],
                ['storage', t('incusCwPool'), f.storage || t('incusCwFromProfile')],
                ['network', t('network'), f.network || t('incusCwFromProfile')],
                ['cloudinit', t('incusCwCloudInit'), f.userData.trim() || f.netConfig.trim() ? t('yes') : t('no')],
                ['start', t('incusCwStartAfter'), f.start ? t('yes') : t('no')],
            ];
        }

        // what the Confirm step says, as values (its data-value): the image as remote:alias, iso:volume or the fingerprint
        function incusCwFacts(f) {
            const p = f.pick || {};
            return { type: f.kind, project: f.project || '', image: p.src === 'catalog' ? `${p.remote}:${p.alias}` : p.src === 'iso' ? `iso:${p.volid}` : (p.fingerprint || ''),
                     name: String(f.name || '').trim(), placement: f.placement, cores: f.cores, memory: f.memory, disk: f.disk,
                     storage: f.storage, network: f.network, cloudinit: f.userData.trim() || f.netConfig.trim() ? '1' : '0', start: f.start ? '1' : '0' };
        }

        // LW Dec 2026 - what closing the wizard does to a run: while the image comes down the guest is still to be
        // asked for from here, so closing then leaves the pull to Tasks and makes no guest
        const incusCwRunHint = (run) => (run && run.pull && run.pull.state === 'running' ? 'incusCwRunHintPull' : 'incusCwRunHint');

        // the run as a list of its tasks, in every layout: [{id, label, state, progress, task}]
        function incusCwRunRows(w) {
            const { t, f, run } = w;
            if (!run) return [];
            const rows = [];
            if (run.pull) rows.push({ id: 'pull', label: incusT(t, 'incusCwRunPull', { image: (f.pick && (f.pick.alias || f.pick.label)) || '' }), ...run.pull });
            rows.push({ id: 'create', label: incusT(t, 'incusCwRunCreate', { name: String(f.name || '').trim() }), ...run.create });
            return rows;
        }

        // Modern and Cloud, and the dispatch: Corporate Redesigned draws the kit's wizard
        function IncusCreateGuest(props) {
            const { isCorporate } = useLayout();
            return isCorporate ? <CrIncusCreateGuest {...props} /> : <IncusCreateModal {...props} />;
        }

        function IncusCreateModal({ vmType, clusterId, nodes, onClose, onCreated }) {
            const w = useIncusCreate({ clusterId, vmType, nodes, onCreated });
            const { t, f, run } = w;
            const [at, setAt] = useState(0);
            const [shown, setShown] = useState({});
            const step = INCUS_CW_STEPS[at];
            const errs = shown[step] ? w.errsOf(step) : [];
            const errOf = (field) => {
                const e = errs.find(x => x.field === field);
                if (e) return t(e.key);
                return w.srvErr && w.srvErr.field === field ? w.srvErr.error : '';
            };
            const running = !!run && run.state === 'running';
            const next = () => {
                setShown(s => ({ ...s, [step]: true }));
                if (w.errsOf(step).length) return;
                setAt(a => Math.min(INCUS_CW_STEPS.length - 1, a + 1));
            };
            const pickStep = (n) => {
                if (running || n === at) return;
                // forward only over steps that pass
                for (let i = at; i < n; i++) {
                    if (w.errsOf(INCUS_CW_STEPS[i]).length) { setShown(s => ({ ...s, [INCUS_CW_STEPS[i]]: true })); setAt(i); return; }
                }
                setAt(n);
            };
            const backToDraft = () => {
                w.edit();
                const st = w.srvErr && INCUS_CW_FIELD_STEP[w.srvErr.field];
                if (st) setAt(INCUS_CW_STEPS.indexOf(st));
            };
            const input = 'w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm';
            const bad = (field) => (errOf(field) ? ' border-red-500' : '');
            const Err = ({ field }) => (errOf(field) ? <p className="mt-1 text-xs text-red-400" data-incus-cw-error={field}>{errOf(field)}</p> : null);
            const Unread = ({ id, read, onRetry }) => (
                <div className="p-3 bg-yellow-500/10 border border-yellow-500/30 rounded-lg text-sm text-yellow-400" data-incus-cw-unread={id}>
                    <span className="font-mono mr-2">-</span>{read.why || t('incusNotRead')}
                    {onRetry && <button type="button" onClick={onRetry} className="ml-3 underline" data-incus-cw-retry={id}>{t('retry')}</button>}
                </div>
            );
            const row = (on) => `w-full text-left px-3 py-2 rounded-lg border text-sm ${on ? 'border-proxmox-orange bg-proxmox-orange/10' : 'border-proxmox-border hover:bg-proxmox-hover'}`;

            const sourceStep = () => {
                const imgs = w.rd.images || { state: 'loading', rows: [] };
                const cat = w.catalog;
                const ans = cat.answer || {};
                return (
                    <div className="space-y-4">
                        <IncusCwProject w={w} />
                        <div className="flex gap-2" role="radiogroup" aria-label={t('type')}>
                            {['lxc', 'qemu'].map(k => (
                                <button key={k} type="button" role="radio" aria-checked={f.kind === k} data-incus-cw-kind={k} onClick={() => w.setKind(k)}
                                    className={`flex-1 px-3 py-2 rounded-lg border text-sm ${f.kind === k ? 'border-proxmox-orange bg-proxmox-orange/10 text-white' : 'border-proxmox-border text-gray-400 hover:text-white'}`}>
                                    {t(k === 'qemu' ? 'incusTypeVm' : 'incusTypeContainer')}
                                </button>
                            ))}
                        </div>
                        <div className="flex gap-1 border-b border-proxmox-border" role="tablist">
                            {w.srcs.map(s => (
                                <button key={s} type="button" role="tab" aria-selected={f.src === s} data-incus-cw-src={s} onClick={() => w.setSrc(s)}
                                    className={`px-3 py-2 text-sm ${f.src === s ? 'text-proxmox-orange border-b-2 border-proxmox-orange' : 'text-gray-400 hover:text-white'}`}>
                                    {t(s === 'local' ? 'incusCwSrcLocal' : s === 'catalog' ? 'incusCwSrcCatalog' : 'incusCwSrcIso')}
                                </button>
                            ))}
                        </div>
                        {f.src === 'local' && (
                            imgs.state === 'unread' || imgs.state === 'error' ? <Unread id="images" read={imgs} onRetry={w.readNodeLists} />
                            : imgs.state === 'loading' && !imgs.rows.length ? <p className="text-sm text-gray-400" data-incus-cw-loading="images">{t('loading')}</p>
                            : !w.images.length ? <p className="text-sm text-gray-400" data-incus-cw-empty="images">{t(w.catalogOn ? 'incusCwNoLocalImagesCatalog' : 'incusCwNoLocalImages')}</p>
                            : (
                                <div className="space-y-1 max-h-72 overflow-y-auto" data-incus-cw-images="">
                                    {w.images.map(img => (
                                        <button key={img.key} type="button" className={`${row(f.pick && f.pick.fingerprint === img.fingerprint)} disabled:opacity-50`}
                                            data-incus-cw-image={img.fingerprint} disabled={!img.usable} title={img.why || undefined} onClick={() => w.pickLocal(img)}>
                                            <div className="flex items-center justify-between gap-2">
                                                <span className="font-medium text-white truncate">{img.label}</span>
                                                <span className="text-xs text-gray-400 flex-shrink-0">{[img.arch, img.size != null ? `${incusGib(img.size)} GiB` : ''].filter(Boolean).join(' - ')}</span>
                                            </div>
                                            {(img.usable ? img.desc : img.why) && <div className={`text-xs truncate ${img.usable ? 'text-gray-400' : 'text-yellow-400'}`}>{img.usable ? img.desc : img.why}</div>}
                                        </button>
                                    ))}
                                </div>
                            )
                        )}
                        {f.src === 'catalog' && (
                            <div className="space-y-3">
                                {w.remotes.state === 'unread' || w.remotes.state === 'error' ? <Unread id="remotes" read={w.remotes} onRetry={w.readRemotes} />
                                : w.remotes.state === 'ok' && !w.remotes.rows.length ? <p className="text-sm text-gray-400" data-incus-cw-empty="remotes">{t('incusCwNoRemotes')}</p>
                                : (
                                    <div className="flex gap-2">
                                        <select value={w.remote} onChange={e => w.set('remote', e.target.value)} className={`${input} w-48`} data-incus-cw-remote="" aria-label={t('incusCwRemote')}>
                                            {w.remotes.rows.map(r => <option key={r.name} value={r.name}>{r.name}</option>)}
                                        </select>
                                        <div className="relative flex-1">
                                            <Icons.Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" />
                                            <input value={f.q} onChange={e => w.set('q', e.target.value)} placeholder={t('incusCwSearch')} className={`${input} pl-10`}
                                                data-incus-cw-q="" spellCheck={false} autoComplete="off" aria-label={t('incusCwSearch')} />
                                        </div>
                                    </div>
                                )}
                                {cat.state === 'unread' || cat.state === 'error' ? <Unread id="catalog" read={cat} onRetry={w.readCatalog} />
                                : cat.state === 'loading' && !cat.rows.length ? <p className="text-sm text-gray-400" data-incus-cw-loading="catalog">{t('loading')}</p>
                                : cat.state === 'idle' ? null
                                : (
                                    <>
                                        {ans.stale && (
                                            <p className="text-xs text-yellow-400" data-incus-cw-stale="" data-age={ans.age} data-why={ans.stale_reason || ''}>
                                                {incusT(t, 'incusCwStale', { min: Math.max(1, Math.round((Number(ans.age) || 0) / 60)), why: ans.stale_reason || '-' })}
                                            </p>
                                        )}
                                        {!cat.rows.length ? <p className="text-sm text-gray-400" data-incus-cw-empty="catalog">{t('incusCwNoMatch')}</p> : (
                                            <div className="space-y-1 max-h-64 overflow-y-auto" data-incus-cw-catalog="">
                                                {cat.rows.map(img => (
                                                    <button key={img.key} type="button" className={row(f.pick && f.pick.src === 'catalog' && f.pick.alias === img.alias)}
                                                        data-incus-cw-cat={img.alias} onClick={() => w.pickCatalog(img)}>
                                                        <div className="flex items-center justify-between gap-2">
                                                            <span className="font-medium text-white truncate">{img.alias}</span>
                                                            <span className="text-xs text-gray-400 flex-shrink-0">{[img.arch, img.size != null ? `${incusGib(img.size)} GiB` : '-'].filter(Boolean).join(' - ')}</span>
                                                        </div>
                                                        <div className="text-xs text-gray-400 truncate">{[img.desc, img.version].filter(Boolean).join(' - ')}</div>
                                                    </button>
                                                ))}
                                            </div>
                                        )}
                                        {ans.truncated && <p className="text-xs text-gray-400" data-incus-cw-truncated="">{incusT(t, 'incusCwTruncated', { n: cat.rows.length, total: ans.total })}</p>}
                                        <p className="text-xs text-gray-500">{t('incusCwPullHint')}</p>
                                    </>
                                )}
                            </div>
                        )}
                        {f.src === 'iso' && (() => {
                            const rd = w.rd.isos || { state: 'loading', rows: [] };
                            if (rd.state === 'unread' || rd.state === 'error') return <Unread id="isos" read={rd} onRetry={w.readNodeLists} />;
                            if (rd.state === 'ok' && !w.isos.length) return <p className="text-sm text-gray-400" data-incus-cw-empty="isos">{t('incusCwNoIsos')}</p>;
                            return (
                                <div>
                                    <select value={(f.pick && f.pick.volid) || ''} onChange={e => w.pickIso(e.target.value)} className={`${input}${bad('iso')}`} data-incus-cw-iso=""
                                        aria-label={t('incusCwSrcIso')}>
                                        <option value="">{t('incusCwPickIso')}</option>
                                        {w.isos.map(s => <option key={s.volid} value={s.iso || s.volid}>{s.iso || s.volid}{s.size ? ` (${incusGib(s.size)} GiB)` : ''}</option>)}
                                    </select>
                                    <p className="mt-1 text-xs text-gray-500">{t('incusCwIsoHint')}</p>
                                </div>
                            );
                        })()}
                        <Err field="image" />
                        <Err field="iso" />
                        {w.projects.rows.length > 0 && <Err field="project" />}
                    </div>
                );
            };

            const listSelect = (field, key, rd, rows, value, label) => {
                const st = rd || { state: 'loading', rows: [] };
                return (
                    <div>
                        <label className="block text-sm text-gray-300 mb-1" htmlFor={`incus-cw-${field}`}>{label}</label>
                        {st.state === 'unread' || st.state === 'error' ? <Unread id={key} read={st} onRetry={w.readNodeLists} /> : (
                            <select value={value} onChange={e => w.set(field, e.target.value)} id={`incus-cw-${field}`}
                                className={`${input}${bad(field)}`} data-incus-cw-field={field}>
                                <option value="">{t('incusCwFromProfile')}</option>
                                {rows}
                            </select>
                        )}
                        <Err field={field} />
                    </div>
                );
            };

            const resourcesStep = () => (
                <div className="grid grid-cols-2 gap-4">
                    <div className="col-span-2">
                        <label className="block text-sm text-gray-300 mb-1" htmlFor="incus-cw-name">{t('name')}</label>
                        <input value={f.name} onChange={e => w.set('name', e.target.value)} className={`${input}${bad('name')}`} data-incus-cw-field="name"
                            id="incus-cw-name" spellCheck={false} autoComplete="off" placeholder="web-1" />
                        <Err field="name" />
                    </div>
                    <div className="col-span-2">
                        <label className="block text-sm text-gray-300 mb-1" htmlFor="incus-cw-placement">{t('incusCwPlacement')}</label>
                        <select value={f.placement} onChange={e => w.set('placement', e.target.value)} className={`${input}${bad('placement')}`} data-incus-cw-field="placement"
                            id="incus-cw-placement">
                            <option value="auto">{t('incusCwPlacementAuto')}</option>
                            {w.members.rows.map(m => (
                                <option key={m.node} value={m.node} disabled={m.status !== 'online'}>
                                    {m.status === 'online' ? m.node : `${m.node} (${t('offline')})`}
                                </option>
                            ))}
                        </select>
                        <Err field="placement" />
                    </div>
                    {[['cores', 'cores', t('cores')], ['memory', 'memory', t('incusCwMemoryMib')], ['disk', 'disk_size', t('incusCwRootSizeGib')]].map(([k, field, label]) => (
                        <div key={k}>
                            <label className="block text-sm text-gray-300 mb-1" htmlFor={`incus-cw-${field}`}>{label}</label>
                            <input value={f[k]} onChange={e => w.set(k, e.target.value)} inputMode="numeric" className={`${input}${bad(field)}`} data-incus-cw-field={field}
                                id={`incus-cw-${field}`} />
                            <Err field={field} />
                        </div>
                    ))}
                    {listSelect('storage', 'storages', w.rd.storages, w.storages.map(s => (
                        <option key={s.storage} value={s.storage}>{s.avail != null ? `${s.storage} (${incusT(t, 'incusCwFree', { n: incusGib(s.avail) })})` : s.storage}</option>
                    )), f.storage, t('incusCwPool'))}
                    <div className="col-span-2">
                        {listSelect('network', 'networks', w.rd.networks, w.networks.map(n => {
                            const name = n.name || n.iface;
                            return <option key={name} value={name}>{n.cidr ? `${name} (${n.cidr})` : name}</option>;
                        }), f.network, t('network'))}
                    </div>
                </div>
            );

            const optionsStep = () => (
                <div className="space-y-4">
                    <p className="text-xs text-gray-400">{t('incusCwCloudInitHint')}</p>
                    <div>
                        <label className="block text-sm text-gray-300 mb-1" htmlFor="incus-cw-user-data">{t('incusCwUserData')}</label>
                        <textarea value={f.userData} onChange={e => w.set('userData', e.target.value)} rows={7} spellCheck={false} id="incus-cw-user-data"
                            className={`${input} font-mono text-xs${bad('cloudinit_user_data')}`} data-incus-cw-field="cloudinit_user_data" placeholder="#cloud-config" />
                        <Err field="cloudinit_user_data" />
                    </div>
                    <div>
                        <label className="block text-sm text-gray-300 mb-1" htmlFor="incus-cw-net-config">{t('incusCwNetConfig')}</label>
                        <textarea value={f.netConfig} onChange={e => w.set('netConfig', e.target.value)} rows={4} spellCheck={false} id="incus-cw-net-config"
                            className={`${input} font-mono text-xs${bad('cloudinit_network_config')}`} data-incus-cw-field="cloudinit_network_config" />
                        <Err field="cloudinit_network_config" />
                    </div>
                    {w.canStart && (
                        <label className="flex items-center gap-2 text-sm text-gray-300">
                            <input type="checkbox" checked={f.start} onChange={e => w.set('start', e.target.checked)} data-incus-cw-field="start" />
                            {t('incusCwStartAfter')}
                        </label>
                    )}
                </div>
            );

            const raw = incusCwFacts(f);
            const confirmStep = () => (
                <div className="space-y-3">
                    <dl className="grid grid-cols-3 gap-x-4 gap-y-2 text-sm" data-incus-cw-summary="">
                        {incusCwSummary(w).map(([k, label, value]) => (
                            <React.Fragment key={k}>
                                <dt className="text-gray-400">{label}</dt>
                                <dd className="col-span-2 text-white break-all" data-incus-cw-sum={k} data-value={raw[k]}>{value}</dd>
                            </React.Fragment>
                        ))}
                    </dl>
                    {f.pick && f.pick.src === 'catalog' && <p className="text-xs text-gray-400">{t('incusCwPullFirst')}</p>}
                </div>
            );

            const runView = () => (
                <div className="space-y-3" data-incus-cw-run={run.state}>
                    {incusCwRunRows(w).map(r => (
                        <div key={r.id} className="p-3 bg-proxmox-dark border border-proxmox-border rounded-lg" data-incus-cw-task={r.id} data-state={r.state}>
                            <div className="flex items-center gap-2 text-sm text-white">
                                {r.state === 'ok' ? <Icons.CheckCircle className="w-4 h-4 text-green-400" />
                                    : r.state === 'failed' ? <Icons.XCircle className="w-4 h-4 text-red-400" />
                                    : r.state === 'running' ? <Icons.RotateCw className="w-4 h-4 animate-spin text-proxmox-orange" />
                                    : <Icons.Clock className="w-4 h-4 text-gray-400" />}
                                <span>{r.label}</span>
                            </div>
                            {r.joined && <p className="mt-1 text-xs text-gray-400" data-incus-cw-joined="">{t('incusCwPullJoined')}</p>}
                            {r.progress && <p className="mt-1 text-xs text-gray-400 font-mono" data-incus-cw-progress={r.id}>{r.progress}</p>}
                        </div>
                    ))}
                    {run.warnings && run.warnings.length > 0 && (
                        <div className="p-3 bg-yellow-500/10 border border-yellow-500/30 rounded-lg text-sm text-yellow-400 space-y-1" data-incus-cw-warnings="">
                            {run.warnings.map((x, i) => <p key={i}>{x}</p>)}
                        </div>
                    )}
                    {run.state === 'failed' && (
                        <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-sm text-red-400" data-incus-cw-failed="">{run.error}</div>
                    )}
                    {run.state === 'done' && (
                        <div className="p-3 bg-green-500/10 border border-green-500/30 rounded-lg text-sm text-green-400" data-incus-cw-done="">
                            {incusT(t, f.start ? 'incusCwDoneStarted' : 'incusCwDone', { name: String(f.name || '').trim() })}
                        </div>
                    )}
                    {run.state === 'running' && <p className="text-xs text-gray-500" data-incus-cw-run-hint={incusCwRunHint(run)}>{t(incusCwRunHint(run))}</p>}
                </div>
            );

            const body = run ? runView() : step === 'source' ? sourceStep() : step === 'resources' ? resourcesStep()
                : step === 'options' ? optionsStep() : confirmStep();
            const isVm = f.kind === 'qemu';
            return (
                <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80">
                    <div className="w-full max-w-2xl max-h-[90vh] flex flex-col bg-proxmox-card border border-proxmox-border shadow-2xl overflow-hidden rounded-xl animate-scale-in"
                        role="dialog" aria-modal="true" data-incus-cw={f.kind}>
                        <div className="flex-shrink-0 flex items-center justify-between border-b border-proxmox-border bg-proxmox-dark px-6 py-4">
                            <div className="flex items-center gap-3">
                                <div className={`p-2 rounded-lg ${isVm ? 'bg-blue-500/10' : 'bg-purple-500/10'}`}>{isVm ? <Icons.VM /> : <Icons.Container />}</div>
                                <div>
                                    <h2 className="font-semibold text-white">{t(isVm ? 'incusCwTitleVm' : 'incusCwTitleCt')}</h2>
                                    <p className="text-xs text-gray-400">{t('incusCwSub')}</p>
                                </div>
                            </div>
                            <button type="button" onClick={onClose} className="p-2 hover:bg-proxmox-hover rounded-lg text-gray-400 hover:text-white" aria-label={t('close')}>
                                <Icons.X />
                            </button>
                        </div>
                        {!run && (
                            <div className="flex-shrink-0 flex border-b border-proxmox-border bg-proxmox-dark/50">
                                {INCUS_CW_STEPS.map((s, n) => (
                                    <button key={s} type="button" onClick={() => pickStep(n)} data-incus-cw-step={s} aria-current={n === at ? 'step' : undefined}
                                        className={`flex-1 px-4 py-3 text-sm font-medium transition-colors ${n === at ? 'text-proxmox-orange border-b-2 border-proxmox-orange' : 'text-gray-400 hover:text-white'}`}>
                                        {t(INCUS_CW_STEP_WORD[s])}
                                    </button>
                                ))}
                            </div>
                        )}
                        <div className="p-6 min-h-[300px] flex-1 overflow-y-auto" data-incus-cw-body={run ? 'run' : step}>
                            {w.srvErr && !run && (
                                <div className="mb-4 p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-sm text-red-400" data-incus-cw-srv-error="">{w.srvErr.error}</div>
                            )}
                            {body}
                        </div>
                        <div className="flex-shrink-0 flex items-center justify-between px-6 py-4 border-t border-proxmox-border bg-proxmox-dark">
                            <button type="button" onClick={onClose} className="px-4 py-2 text-gray-300 hover:text-white" data-incus-cw-close="">
                                {run && run.state !== 'failed' ? t('close') : t('cancel')}
                            </button>
                            <div className="flex items-center gap-3">
                                {run && run.state === 'failed' && (
                                    <button type="button" onClick={backToDraft} className="px-4 py-2 text-gray-300 hover:text-white" data-incus-cw-edit="">{t('incusCwEdit')}</button>
                                )}
                                {!run && (
                                    <button type="button" onClick={() => setAt(Math.max(0, at - 1))} disabled={at === 0}
                                        className="px-4 py-2 text-gray-400 hover:text-white disabled:opacity-50 disabled:cursor-not-allowed" data-incus-cw-back="">{t('back')}</button>
                                )}
                                {!run && step !== 'confirm' && (
                                    <button type="button" onClick={next} className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600" data-incus-cw-next="">{t('next')}</button>
                                )}
                                {!run && step === 'confirm' && (
                                    <button type="button" onClick={w.go} disabled={INCUS_CW_STEPS.some(s => w.errsOf(s).length)}
                                        className="flex items-center gap-2 px-4 py-2 bg-green-600 rounded-lg text-white hover:bg-green-700 disabled:opacity-50" data-incus-cw-create="">
                                        {t(isVm ? 'incusCwCreateVm' : 'incusCwCreateCt')}
                                    </button>
                                )}
                            </div>
                        </div>
                    </div>
                </div>
            );
        }
