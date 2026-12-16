        // ═══════════════════════════════════════════════════════════
        // Corporate Redesigned: blueprints of the template library - LW Nov 2026 (#1220)
        // A blueprint is the hardware and Cloud-Init settings of a guest, kept on the server for every
        // account and every cluster. Its source is an image of the library (the server reuses a
        // template it built from that image on the target cluster, or builds one first) or an existing
        // PVE template, picked per cluster in the deploy dialog and remembered there (Windows goes this
        // way, with cloudbase-init in the template). The page reads the blueprints once; the library
        // images, nodes, storages, bridges, templates and the next VMID only when a dialog asks for
        // them, and the progress of a deploy only while its dialog is open. The recent deploys are
        // listed by the page around it.
        // ═══════════════════════════════════════════════════════════

        const CR_BP_MODELS = ['virtio', 'e1000', 'vmxnet3', 'rtl8139'];
        const CR_BP_IP_MODES = ['dhcp', 'static', 'none'];
        const CR_BP_IP_WORD = { dhcp: 'crBpIpDhcp', static: 'crBpIpStatic', none: 'crBpIpNone' };
        const CR_BP_SOURCES = ['library', 'template'];
        const CR_BP_SOURCE_WORD = { library: 'crBpSrcLibrary', template: 'crBpSrcTemplate' };
        const CR_BP_OS = ['linux', 'windows'];
        const CR_BP_OS_WORD = { linux: 'crBpOsLinux', windows: 'crBpOsWindows' };
        const CR_BP_MAX_NICS = 4;
        // Windows makes its computer name of the first 15 characters of the VM name (NetBIOS)
        const CR_BP_WIN_NAME = 15;
        // the ranges the server takes (memory in MB, disk in GB; disk 0 keeps the image size)
        const CR_BP_LIMITS = { cores: [1, 512], memory: [64, 4194304], disk_gb: [0, 65536], vlan: [1, 4094], vmid: [100, 999999999] };
        const CR_BP_POLL = 2500;
        const CR_BP_STEPS = ['template', 'clone', 'configure', 'resize', 'access', 'ha', 'start', 'done'];
        const CR_BP_STEP_WORD = { template: 'crBpStepTemplate', clone: 'crBpStepClone', configure: 'crBpStepConfigure',
                                  resize: 'crBpStepResize', access: 'crBpStepAccess', ha: 'crBpStepHa', start: 'crBpStepStart', done: 'crBpStepDone' };
        const CR_BP_STATE_TONE = { queued: 'neutral', running: 'info', completed: 'success', failed: 'error' };
        const CR_BP_STATE_WORD = { queued: 'crBpStQueued', running: 'crBpStRunning', completed: 'crBpStCompleted', failed: 'crBpStFailed' };
        // a bridge, node or storage name as the server checks it; a VM name as PVE takes it
        const CR_BP_NAME_RE = /^[A-Za-z0-9._-]+$/;
        const CR_BP_VMNAME_RE = /^[A-Za-z0-9][A-Za-z0-9.-]*$/;
        // a group after each dash: the arbitrary-class scan of the Tailwind check reads a dash and a bracket as a class
        const CR_BP_KEY_RE = /^(ssh-(?:[a-z0-9-]+)|ecdsa-sha2-(?:[a-z0-9-]+)|sk-(?:[a-z0-9@.-]+))\s+\S+/;
        // LW Dec 2026 - what a blueprint can lock against a deploy, with the word the dialogs show
        // for it ('ha' is the four HA settings together), and the body keys of a deploy that change a setting
        // by the lock that keeps each. Windows reads no user, keys, search domain or upgrade choice (#1220)
        const CR_BP_LOCKS = [['cores', 'crBpFCores'], ['memory', 'crBpFMemory'], ['cpu', 'crBpFCpu'], ['disk_gb', 'crBpFDisk'],
                             ['nics', 'crBpGroupNet'], ['ciuser', 'crBpFUser'], ['sshkeys', 'crBpFKeys'], ['ip_mode', 'crBpFIpMode'],
                             ['nameserver', 'crBpFDns'], ['searchdomain', 'crBpFSearch'], ['ciupgrade', 'crBpFUpgrade'],
                             ['tags', 'crBpFTags'], ['ha', 'crBpGroupHa']];
        const CR_BP_WIN_UNREAD = ['ciuser', 'sshkeys', 'searchdomain', 'ciupgrade'];
        const CR_BP_DEP_KEYS = { cores: 'cores', memory: 'memory', cpu: 'cpu', disk_gb: 'disk_gb', nics: 'nics', ciuser: 'ciuser',
                                 sshkeys: 'sshkeys', ip_mode: 'ip_mode', nameserver: 'nameserver', searchdomain: 'searchdomain',
                                 ciupgrade: 'ciupgrade', tags: 'tags', ha_enabled: 'ha', ha_max_restart: 'ha', ha_max_relocate: 'ha', ha_group: 'ha' };
        // max restart and relocate of an HA resource, as the HA dialogs offer them; an HA group is a pve-configid
        const CR_BP_HA_MAX = 10;
        const CR_BP_HA_GROUP_RE = /^[A-Za-z][A-Za-z0-9_-]+$/;
        // what the accounts a deploy hands the VM to may do: the role default of a VM ACL row (inherit_role, its
        // fixed set of ten) or one of two lists
        const CR_BP_ACCESS = { full: null, operate: ['vm.view', 'vm.console', 'vm.start', 'vm.stop', 'vm.restart'], view: ['vm.view', 'vm.console'] };
        const CR_BP_ACCESS_WORD = { full: 'crBpAccFull', operate: 'crBpAccOperate', view: 'crBpAccView' };
        const CR_BP_ACCESS_HINT = { full: 'crBpAccFullHint', operate: 'crBpAccOperateHint', view: 'crBpAccViewHint' };
        // the fixed set a VM ACL row with inherit_role hands out (ACL_INHERITED_VM_PERMISSIONS of the server)
        const CR_BP_ACL_FULL = ['vm.view', 'vm.start', 'vm.stop', 'vm.restart', 'vm.console', 'vm.snapshot', 'vm.migrate', 'vm.clone', 'vm.config', 'vm.backup'];
        // the accounts one deploy hands the VM to at most (MAX_ACCESS_USERS of the server)
        const CR_BP_ACC_MAX = 50;
        // the fields of the deploy dialog a refusal of the server can name, by the name the server gives them
        const CR_BP_DEP_FIELDS = { cluster_id: 'cluster_id', node: 'node', storage: 'storage', name: 'name', vmid: 'vmid',
                                   ipconfig0: 'ip', cipassword: 'password', template_vmid: 'template_vmid', pool: 'pool', access: 'access',
                                   ...Object.fromEntries(Object.keys(CR_BP_DEP_KEYS).map(k => [k, k])) };
        const crBpLive = (s) => s === 'queued' || s === 'running';
        const crBpIsTpl = (bp) => !!bp && bp.source_kind === 'template';
        const crBpIsWin = (bp) => crBpIsTpl(bp) && bp.os === 'windows';

        // a whole number typed into a field, NaN for anything else
        const crBpInt = (v) => (/^\s*\d+\s*$/.test(String(v == null ? '' : v)) ? parseInt(v, 10) : NaN);
        const crBpIn = (n, [lo, hi]) => Number.isInteger(n) && n >= lo && n <= hi;
        const crBpBlank = (v) => String(v == null ? '' : v).trim() === '';

        function crBpIsIp4(v) {
            const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(v || '').trim());
            return !!m && m.slice(1).every(p => Number(p) <= 255 && String(Number(p)) === p);
        }
        function crBpIsIp6(v) {
            const s = String(v || '').trim();
            if (!/^[0-9a-fA-F:]+$/.test(s) || !s.includes(':') || (s.match(/::/g) || []).length > 1) return false;
            const parts = s.split(':');
            return parts.length <= 8 && parts.every(p => p.length <= 4);
        }
        const crBpIsIp = (v) => crBpIsIp4(v) || crBpIsIp6(v);
        // an address with its prefix: 10.0.0.5/24 or 2001:db8::5/64
        function crBpIsCidr(v) {
            const [addr, len, more] = String(v || '').trim().split('/');
            if (more !== undefined || len === undefined || !/^\d{1,3}$/.test(len)) return false;
            if (crBpIsIp4(addr)) return Number(len) <= 32;
            return crBpIsIp6(addr) && Number(len) <= 128;
        }
        // the ipconfig0 of a static address, as PVE takes it (ip6/gw6 for an IPv6 address)
        function crBpIpconfig(ip, gw) {
            const a = String(ip || '').trim();
            const g = String(gw || '').trim();
            const six = a.includes(':');
            return `${six ? 'ip6' : 'ip'}=${a}${g ? `,${six ? 'gw6' : 'gw'}=${g}` : ''}`;
        }

        const crBpNic = () => ({ bridge: 'vmbr0', vlan: '', model: 'virtio', firewall: false });

        // the editor's form of a blueprint (or of a new one, with the library image it starts from):
        // strings as typed, memory in GB when whole, an empty disk for the size of the image
        function crBpForm(bp, templateId) {
            if (!bp) {
                return { name: '', description: '', source_kind: 'library', os: 'linux', template_id: templateId || '', cores: '2', memory: '2',
                         memUnit: 'GB', disk_gb: '', cpu: '', nics: [crBpNic()], keepNet: false, ciuser: '', sshkeys: '', ip_mode: 'dhcp',
                         nameserver: '', searchdomain: '', ciupgrade: true, tags: '', start: true,
                         ha_enabled: false, ha_max_restart: '1', ha_max_relocate: '1', ha_group: '', locked: [] };
            }
            const mem = Number(bp.memory) || 0;
            const gb = mem > 0 && mem % 1024 === 0;
            const tpl = crBpIsTpl(bp);
            const nics = Array.isArray(bp.nics) && bp.nics.length ? bp.nics : [crBpNic()];
            return {
                name: bp.name || '', description: bp.description || '', source_kind: tpl ? 'template' : 'library',
                os: crBpIsWin(bp) ? 'windows' : 'linux', template_id: tpl ? '' : bp.template_id || '',
                cores: String(bp.cores ?? ''), memory: String(gb ? mem / 1024 : mem), memUnit: gb ? 'GB' : 'MB',
                disk_gb: Number(bp.disk_gb) > 0 ? String(bp.disk_gb) : '', cpu: bp.cpu || '',
                nics: nics.map(n => ({ bridge: (n && n.bridge) || '', vlan: n && n.vlan != null ? String(n.vlan) : '',
                                       model: CR_BP_MODELS.includes(n && n.model) ? n.model : 'virtio', firewall: !!(n && n.firewall) })),
                keepNet: tpl && Array.isArray(bp.nics) && !bp.nics.length,
                ciuser: bp.ciuser || '', sshkeys: bp.sshkeys || '', ip_mode: CR_BP_IP_MODES.includes(bp.ip_mode) ? bp.ip_mode : 'dhcp',
                nameserver: bp.nameserver || '', searchdomain: bp.searchdomain || '', ciupgrade: bp.ciupgrade !== false,
                tags: Array.isArray(bp.tags) ? bp.tags.join(', ') : '', start: bp.start !== false,
                ha_enabled: !!bp.ha_enabled, ha_max_restart: String(bp.ha_max_restart ?? 1), ha_max_relocate: String(bp.ha_max_relocate ?? 1),
                ha_group: bp.ha_group || '', locked: Array.isArray(bp.locked) ? bp.locked.filter(k => CR_BP_LOCKS.some(([l]) => l === k)) : [],
            };
        }

        // a max restart or relocate: as typed while HA is on (the check names a wrong one), else the value
        // a blueprint keeps for a later switch on, 1 for one that is no number
        const crBpHaN = (f, k) => {
            const n = crBpInt(f[k]);
            return f.ha_enabled || crBpIn(n, [0, CR_BP_HA_MAX]) ? n : 1;
        };
        // LW Dec 2026 - the HA group the same way: with HA off its field is gone, so a name the server would
        // refuse goes as none rather than as a refusal nobody sees (#1220)
        const crBpHaGroup = (f) => {
            const g = String(f.ha_group || '').trim();
            return f.ha_enabled || CR_BP_HA_GROUP_RE.test(g) ? g : '';
        };

        // the memory of the form in MB, NaN when it is no number
        function crBpMemMb(f) {
            const s = String(f.memory || '').trim().replace(',', '.');
            if (f.memUnit === 'GB') return /^\d+(\.\d+)?$/.test(s) ? Math.round(parseFloat(s) * 1024) : NaN;
            return crBpInt(s);
        }

        // the body POST and PUT /api/blueprints take: the editable fields of a blueprint. A template
        // source has no library image; Windows has no user, keys, search domain or upgrade choice
        // (the server stores them empty and never sends them to PVE)
        function crBpBody(f) {
            const tpl = f.source_kind === 'template';
            const win = tpl && f.os === 'windows';
            return {
                name: f.name.trim(), description: f.description.trim(), source_kind: tpl ? 'template' : 'library', os: win ? 'windows' : 'linux',
                template_id: tpl ? '' : f.template_id,
                cores: crBpInt(f.cores), memory: crBpMemMb(f), disk_gb: crBpBlank(f.disk_gb) ? 0 : crBpInt(f.disk_gb), cpu: f.cpu.trim(),
                nics: tpl && f.keepNet ? [] : f.nics.map(n => ({ bridge: n.bridge.trim(), vlan: crBpBlank(n.vlan) ? null : crBpInt(n.vlan),
                                                               model: n.model, firewall: !!n.firewall })),
                ciuser: win ? '' : f.ciuser.trim(), sshkeys: win ? '' : f.sshkeys.split('\n').map(l => l.trim()).filter(Boolean).join('\n'),
                ip_mode: f.ip_mode, nameserver: f.nameserver.trim(), searchdomain: win ? '' : f.searchdomain.trim(),
                ciupgrade: win ? true : !!f.ciupgrade, tags: f.tags.split(',').map(s => s.trim()).filter(Boolean), start: !!f.start,
                ha_enabled: !!f.ha_enabled, ha_max_restart: crBpHaN(f, 'ha_max_restart'), ha_max_relocate: crBpHaN(f, 'ha_max_relocate'),
                ha_group: crBpHaGroup(f),
                locked: CR_BP_LOCKS.map(([k]) => k).filter(k => (f.locked || []).includes(k) && !(win && CR_BP_WIN_UNREAD.includes(k))),
            };
        }

        // what keeps the form from being saved: field -> text
        function crBpCheck(f, t) {
            const e = {};
            const range = ([lo, hi]) => crFill(t('crBpErrRange'), { min: lo, max: hi });
            const tpl = f.source_kind === 'template';
            if (!f.name.trim()) e.name = t('crBpErrName');
            if (!tpl && !f.template_id) e.template_id = t('crBpErrImage');
            if (!crBpIn(crBpInt(f.cores), CR_BP_LIMITS.cores)) e.cores = range(CR_BP_LIMITS.cores);
            if (!crBpIn(crBpMemMb(f), CR_BP_LIMITS.memory)) {
                e.memory = f.memUnit === 'GB' ? range(CR_BP_LIMITS.memory.map(v => Math.round(v / 1024 * 100) / 100)) : range(CR_BP_LIMITS.memory);
            }
            if (!crBpBlank(f.disk_gb) && !crBpIn(crBpInt(f.disk_gb), CR_BP_LIMITS.disk_gb)) e.disk_gb = range(CR_BP_LIMITS.disk_gb);
            if (f.ha_enabled) {
                ['ha_max_restart', 'ha_max_relocate'].forEach(k => { if (!crBpIn(crBpInt(f[k]), [0, CR_BP_HA_MAX])) e[k] = range([0, CR_BP_HA_MAX]); });
                if (String(f.ha_group || '').trim() && !CR_BP_HA_GROUP_RE.test(String(f.ha_group).trim())) e.ha_group = t('crBpErrHaGroup');
            }
            if (tpl && f.keepNet) return e;
            if (!f.nics.length || f.nics.length > CR_BP_MAX_NICS) e.nics = t('crBpErrNics');
            f.nics.forEach((n, i) => {
                if (!CR_BP_NAME_RE.test(n.bridge.trim())) e[`nic${i}-bridge`] = t('crBpErrBridge');
                if (!crBpBlank(n.vlan) && !crBpIn(crBpInt(n.vlan), CR_BP_LIMITS.vlan)) e[`nic${i}-vlan`] = t('crBpErrVlan');
            });
            return e;
        }

        // the lines of the key field that do not look like an SSH public key (1-based)
        function crBpOddKeys(text) {
            return String(text || '').split('\n').map((l, i) => [l.trim(), i + 1])
                .filter(([l]) => l && !l.startsWith('#') && !CR_BP_KEY_RE.test(l)).map(([, n]) => n);
        }

        // one short name per SSH key: its comment, else its type and the end of the key
        function crBpKeyNames(text) {
            return String(text || '').split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#')).map(l => {
                const [type, body, ...rest] = l.split(/\s+/);
                const note = rest.join(' ');
                if (note) return note.length > 40 ? `${note.slice(0, 39)}…` : note;
                return `${type} …${String(body || '').slice(-8)}`;
            });
        }

        // a VM name proposed from the blueprint name
        function crBpVmName(name) {
            const s = String(name || '').toLowerCase().replace(/[^a-z0-9.-]+/g, '-').replace(/^[-.]+|[-.]+$/g, '').slice(0, 50);
            return s || 'vm';
        }

        function crBpHw(bp, t) {
            const mem = Number(bp.memory) || 0;
            const ram = mem >= 1024 && mem % 1024 === 0 ? `${mem / 1024} GB` : `${mem} MB`;
            const disk = Number(bp.disk_gb) > 0 ? `${bp.disk_gb} GB` : t(crBpIsTpl(bp) ? 'crBpDiskKeepTpl' : 'crBpDiskKeep');
            return `${bp.cores} vCPU · ${ram} · ${disk}`;
        }

        // net0 vmbr0 VLAN 20, net1 vmbr1 - or the NICs the template has
        function crBpNet(bp, t) {
            const nics = Array.isArray(bp.nics) ? bp.nics.filter(Boolean) : [];
            if (!nics.length) return t('crBpNetKeep');
            return nics.map((n, i) => `net${i} ${n.bridge || ''}${n.vlan ? ` VLAN ${n.vlan}` : ''}`).join(', ');
        }

        // where the guests of a blueprint come from: the library image, or the kind of template
        const crBpSourceText = (bp, t) => (crBpIsTpl(bp) ? t(crBpIsWin(bp) ? 'crBpSrcTplWin' : 'crBpSrcTplLinux') : (bp.template_name || bp.template_id || ''));

        // the remembered template of a blueprint on one cluster, null when there is none
        function crBpMapped(bp, cid) {
            const m = bp && bp.templates && typeof bp.templates === 'object' ? bp.templates[cid] : null;
            const v = Number(m);
            return m != null && Number.isInteger(v) && v > 0 ? v : null;
        }

        async function crBpSend(authFetch, url, method, body) {
            const r = await authFetch(url, { method, headers: { 'Content-Type': 'application/json' },
                                             body: body === undefined ? undefined : JSON.stringify(body) });
            if (!r) return { ok: false, code: 0, body: null };
            if (await haLeaderAway(r)) return { ok: false, code: 503, away: true, body: null };
            const data = await r.json().catch(() => null);
            return { ok: r.ok && !(data && data.error), code: r.status, body: data };
        }
        // the row of a deployment: its own `error` says why the deploy failed, not that the read did
        // (crDriftRead takes any body with an error as a failed read)
        async function crBpReadRow(authFetch, url) {
            const r = await authFetch(url);
            if (!r) return { state: 'offline' };
            if (await haLeaderAway(r)) return { state: 'away' };
            const body = await r.json().catch(() => null);
            if (r.ok && body && typeof body === 'object' && typeof body.status === 'string') return { state: 'ok', body };
            return { state: r.status === 429 ? 'limited' : 'error', code: r.status, msg: body && typeof body.error === 'string' ? body.error : '' };
        }
        const crBpSendText = (res, t) => (res.away ? t('crDriftOffline')
            : [res.body && typeof res.body.error === 'string' ? res.body.error : '', res.code ? `HTTP ${res.code}` : ''].filter(Boolean).join(' - ')
              || t('crLoadFailed'));
        const crBpList = (body) => (Array.isArray(body) ? body : body && Array.isArray(body.data) ? body.data : []);
        // the bridges of a node's network list (Linux and OVS bridges)
        const crBpBridges = (body) => [...new Set(crBpList(body).filter(r => r && /bridge/i.test(String(r.type || ''))).map(r => r.iface).filter(Boolean))].sort(crCompare);

        // a template of the probe route a deploy onto the picked node can clone, or why not
        function crBpTplWhy(x, t) {
            if (x.cloudinit === false) return t('crBpTplNoCi');
            if (x.usable_on_node === false) return crFill(t('crBpTplOtherNode'), { node: x.node || '' });
            return '';
        }

        // --- the parts -----------------------------------------------------------------------------

        function CrBpState({ state }) {
            const { t } = useTranslation();
            return <span data-cr-bp-state={state}><CrBadge tone={CR_BP_STATE_TONE[state] || 'neutral'}>{t(CR_BP_STATE_WORD[state] || 'crBpStQueued')}</CrBadge></span>;
        }

        // one input of a dialog with its label, its hint and the error of the check or of the server. pre: the
        // prefix of its id, bp in the editor and the deploy's own fields, bpov for a setting a deploy changes
        function CrBpField({ id, pre, label, hint, tone, error, wide, children }) {
            return (
                <CrNcField id={`${pre || 'bp'}-${id}`} label={label} wide={wide} hint={error || hint} hintTone={error ? 'error' : tone}>
                    {children}
                </CrNcField>
            );
        }

        // a checkbox with its label
        function CrBpToggle({ checked, onChange, label, ...rest }) {
            return (
                <label className="cr-bp-check">
                    <input type="checkbox" checked={checked} onChange={e => onChange(e.target.checked)} {...rest} />
                    <span>{label}</span>
                </label>
            );
        }

        // --- the settings of a blueprint, in the editor and where a deploy changes them -----------------
        // v: what the groups draw from. form, set, setNic, setForm and err of the editor or of the settings a
        // deploy changes; pre the prefix of the ids (bp, bpov), mark the data attribute of the inputs
        // (data-cr-bp-input in the editor, data-cr-bp-ov in a deploy); lock(key) says a setting the blueprint
        // keeps as it is, deploy that the deploy draws them. tplSrc, win, picked, diskHolder, odd, bridges as
        // the editor has them

        const crBpMark = (v, k) => ({ [`data-cr-bp-${v.mark}`]: k });
        // the hint of a field, or that the blueprint locks it
        const crBpLockHint = (v, k, hint, t) => (v.lock(k) ? t('crBpLockedHint') : hint);

        function CrBpHwFields({ v }) {
            const { t } = useTranslation();
            const { form, set, err, pre } = v;
            return (
                <div className="cr-nc-form cr-bp-grid-hw">
                    <CrBpField pre={pre} id="cores" label={t('crBpFCores')} error={err('cores')} hint={crBpLockHint(v, 'cores', undefined, t)}>
                        <input id={`cr-nc-${pre}-cores`} className="cr-input" inputMode="numeric" value={form.cores} disabled={v.lock('cores')}
                            onChange={e => set('cores', e.target.value)} {...crBpMark(v, 'cores')} />
                    </CrBpField>
                    <CrBpField pre={pre} id="memory" label={t('crBpFMemory')} error={err('memory')} hint={crBpLockHint(v, 'memory', undefined, t)}>
                        <div className="cr-bp-unit">
                            <input id={`cr-nc-${pre}-memory`} className="cr-input" inputMode="decimal" value={form.memory} disabled={v.lock('memory')}
                                onChange={e => set('memory', e.target.value)} {...crBpMark(v, 'memory')} />
                            <select className="cr-select" value={form.memUnit} onChange={e => set('memUnit', e.target.value)} disabled={v.lock('memory')}
                                aria-label={t('crBpMemUnit')} {...crBpMark(v, 'memUnit')}>
                                <option value="GB">GB</option>
                                <option value="MB">MB</option>
                            </select>
                        </div>
                    </CrBpField>
                    <CrBpField pre={pre} id="disk_gb" label={t('crBpFDisk')} error={err('disk_gb')} hint={crBpLockHint(v, 'disk_gb', t('crBpFDiskHint'), t)}>
                        <input id={`cr-nc-${pre}-disk_gb`} className="cr-input" inputMode="numeric" value={form.disk_gb} placeholder={v.diskHolder}
                            disabled={v.lock('disk_gb')} onChange={e => set('disk_gb', e.target.value)} {...crBpMark(v, 'disk_gb')} />
                    </CrBpField>
                    <CrBpField pre={pre} id="cpu" label={t('crBpFCpu')} error={err('cpu')}
                        hint={crBpLockHint(v, 'cpu', v.tplSrc ? t('crBpFCpuHintTpl') : v.picked && v.picked.cpu ? crFill(t('crBpFCpuHintImage'), { cpu: v.picked.cpu }) : t('crBpFCpuHint'), t)}>
                        <input id={`cr-nc-${pre}-cpu`} className="cr-input cr-nc-mono-input" value={form.cpu} spellCheck={false} placeholder="x86-64-v2-AES"
                            disabled={v.lock('cpu')} onChange={e => set('cpu', e.target.value)} {...crBpMark(v, 'cpu')} />
                    </CrBpField>
                </div>
            );
        }

        // the NICs of a blueprint (a template source may keep the template's own)
        function CrBpNetFields({ v }) {
            const { t } = useTranslation();
            const { form, set, setNic, setForm, err, pre } = v;
            const off = v.lock('nics');
            // data-cr-bp-nic-bridge in the editor, data-cr-bp-ov-nic-bridge where a deploy changes them
            const nm = v.mark === 'input' ? 'nic' : 'ov-nic';
            const bridges = v.bridges || [];
            const list = `cr-${pre}-bridges`;
            return (
                <>
                    {err('nics') && <p className="cr-nc-hint cr-nc-hint-error" data-cr-nc-hint="error">{err('nics')}</p>}
                    {off && <p className="cr-bp-fine" data-cr-bp-locked="nics">{t('crBpLockedHint')}</p>}
                    {v.tplSrc && (
                        <CrBpToggle checked={form.keepNet} onChange={x => set('keepNet', x)} label={t('crBpKeepNet')} disabled={off} {...crBpMark(v, 'keepNet')} />
                    )}
                    {v.tplSrc && form.keepNet ? <p className="cr-bp-fine" data-cr-bp-keepnet="">{t('crBpKeepNetHint')}</p> : (
                        <>
                            {bridges.length > 0 && <datalist id={list}>{bridges.map(b => <option key={b} value={b} />)}</datalist>}
                            <ul className="cr-bp-nics" aria-label={t('crBpGroupNet')}>
                                {form.nics.map((n, i) => (
                                    <li key={i} className="cr-bp-nic" {...{ [`data-cr-bp-${nm}`]: i }}>
                                        <span className="cr-mono cr-bp-nic-id">{`net${i}`}</span>
                                        <CrBpField pre={pre} id={`nic${i}-bridge`} label={t('crBpFBridge')} error={err(`nic${i}-bridge`)}>
                                            <input id={`cr-nc-${pre}-nic${i}-bridge`} className="cr-input cr-nc-mono-input" value={n.bridge} spellCheck={false} disabled={off}
                                                list={bridges.length ? list : undefined} onChange={e => setNic(i, 'bridge', e.target.value)} {...{ [`data-cr-bp-${nm}-bridge`]: i }} />
                                        </CrBpField>
                                        <CrBpField pre={pre} id={`nic${i}-vlan`} label={t('crBpFVlan')} error={err(`nic${i}-vlan`)}>
                                            <input id={`cr-nc-${pre}-nic${i}-vlan`} className="cr-input" inputMode="numeric" value={n.vlan} placeholder={t('crBpVlanNone')} disabled={off}
                                                onChange={e => setNic(i, 'vlan', e.target.value)} {...{ [`data-cr-bp-${nm}-vlan`]: i }} />
                                        </CrBpField>
                                        <CrBpField pre={pre} id={`nic${i}-model`} label={t('crBpFModel')}>
                                            <select id={`cr-nc-${pre}-nic${i}-model`} className="cr-select" value={n.model} disabled={off}
                                                onChange={e => setNic(i, 'model', e.target.value)} {...{ [`data-cr-bp-${nm}-model`]: i }}>
                                                {CR_BP_MODELS.map(m => <option key={m} value={m}>{m}</option>)}
                                            </select>
                                        </CrBpField>
                                        <CrBpToggle checked={n.firewall} onChange={x => setNic(i, 'firewall', x)} label={t('crBpFFirewall')} disabled={off} {...{ [`data-cr-bp-${nm}-fw`]: i }} />
                                        {form.nics.length > 1 && !off && (
                                            <CrButton className="cr-btn-xs" icon={<Icons.X />} onClick={() => setForm(f => ({ ...f, nics: f.nics.filter((_, j) => j !== i) }))}
                                                title={crFill(t('crBpRemoveNic'), { n: `net${i}` })} aria-label={crFill(t('crBpRemoveNic'), { n: `net${i}` })} {...{ [`data-cr-bp-${nm}-remove`]: i }} />
                                        )}
                                    </li>
                                ))}
                            </ul>
                            {form.nics.length < CR_BP_MAX_NICS && !off && (
                                <div><CrButton className="cr-btn-xs" icon={<Icons.Plus />} onClick={() => setForm(f => ({ ...f, nics: [...f.nics, crBpNic()] }))} {...{ [`data-cr-bp-${nm}-add`]: '' }}>{t('crBpAddNic')}</CrButton></div>
                            )}
                        </>
                    )}
                </>
            );
        }

        // user, IP configuration, DNS, search domain and keys; a deploy shows the package upgrade beside them
        // (the editor has it under Deploy options)
        function CrBpCiFields({ v, upgrade }) {
            const { t } = useTranslation();
            const { form, set, err, pre, win } = v;
            const keysHint = v.odd.length ? crFill(t('crBpKeysOdd'), { n: v.odd.join(', ') })
                : v.deploy ? t('crBpFKeysHint') : `${t('crBpFKeysHint')} ${t('crBpNoPassword')}`;
            return (
                <>
                    {win && <CrUpdNote tone="info" id={`${pre}-win`}><span data-cr-bp-win-note="">{t('crBpWinNote')}</span></CrUpdNote>}
                    <div className="cr-nc-form cr-bp-grid-ci">
                        {!win && (
                            <CrBpField pre={pre} id="ciuser" label={t('crBpFUser')} error={err('ciuser')}
                                hint={crBpLockHint(v, 'ciuser', v.tplSrc ? t('crBpFUserHintTpl') : v.picked && v.picked.default_user ? crFill(t('crBpFUserHintImage'), { user: v.picked.default_user }) : t('crBpFUserHint'), t)}>
                                <input id={`cr-nc-${pre}-ciuser`} className="cr-input" value={form.ciuser} spellCheck={false} autoComplete="off" disabled={v.lock('ciuser')}
                                    onChange={e => set('ciuser', e.target.value)} {...crBpMark(v, 'ciuser')} />
                            </CrBpField>
                        )}
                        <CrBpField pre={pre} id="ip_mode" label={t('crBpFIpMode')} error={err('ip_mode')}
                            hint={crBpLockHint(v, 'ip_mode', form.ip_mode === 'static' ? t(v.deploy ? 'crBpIpStaticDepHint' : 'crBpIpStaticHint') : '', t)}>
                            <select id={`cr-nc-${pre}-ip_mode`} className="cr-select" value={form.ip_mode} disabled={v.lock('ip_mode')}
                                onChange={e => set('ip_mode', e.target.value)} {...crBpMark(v, 'ip_mode')}>
                                {CR_BP_IP_MODES.map(m => <option key={m} value={m}>{t(CR_BP_IP_WORD[m])}</option>)}
                            </select>
                        </CrBpField>
                        <CrBpField pre={pre} id="nameserver" label={t('crBpFDns')} error={err('nameserver')} hint={crBpLockHint(v, 'nameserver', t('crBpFDnsHint'), t)}>
                            <input id={`cr-nc-${pre}-nameserver`} className="cr-input cr-nc-mono-input" value={form.nameserver} spellCheck={false} disabled={v.lock('nameserver')}
                                onChange={e => set('nameserver', e.target.value)} {...crBpMark(v, 'nameserver')} />
                        </CrBpField>
                        {!win && (
                            <CrBpField pre={pre} id="searchdomain" label={t('crBpFSearch')} error={err('searchdomain')} hint={crBpLockHint(v, 'searchdomain', undefined, t)}>
                                <input id={`cr-nc-${pre}-searchdomain`} className="cr-input" value={form.searchdomain} spellCheck={false} disabled={v.lock('searchdomain')}
                                    onChange={e => set('searchdomain', e.target.value)} {...crBpMark(v, 'searchdomain')} />
                            </CrBpField>
                        )}
                        {!win && (
                            <CrBpField pre={pre} id="sshkeys" label={t('crBpFKeys')} wide error={err('sshkeys')} hint={crBpLockHint(v, 'sshkeys', keysHint, t)}>
                                <textarea id={`cr-nc-${pre}-sshkeys`} className="cr-input cr-nc-textarea cr-bp-keys" rows={3} value={form.sshkeys} spellCheck={false}
                                    disabled={v.lock('sshkeys')} placeholder="ssh-ed25519 AAAA... user@host" onChange={e => set('sshkeys', e.target.value)} {...crBpMark(v, 'sshkeys')} />
                            </CrBpField>
                        )}
                    </div>
                    {upgrade && !win && (
                        <CrBpToggle checked={form.ciupgrade} onChange={x => set('ciupgrade', x)} label={t('crBpFUpgrade')} disabled={v.lock('ciupgrade')} {...crBpMark(v, 'ciupgrade')} />
                    )}
                </>
            );
        }

        // HA of the VMs of a blueprint. ha: what a deploy read of the cluster's HA groups ({state, mode, names}),
        // null in the editor, whose blueprint goes to any cluster; can: the account may configure HA
        function CrBpHaFields({ v, ha, can }) {
            const { t } = useTranslation();
            const { form, set, err, pre } = v;
            const off = v.lock('ha');
            const list = `cr-${pre}-ha-groups`;
            const names = ha && ha.state === 'ok' && ha.mode === 'groups' ? ha.names : [];
            let groupHint = t('crBpFHaGroupHint');
            if (ha && ha.state === 'loading') groupHint = t('crNcReading');
            else if (ha && ha.state === 'error') groupHint = t('crBpHaGroupsFailed');
            else if (ha && ha.mode === 'rules') groupHint = t('crBpHaRules');
            else if (ha && ha.state === 'ok') groupHint = names.length ? t('crBpFHaGroupPick') : t('crBpHaNoGroups');
            return (
                <>
                    {off && <p className="cr-bp-fine" data-cr-bp-locked="ha">{t('crBpLockedHint')}</p>}
                    {/* LW Dec 2026 - an account without ha.config cannot switch HA on, only off where it is on (#1220) */}
                    <CrBpToggle checked={!!form.ha_enabled} onChange={x => set('ha_enabled', x)} label={t('crBpFHa')}
                        disabled={off || (can === false && !form.ha_enabled)} {...crBpMark(v, 'ha_enabled')} />
                    {/* LW Dec 2026 - a lock leaves no switching HA off: then the account cannot deploy at all (#1220) */}
                    {form.ha_enabled && can === false && (
                        <CrUpdNote tone="warning" id={`${pre}-ha-perm`}>
                            <span data-cr-bp-ha-noperm={off ? 'locked' : ''}>{t(off ? 'crBpHaLockedNoPerm' : 'crBpHaNoPerm')}</span>
                        </CrUpdNote>
                    )}
                    {form.ha_enabled && (
                        <div className="cr-nc-form cr-bp-grid-ha">
                            <CrBpField pre={pre} id="ha_max_restart" label={t('crBpFHaRestart')} error={err('ha_max_restart')}>
                                <input id={`cr-nc-${pre}-ha_max_restart`} className="cr-input" inputMode="numeric" value={form.ha_max_restart} disabled={off}
                                    onChange={e => set('ha_max_restart', e.target.value)} {...crBpMark(v, 'ha_max_restart')} />
                            </CrBpField>
                            <CrBpField pre={pre} id="ha_max_relocate" label={t('crBpFHaRelocate')} error={err('ha_max_relocate')}>
                                <input id={`cr-nc-${pre}-ha_max_relocate`} className="cr-input" inputMode="numeric" value={form.ha_max_relocate} disabled={off}
                                    onChange={e => set('ha_max_relocate', e.target.value)} {...crBpMark(v, 'ha_max_relocate')} />
                            </CrBpField>
                            <CrBpField pre={pre} id="ha_group" label={t('crBpFHaGroup')} error={err('ha_group')} hint={groupHint}
                                tone={ha && (ha.state === 'error' || (ha.mode === 'rules' && form.ha_group)) ? 'warning' : undefined}>
                                {names.length > 0 && <datalist id={list}>{names.map(g => <option key={g} value={g} />)}</datalist>}
                                <input id={`cr-nc-${pre}-ha_group`} className="cr-input cr-nc-mono-input" value={form.ha_group} spellCheck={false} disabled={off}
                                    placeholder={t('crBpHaGroupNone')} list={names.length ? list : undefined}
                                    onChange={e => set('ha_group', e.target.value)} {...crBpMark(v, 'ha_group')} />
                            </CrBpField>
                        </div>
                    )}
                </>
            );
        }

        // the editor's Locked at deploy: what the deploy dialog shows of the blueprint but does not let change
        function CrBpLockFields({ form, setForm, win }) {
            const { t } = useTranslation();
            const on = (k) => (form.locked || []).includes(k);
            const flip = (k, x) => setForm(f => ({ ...f, locked: x ? [...(f.locked || []).filter(l => l !== k), k] : (f.locked || []).filter(l => l !== k) }));
            return (
                <>
                    <p className="cr-bp-fine">{t('crBpLocksHint')}</p>
                    <div className="cr-bp-locks" role="group" aria-label={t('crBpGroupLocks')}>
                        {CR_BP_LOCKS.filter(([k]) => !(win && CR_BP_WIN_UNREAD.includes(k))).map(([k, word]) => (
                            <CrBpToggle key={k} checked={on(k)} onChange={x => flip(k, x)} label={t(word)} data-cr-bp-lock={k} />
                        ))}
                    </div>
                </>
            );
        }

        // What an editor holds (this one and the one of blueprints.js): the form, the library images,
        // the checks and the save. bp: the blueprint to edit, null for a new one (templateId: the
        // library image a new one starts from)
        function crBpUseEditor({ bp, templateId, authFetch, t, onSaved }) {
            const [form, setForm] = useState(() => crBpForm(bp, templateId));
            const [cat, setCat] = useState({ state: 'idle', rows: [], why: '' });
            const [tried, setTried] = useState(false);
            const [busy, setBusy] = useState(false);
            const [server, setServer] = useState(null);
            const [failed, setFailed] = useState(0);
            const tplSrc = form.source_kind === 'template';
            const win = tplSrc && form.os === 'windows';
            // the library images, once and only when the source is the library
            useEffect(() => {
                if (tplSrc || cat.state !== 'idle') return;
                setCat({ state: 'loading', rows: [], why: '' });
                crDriftRead(authFetch, `${API_URL}/templates/catalog`).then(read => {
                    if (read.state === 'ok') setCat({ state: 'ok', rows: Array.isArray(read.body.templates) ? read.body.templates : [], why: '' });
                    else setCat({ state: 'error', rows: [], why: crDriftReadText(read, t) });
                });
            }, [tplSrc]);
            const set = (k, v) => { setForm(f => ({ ...f, [k]: v })); if (server && server.field === k) setServer(null); };
            const setNic = (i, k, v) => setForm(f => ({ ...f, nics: f.nics.map((n, j) => (j === i ? { ...n, [k]: v } : n)) }));
            const errs = crBpCheck(form, t);
            const shown = tried ? errs : {};
            const err = (k) => shown[k] || (server && server.field === k ? server.msg : '');
            const odd = crBpOddKeys(form.sshkeys);
            const picked = tplSrc ? null : cat.rows.find(r => r.id === form.template_id);
            const save = async () => {
                setTried(true);
                setServer(null);
                if (Object.keys(errs).length) { setFailed(n => n + 1); return; }
                setBusy(true);
                const res = await crBpSend(authFetch, bp ? `${API_URL}/blueprints/${encodeURIComponent(bp.id)}` : `${API_URL}/blueprints`,
                                           bp ? 'PUT' : 'POST', crBpBody(form));
                setBusy(false);
                if (res.ok && res.body && res.body.blueprint) { onSaved(res.body.blueprint, !bp); return; }
                const field = res.body && typeof res.body.field === 'string' ? res.body.field : '';
                setServer({ field, msg: crBpSendText(res, t) });
                setFailed(n => n + 1);
            };
            // a refusal of the server stands at its field while the form shows that field, else on top
            const fields = ['name', 'description', 'tags', 'cores', 'memory', 'disk_gb', 'cpu', 'nics', 'ip_mode', 'nameserver',
                            tplSrc ? 'os' : 'template_id', ...(win ? [] : ['ciuser', 'sshkeys', 'searchdomain']),
                            ...(form.ha_enabled ? ['ha_max_restart', 'ha_max_relocate', 'ha_group'] : [])];
            const general = server && (!server.field || !fields.includes(server.field));
            const diskHolder = tplSrc ? t('crBpDiskKeepTpl')
                : picked && Number(picked.disk_gb) > 0 ? crFill(t('crBpDiskPhImage'), { gb: picked.disk_gb }) : t('crBpDiskKeep');
            return { form, setForm, set, setNic, cat, busy, server, failed, tplSrc, win, err, odd, picked, save, general, diskHolder };
        }

        // what the setting groups draw in the editor
        const crBpEditorView = (ed, bridges) => ({ form: ed.form, set: ed.set, setNic: ed.setNic, setForm: ed.setForm, err: ed.err, pre: 'bp',
                                                   mark: 'input', lock: () => false, deploy: false, tplSrc: ed.tplSrc, win: ed.win, picked: ed.picked,
                                                   diskHolder: ed.diskHolder, odd: ed.odd, bridges });

        // The create and edit dialog. bridges: names the bridge fields suggest (the network of one
        // node of this cluster, read when it opens)
        function CrBpEditor({ bp, templateId, authFetch, bridges, onCancel, onSaved }) {
            const { t } = useTranslation();
            const ed = crBpUseEditor({ bp, templateId, authFetch, t, onSaved });
            const { form, setForm, set, cat, busy, server, failed, tplSrc, win, err, picked, save, general } = ed;
            const v = crBpEditorView(ed, bridges);
            const box = useRef(null);
            // a save that did not go through: the first error it left, at the top or at a field, into view
            useEffect(() => {
                if (!failed || !box.current) return;
                const first = box.current.querySelector('[data-cr-upd-note="bp-save"], [data-cr-nc-hint="error"]');
                if (first && first.scrollIntoView) first.scrollIntoView({ block: 'nearest' });
            }, [failed]);
            return (
                <CrUpdDialog id="bp-editor" wide sticky busy={busy} onCancel={onCancel}
                    title={bp ? crFill(t('crBpEditorEdit'), { name: bp.name }) : t('crBpEditorNew')}
                    footer={(
                        <>
                            <CrButton onClick={onCancel} disabled={busy} data-cr-bp-editor-cancel="">{t('cancel')}</CrButton>
                            <CrButton variant="primary" onClick={save} disabled={busy} data-cr-bp-editor-save="">{busy ? t('crNcSaving') : t('save')}</CrButton>
                        </>
                    )}>
                    <div className="cr-bp-editor" ref={box} data-cr-bp-editor={bp ? bp.id : 'new'} data-cr-bp-src={form.source_kind} data-cr-bp-os={tplSrc ? form.os : 'linux'}>
                        {general && <CrUpdNote tone="error" id="bp-save">{server.msg}</CrUpdNote>}
                        <div className="cr-bp-source">
                            <span className="cr-nc-label" id="cr-bp-source-label">{t('crBpFSource')}</span>
                            <div className="cr-seg" role="group" aria-labelledby="cr-bp-source-label">
                                {CR_BP_SOURCES.map(s => (
                                    <button key={s} type="button" className={form.source_kind === s ? 'active' : ''} aria-pressed={form.source_kind === s}
                                        onClick={() => set('source_kind', s)} data-cr-bp-source={s}>{t(CR_BP_SOURCE_WORD[s])}</button>
                                ))}
                            </div>
                            <p className="cr-bp-fine">{t(tplSrc ? 'crBpSrcTemplateHint' : 'crBpSrcLibraryHint')}</p>
                        </div>
                        <div className="cr-nc-form cr-bp-grid-top">
                            <CrBpField id="name" label={t('crBpFName')} error={err('name')}>
                                <input id="cr-nc-bp-name" className="cr-input" value={form.name} maxLength={64} onChange={e => set('name', e.target.value)} data-cr-bp-input="name" />
                            </CrBpField>
                            {tplSrc ? (
                                <CrBpField id="os" label={t('crBpFOs')} error={err('os')} hint={t('crBpFOsHint')}>
                                    <select id="cr-nc-bp-os" className="cr-select" value={form.os} onChange={e => set('os', e.target.value)} data-cr-bp-input="os">
                                        {CR_BP_OS.map(o => <option key={o} value={o}>{t(CR_BP_OS_WORD[o])}</option>)}
                                    </select>
                                </CrBpField>
                            ) : (
                                <CrBpField id="template_id" label={t('crBpFImage')} error={err('template_id')}
                                    hint={cat.state === 'error' ? crFill(t('crBpCatalogFailed'), { reason: cat.why }) : t('crBpFImageHint')}>
                                    <select id="cr-nc-bp-template_id" className="cr-select" value={form.template_id} onChange={e => set('template_id', e.target.value)}
                                        disabled={cat.state === 'loading' || cat.state === 'idle'} data-cr-bp-input="template_id">
                                        <option value="">{cat.state === 'ok' || cat.state === 'error' ? t('crBpFImagePick') : t('crNcReading')}</option>
                                        {form.template_id && !picked && cat.state !== 'loading' && (
                                            <option value={form.template_id}>{(bp && bp.template_name) || form.template_id}</option>
                                        )}
                                        {cat.rows.map(r => <option key={r.id} value={r.id}>{r.name}{r.custom ? ` (${t('crBpCustom')})` : ''}</option>)}
                                    </select>
                                </CrBpField>
                            )}
                            <CrBpField id="tags" label={t('crBpFTags')} error={err('tags')} hint={t('crBpFTagsHint')}>
                                <input id="cr-nc-bp-tags" className="cr-input" value={form.tags} spellCheck={false} onChange={e => set('tags', e.target.value)} data-cr-bp-input="tags" />
                            </CrBpField>
                            <CrBpField id="description" label={t('crBpFDesc')} wide error={err('description')}>
                                <input id="cr-nc-bp-description" className="cr-input" value={form.description} maxLength={500} onChange={e => set('description', e.target.value)} data-cr-bp-input="description" />
                            </CrBpField>
                        </div>

                        <CrNcGroup id="bp-hw" title={t('crBpGroupHw')}>
                            <CrBpHwFields v={v} />
                        </CrNcGroup>

                        <CrNcGroup id="bp-net" title={t('crBpGroupNet')}>
                            <CrBpNetFields v={v} />
                        </CrNcGroup>

                        <CrNcGroup id="bp-ci" title={t('crBpGroupCi')}>
                            <CrBpCiFields v={v} />
                        </CrNcGroup>

                        <CrNcGroup id="bp-ha" title={t('crBpGroupHa')}>
                            <CrBpHaFields v={v} ha={null} />
                        </CrNcGroup>

                        <CrNcGroup id="bp-opts" title={t('crBpGroupDeploy')}>
                            <div className="cr-bp-opts">
                                <CrBpToggle checked={form.start} onChange={x => set('start', x)} label={t('crBpFStart')} data-cr-bp-input="start" />
                                {!win && <CrBpToggle checked={form.ciupgrade} onChange={x => set('ciupgrade', x)} label={t('crBpFUpgrade')} data-cr-bp-input="ciupgrade" />}
                            </div>
                        </CrNcGroup>

                        <CrNcGroup id="bp-locks" title={t('crBpGroupLocks')}>
                            <CrBpLockFields form={form} setForm={setForm} win={win} />
                        </CrNcGroup>
                    </div>
                </CrUpdDialog>
            );
        }

        // what the server says of a template of the blueprint's image on the picked node
        function CrBpTemplateHint({ tpl }) {
            const { t } = useTranslation();
            if (!tpl || tpl.state === 'idle') return null;
            if (tpl.state === 'loading') return <p className="cr-bp-fine" data-cr-bp-tpl="loading">{t('crBpTplReading')}</p>;
            if (tpl.state === 'error') return <CrUpdNote tone="warning" id="bp-tpl">{crFill(t('crBpTplFailed'), { reason: tpl.why })}</CrUpdNote>;
            const x = tpl.body && tpl.body.template;
            if (x && !tpl.body.build_needed) {
                return (
                    <CrUpdNote tone="info" id="bp-tpl">
                        <span data-cr-bp-tpl="existing" data-cr-bp-tpl-vmid={x.vmid}>
                            {crFill(t(x.shared ? 'crBpTplShared' : 'crBpTplUses'), { vmid: x.vmid, node: x.node, storage: x.storage || '' })}
                        </span>
                    </CrUpdNote>
                );
            }
            return <CrUpdNote tone="info" id="bp-tpl"><span data-cr-bp-tpl="build">{t('crBpTplBuild')}</span></CrUpdNote>;
        }

        // The progress of a deploy that runs, while its dialog is open
        function CrBpProgress({ dep, onRow }) {
            const { t } = useTranslation();
            const { row, fail, status, at, steps, pct, log } = crBpUseProgress(dep, onRow, t);
            return (
                <div className="cr-bp-progress" data-cr-bp-progress={dep.id} data-cr-bp-status={status}>
                    <div className="cr-bp-progline">
                        <CrBpState state={status} />
                        <span className="cr-mono">{crFill(t('crBpGuestLine'), { name: dep.name, vmid: dep.vmid })}</span>
                    </div>
                    <div className="cr-bp-bar" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct} aria-label={t('crBpProgress')}>
                        <span className={`cr-bp-bar-fill cr-bp-bar-${status}`} style={{ width: `${pct}%` }} />
                    </div>
                    <ol className="cr-bp-steps" aria-label={t('crBpProgress')}>
                        {steps.map(s => {
                            const i = CR_BP_STEPS.indexOf(s);
                            const st = status === 'completed' || i < at ? 'done' : i === at ? (status === 'failed' ? 'failed' : 'current') : 'pending';
                            return <li key={s} className="cr-bp-step" data-cr-bp-step={s} data-state={st}>{t(CR_BP_STEP_WORD[s])}</li>;
                        })}
                    </ol>
                    {dep.build_needed && <p className="cr-bp-fine">{t('crBpProgBuild')}</p>}
                    {dep.warnings && dep.warnings.length > 0 && (
                        <CrUpdNote tone="warning" id="bp-warnings">
                            <span>{t('crBpWarnTitle')}</span>
                            <ul className="cr-bp-warns" data-cr-bp-warnings="">{dep.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
                        </CrUpdNote>
                    )}
                    {dep.quota_warning && <CrUpdNote tone="warning" id="bp-quota">{crFill(t('crBpQuotaWarn'), { msg: String(dep.quota_warning) })}</CrUpdNote>}
                    {fail && <CrUpdNote tone="warning" id="bp-prog-read">{crFill(t('crBpProgReadFailed'), { reason: fail })}</CrUpdNote>}
                    {row && row.status === 'failed' && <CrUpdNote tone="error" id="bp-failed"><span data-cr-bp-error="">{row.error || t('crBpStFailed')}</span></CrUpdNote>}
                    {log.length > 0 && (
                        <details className="cr-bp-logbox" open={status === 'failed'}>
                            <summary>{t('crBpLog')}</summary>
                            <pre className="cr-bp-log" data-cr-bp-log="">{log.join('\n')}</pre>
                        </details>
                    )}
                    {crBpLive(status) && <p className="cr-bp-fine">{t('crBpProgClosedNote')}</p>}
                </div>
            );
        }

        // A deploy that runs, for the progress views (this one and the one of blueprints.js): its row
        // read every CR_BP_POLL while it is queued or running and the view is open; the server goes
        // on with it when the dialog is closed
        function crBpUseProgress(dep, onRow, t) {
            const [row, setRow] = useState(null);
            const [fail, setFail] = useState('');
            const onRowRef = useRef(onRow);
            onRowRef.current = onRow;
            useEffect(() => {
                let gone = false;
                let timer = null;
                const tick = async () => {
                    const read = await crBpReadRow(dep.authFetch, `${API_URL}/blueprints/deployments/${encodeURIComponent(dep.id)}`);
                    if (gone) return;
                    if (read.state === 'ok') {
                        setRow(read.body);
                        setFail('');
                        onRowRef.current(read.body);
                        if (!crBpLive(read.body.status)) return;
                    } else {
                        setFail(crDriftReadText(read, t));
                    }
                    timer = setTimeout(tick, CR_BP_POLL);
                };
                tick();
                return () => { gone = true; if (timer) clearTimeout(timer); };
            }, [dep.id]);
            const status = row ? row.status : 'queued';
            const step = row && CR_BP_STEPS.includes(row.step) ? row.step : (row && row.status === 'completed' ? 'done' : 'template');
            const at = CR_BP_STEPS.indexOf(step);
            // a step the deploy takes: a template build, the pool and the accounts, HA, the start where asked; HA starts
            // a VM itself
            const steps = CR_BP_STEPS.filter(s => (s !== 'template' || dep.build_needed || step === 'template')
                && (s !== 'access' || dep.access || dep.pool || step === 'access') && (s !== 'ha' || dep.ha || step === 'ha')
                && (s !== 'start' || (dep.start && !dep.ha) || step === 'start'));
            const pct = row && Number.isFinite(Number(row.progress)) ? Math.max(0, Math.min(100, Number(row.progress))) : 0;
            const log = row && typeof row.log === 'string' ? row.log.split('\n').filter(Boolean).slice(-30) : [];
            return { row, fail, status, step, at, steps, pct, log };
        }

        // What a deploy dialog holds (this one, the one of blueprints.js and the create wizard's): where to, the
        // reads a picked cluster and node want, the settings the deploy changes of the blueprint (ov), HA and who
        // gets the VM, the checks, the deploy and then the deploy it started. initial: {node, vmid, name} the
        // wizard had before the blueprint was picked
        function crBpUseDeploy({ bp, clusters, clusterId, authFetch, t, onStarted, initial }) {
            const { user, isAdmin, haReadOnly } = useAuth();
            // LW Dec 2026 - what the server asks of a start, HA, a pool and a grant, as the create wizard reads it;
            // a read-only standby lets none of them through (#625)
            const holds = (p) => (!haReadOnly || haReadPermission(p)) && (!!isAdmin || (Array.isArray(user && user.permissions) && user.permissions.includes(p)));
            const canStart = holds('vm.start');
            const canHa = holds('ha.config');
            const canPool = holds('pool.assign');
            const canGrant = holds('admin.users');
            const tplSrc = crBpIsTpl(bp);
            const win = crBpIsWin(bp);
            const nics = Array.isArray(bp.nics) ? bp.nics.filter(Boolean) : [];
            const targets = (clusters || []).filter(c => c && (c.cluster_type ? c.cluster_type === 'proxmox' : true));
            const first = targets.find(c => c.id === clusterId) || targets[0] || null;
            const init = initial || {};
            // what the accounts get by default: the first level the account may hand out itself (the server refuses
            // one beyond its own rights), none when it may hand out none of them, so the deploy asks for a pick
            const grantable = (l) => crBpHoldsAll({ holds }, crBpAccList(l));
            const [form, setForm] = useState({ cluster_id: first ? first.id : '', node: '', storage: '', name: init.name || crBpVmName(bp.name),
                                               vmid: init.vmid || '', ip: '', gw: '', password: '', start: bp.start !== false && canStart,
                                               template_vmid: '', pool: '', users: [],
                                               level: ['operate', 'view', 'full'].find(grantable) || '' });
            const [vmidTyped, setVmidTyped] = useState(!!init.vmid);
            // the blueprint's settings as the editor has them, and what this deploy makes of them
            const base = useMemo(() => crBpForm(bp), [bp]);
            const [ov, setOv] = useState(base);
            const [ovTried, setOvTried] = useState(false);
            const locked = new Set(Array.isArray(bp.locked) ? bp.locked : []);
            const lock = (k) => locked.has(k);
            // what the HA and the access groups read when they are first shown, per cluster
            const [want, setWant] = useState({ ha: false, access: false });
            const [haRead, setHaRead] = useState({ state: 'idle', mode: 'none', names: [] });
            const [pools, setPools] = useState({ state: 'idle', rows: [] });
            const [users, setUsers] = useState({ state: 'idle', rows: [] });
            const [nodes, setNodes] = useState({ state: 'idle', rows: [], why: '' });
            const [stores, setStores] = useState({ state: 'idle', rows: [], why: '' });
            const [tpl, setTpl] = useState({ state: 'idle' });
            // the bridges of the picked node and the SDN VNets of the cluster, for the bridge check
            const [net, setNet] = useState({ state: 'idle', bridges: [] });
            const [vnets, setVnets] = useState({ state: 'idle', rows: [] });
            const [tried, setTried] = useState(false);
            const [busy, setBusy] = useState(false);
            const [server, setServer] = useState(null);
            const [dep, setDep] = useState(null);
            const [row, setRow] = useState(null);
            const seq = useRef({ c: 0, n: 0 });
            const set = (k, v) => { setForm(f => ({ ...f, [k]: v })); setServer(s => (s && s.field === k ? null : s)); };
            const setO = (k, v) => { setOv(f => ({ ...f, [k]: v })); setServer(s => (s && s.field === k ? null : s)); };
            const setONic = (i, k, v) => setOv(f => ({ ...f, nics: f.nics.map((n, j) => (j === i ? { ...n, [k]: v } : n)) }));

            // a cluster picked: its online nodes, its SDN VNets and the next free VMID (the tenant's
            // range, the create dialog's read)
            useEffect(() => {
                const cid = form.cluster_id;
                setNodes({ state: cid ? 'loading' : 'idle', rows: [], why: '' });
                setStores({ state: 'idle', rows: [], why: '' });
                setTpl({ state: 'idle' });
                setNet({ state: 'idle', bridges: [] });
                setVnets({ state: cid && nics.length ? 'loading' : 'idle', rows: [] });
                setHaRead({ state: 'idle', mode: 'none', names: [] });
                setPools({ state: 'idle', rows: [] });
                setForm(f => ({ ...f, node: '', storage: '', template_vmid: '', pool: '' }));
                if (!cid) return;
                const my = ++seq.current.c;
                const base = `${API_URL}/clusters/${encodeURIComponent(cid)}`;
                crDriftRead(authFetch, `${base}/nodes`).then(read => {
                    if (my !== seq.current.c) return;
                    if (read.state !== 'ok') { setNodes({ state: 'error', rows: [], why: crDriftReadText(read, t) }); return; }
                    const rows = crBpList(read.body).filter(n => n && (n.node || n.name) && (!n.status || n.status === 'online')).map(n => n.node || n.name).sort(crCompare);
                    setNodes({ state: 'ok', rows, why: '' });
                    if (rows.length) setForm(f => ({ ...f, node: rows.includes(init.node) && cid === (first && first.id) ? init.node : rows[0] }));
                });
                if (!vmidTyped) {
                    crDriftRead(authFetch, `${base}/nextid`).then(read => {
                        if (my !== seq.current.c || read.state !== 'ok') return;
                        const v = Number(read.body.vmid);
                        if (Number.isInteger(v)) setForm(f => ({ ...f, vmid: String(v) }));
                    });
                }
                if (nics.length) {
                    crDriftRead(authFetch, `${base}/datacenter/sdn/vnets`).then(read => {
                        if (my !== seq.current.c) return;
                        setVnets(read.state === 'ok' ? { state: 'ok', rows: crBpList(read.body).map(v => v && v.vnet).filter(Boolean) } : { state: 'error', rows: [] });
                    });
                }
            }, [form.cluster_id]);

            // a node picked: its storages for disk images, its bridges, and the template a deploy
            // there would clone (or, for a template source, the templates it can clone)
            useEffect(() => {
                const { cluster_id: cid, node } = form;
                setStores({ state: node ? 'loading' : 'idle', rows: [], why: '' });
                setTpl({ state: node ? 'loading' : 'idle' });
                setNet({ state: node && nics.length ? 'loading' : 'idle', bridges: [] });
                if (!cid || !node) return;
                const my = ++seq.current.n;
                const base = `${API_URL}/clusters/${encodeURIComponent(cid)}`;
                const at = `${base}/nodes/${encodeURIComponent(node)}`;
                crDriftRead(authFetch, `${at}/storage`).then(read => {
                    if (my !== seq.current.n) return;
                    if (read.state !== 'ok') { setStores({ state: 'error', rows: [], why: crDriftReadText(read, t) }); return; }
                    const usable = crBpList(read.body).filter(s => s && s.enabled !== 0 && s.active !== 0
                        && String(s.content || '').split(',').includes('images'));
                    const names = (list) => [...new Set(list.map(s => s.storage || s.name).filter(Boolean))];
                    const rows = names(usable);
                    setStores({ state: 'ok', rows, shared: names(usable.filter(s => Number(s.shared) === 1 || s.shared === true)), why: '' });
                    setForm(f => ({ ...f, storage: rows.includes(f.storage) ? f.storage : (rows[0] || '') }));
                });
                crDriftRead(authFetch, `${base}/blueprints/${encodeURIComponent(bp.id)}/template?node=${encodeURIComponent(node)}`).then(read => {
                    if (my !== seq.current.n) return;
                    if (read.state !== 'ok') { setTpl({ state: 'error', why: crDriftReadText(read, t) }); return; }
                    setTpl({ state: 'ok', body: read.body });
                    if (!tplSrc) return;
                    // the picked template while a deploy here can clone it, else the one this cluster remembers
                    const list = Array.isArray(read.body.templates) ? read.body.templates : [];
                    const can = (v) => v != null && list.some(x => x && String(x.vmid) === String(v) && !crBpTplWhy(x, t));
                    setForm(f => ({ ...f, template_vmid: f.template_vmid !== '' && can(f.template_vmid) ? f.template_vmid
                        : can(read.body.mapped) ? String(read.body.mapped) : '' }));
                });
                if (nics.length) {
                    crDriftRead(authFetch, `${at}/network`).then(read => {
                        if (my !== seq.current.n) return;
                        setNet(read.state === 'ok' ? { state: 'ok', bridges: crBpBridges(read.body) } : { state: 'error', bridges: [] });
                    });
                }
            }, [form.cluster_id, form.node]);

            // the HA groups of the cluster once HA is shown there (PVE 9 keeps placement in rules: no group then)
            useEffect(() => {
                const cid = form.cluster_id;
                if (!cid || !want.ha || !canHa || haRead.state !== 'idle') return;
                setHaRead({ state: 'loading', mode: 'none', names: [] });
                const my = seq.current.c;
                crDriftRead(authFetch, `${API_URL}/clusters/${encodeURIComponent(cid)}/proxmox-ha/groups`).then(read => {
                    if (my !== seq.current.c) return;
                    if (read.state !== 'ok') { setHaRead({ state: 'error', mode: 'none', names: [] }); return; }
                    const rows = crBpList(read.body).filter(Boolean);
                    if (rows.some(g => g._pve_rule_id)) { setHaRead({ state: 'ok', mode: 'rules', names: [] }); return; }
                    const names = rows.map(g => g.group).filter(Boolean).sort(crCompare);
                    setHaRead({ state: 'ok', mode: names.length ? 'groups' : 'none', names });
                });
            }, [form.cluster_id, want.ha, haRead.state]);
            // the pools of the cluster and the accounts, once the access group is shown
            useEffect(() => {
                const cid = form.cluster_id;
                if (!cid || !want.access) return;
                if (canPool && pools.state === 'idle') {
                    setPools({ state: 'loading', rows: [] });
                    const my = seq.current.c;
                    crDriftRead(authFetch, `${API_URL}/clusters/${encodeURIComponent(cid)}/pools?members=0`).then(read => {
                        if (my !== seq.current.c) return;
                        setPools(read.state === 'ok' ? { state: 'ok', rows: crBpList(read.body).map(p => p && p.poolid).filter(Boolean).sort(crCompare) }
                            : { state: 'error', rows: [] });
                    });
                }
                if (canGrant && users.state === 'idle') {
                    setUsers({ state: 'loading', rows: [] });
                    crDriftRead(authFetch, `${API_URL}/users`).then(read => {
                        setUsers(read.state === 'ok' ? { state: 'ok', rows: crBpList(read.body).filter(u => u && u.username && u.enabled !== false)
                            .sort((a, b) => crCompare(a.username, b.username)) } : { state: 'error', rows: [] });
                    });
                }
            }, [form.cluster_id, want.access, pools.state]);

            const tplRows = tplSrc && tpl.state === 'ok' && Array.isArray(tpl.body.templates) ? tpl.body.templates.filter(x => x && x.vmid != null) : [];
            const mapped = tplSrc && tpl.state === 'ok' && tpl.body.mapped != null ? String(tpl.body.mapped) : '';
            // PVE clones a template of another node into shared storage only
            const picked = tplSrc ? tplRows.find(x => String(x.vmid) === String(form.template_vmid)) : null;
            const away = picked && picked.node && picked.node !== form.node ? picked.node : '';
            const storeRows = away ? stores.rows.filter(s => (stores.shared || []).includes(s)) : stores.rows;
            useEffect(() => {
                if (stores.state !== 'ok' || storeRows.includes(form.storage)) return;
                setForm(f => ({ ...f, storage: storeRows[0] || '' }));
            }, [away, stores]);
            // the settings as this deploy sends them, and the body keys it changes of the blueprint
            const ovBody = crBpBody(ov);
            const baseBody = useMemo(() => crBpBody(base), [base]);
            const changed = Object.keys(CR_BP_DEP_KEYS).filter(k => !(win && CR_BP_WIN_UNREAD.includes(k))
                && JSON.stringify(ovBody[k]) !== JSON.stringify(baseBody[k]));
            const ipMode = ovBody.ip_mode;
            const ha = !!ovBody.ha_enabled;
            // the bridges of the deploy the node does not have and the cluster has no VNet of
            const depNics = ovBody.nics;
            const missing = net.state === 'ok' && vnets.state !== 'loading'
                ? [...new Set(depNics.map(n => n.bridge).filter(b => b && !net.bridges.includes(b) && !vnets.rows.includes(b)))] : [];
            // the settings' own checks (the blueprint's name and image are not this deploy's)
            const ovErrs = crBpCheck(ov, t);
            delete ovErrs.name;
            delete ovErrs.template_id;
            const ovErr = (k) => ((ovTried || changed.length) && ovErrs[k]) || (server && server.field === k ? server.msg : '');

            const errs = {};
            if (!form.cluster_id) errs.cluster_id = t('crBpErrPick');
            if (!form.node) errs.node = t('crBpErrPick');
            if (!form.storage) errs.storage = t('crBpErrPick');
            if (tplSrc && !form.template_vmid) errs.template_vmid = t('crBpErrTemplate');
            if (!CR_BP_VMNAME_RE.test(form.name.trim())) errs.name = t('crBpErrVmName');
            if (!crBpBlank(form.vmid) && !crBpIn(crBpInt(form.vmid), CR_BP_LIMITS.vmid)) errs.vmid = t('crBpErrVmid');
            if (ipMode === 'static') {
                if (!crBpIsCidr(form.ip)) errs.ip = t('crBpErrIp');
                if (!crBpBlank(form.gw) && !crBpIsIp(form.gw)) errs.gw = t('crBpErrGw');
            }
            if (win && !form.password) errs.password = t('crBpErrPassword');
            if (form.users.length && (!CR_BP_ACCESS_WORD[form.level] || !grantable(form.level))) errs.access = t('crBpErrPick');
            const err = (k) => (tried && errs[k]) || (server && server.field === k ? server.msg : '');
            const longName = win && !errs.name && form.name.trim().length > CR_BP_WIN_NAME;
            // the body the deploy sends: where to, what it changes of the blueprint, who gets the VM
            const body = () => {
                const b = { cluster_id: form.cluster_id, node: form.node, storage: form.storage, name: form.name.trim(), start: !!form.start && canStart };
                if (!crBpBlank(form.vmid)) b.vmid = crBpInt(form.vmid);
                if (tplSrc) b.template_vmid = crBpInt(form.template_vmid);
                if (ipMode === 'static') b.ipconfig0 = crBpIpconfig(form.ip, form.gw);
                if (form.password) b.cipassword = form.password;
                changed.forEach(k => { b[k] = ovBody[k]; });
                if (form.pool) b.pool = form.pool;
                if (form.users.length) {
                    b.access = CR_BP_ACCESS[form.level] ? { users: form.users.slice(), permissions: CR_BP_ACCESS[form.level].slice(), inherit_role: false }
                        : { users: form.users.slice(), inherit_role: true };
                }
                return b;
            };

            const go = async () => {
                setTried(true);
                setOvTried(true);
                setServer(null);
                if (Object.keys(errs).length || Object.keys(ovErrs).length) return;
                const sent = body();
                setBusy(true);
                const res = await crBpSend(authFetch, `${API_URL}/blueprints/${encodeURIComponent(bp.id)}/deploy`, 'POST', sent);
                setBusy(false);
                if (res.ok && res.body && res.body.deployment_id) {
                    const warnings = Array.isArray(res.body.warnings) ? res.body.warnings.filter(w => typeof w === 'string' && w) : [];
                    const started = { id: res.body.deployment_id, vmid: res.body.vmid, name: res.body.name || sent.name, cid: form.cluster_id,
                                      node: form.node, build_needed: !!res.body.build_needed, quota_warning: res.body.quota_warning || '', warnings, authFetch,
                                      ha: !!res.body.ha, access: !!res.body.access, pool: res.body.pool || '', start: !!sent.start };
                    setDep(started);
                    setForm(f => ({ ...f, password: '' }));
                    onStarted(started);
                    return;
                }
                const field = res.body && typeof res.body.field === 'string' ? CR_BP_DEP_FIELDS[res.body.field] || '' : '';
                setServer({ field, msg: crBpSendText(res, t) });
            };

            const cl = targets.find(c => c.id === form.cluster_id);
            const done = row && row.status === 'completed';
            // the guest a finished deploy made, as the guest views of the task center take it
            const guest = () => (dep ? { vmid: Number(dep.vmid), node: (row && row.node) || dep.node, type: 'qemu', name: dep.name,
                                         status: dep.start ? 'running' : 'stopped' } : null);
            const tplHint = () => {
                if (tpl.state === 'loading') return t('crNcReading');
                if (tpl.state === 'error') return crFill(t('crBpTplListFailed'), { reason: tpl.why });
                if (tpl.state !== 'ok') return '';
                if (!tplRows.length) return crFill(t('crBpTplNone'), { os: t(CR_BP_OS_WORD[win ? 'windows' : 'linux']) });
                if (form.template_vmid && form.template_vmid === mapped) return t('crBpTplMapped');
                return bp.can_edit ? t('crBpTplRemember') : '';
            };
            // the keys go into the VM as the one who saved the blueprint left them, whoever deploys it; keys this
            // deploy typed are its own
            const keyNames = win || changed.includes('sshkeys') ? [] : crBpKeyNames(bp.sshkeys);
            const access = keyNames.length ? crFill(t(ovBody.ciuser ? 'crBpAccess' : 'crBpAccessNoUser'),
                { keys: keyNames.join(', '), user: ovBody.ciuser || '', by: bp.created_by || '-' }) : '';
            const general = server && !server.field;
            // a refusal of a setting, the pool or the accounts: the dialogs say it on top as well, its field may be
            // folded away or out of view
            const folded = !!server && !!server.field && (!!CR_BP_DEP_KEYS[server.field] || ['pool', 'access'].includes(server.field));
            // what the setting groups draw for this deploy
            const view = { form: ov, set: setO, setNic: setONic, setForm: setOv, err: ovErr, pre: 'bpov', mark: 'ov', lock, deploy: true,
                           tplSrc, win, picked: null, odd: crBpOddKeys(ov.sshkeys), bridges: net.bridges,
                           diskHolder: t(tplSrc ? 'crBpDiskKeepTpl' : 'crBpDiskKeep') };
            // the blueprint as this deploy makes it, for the summary lines
            const eff = { ...bp, ...ovBody, nics: depNics };
            return { tplSrc, win, nics, targets, form, set, setVmidTyped, nodes, stores, tpl, net, vnets, tried, busy, server, dep, row, setRow,
                     tplRows, mapped, away, storeRows, missing, errs, err, longName, go, tplHint, access, cl, done, guest, general,
                     view, ov, changed, ovErrs, ovTried, ipMode, ha, eff, want, setWant, haRead, pools, users, body,
                     holds, canStart, canHa, canPool, canGrant, folded, touch: () => { setTried(true); setOvTried(true); } };
        }

        // LW Dec 2026 - the tags this one VM gets
        function CrBpTagsField({ v }) {
            const { t } = useTranslation();
            return (
                <CrBpField pre={v.pre} id="tags" label={t('crBpFTags')} error={v.err('tags')} hint={crBpLockHint(v, 'tags', t('crBpFTagsHint'), t)}>
                    <input id={`cr-nc-${v.pre}-tags`} className="cr-input" value={v.form.tags} spellCheck={false} disabled={v.lock('tags')}
                        onChange={e => v.set('tags', e.target.value)} {...crBpMark(v, 'tags')} />
                </CrBpField>
            );
        }

        // whether the account holds every permission of a list (what a VM ACL row may hand out, see the server)
        const crBpHoldsAll = (d, list) => list.every(p => d.holds(p));
        const crBpAccList = (level) => CR_BP_ACCESS[level] || CR_BP_ACL_FULL;

        // who gets the new VM: a resource pool (its grants, groups of LDAP and OIDC among them, reach the VM) and
        // accounts with a VM ACL row. d: what crBpUseDeploy holds
        function CrBpAccessFields({ d }) {
            const { t } = useTranslation();
            const { form, set } = d;
            const [find, setFind] = useState('');
            if (!d.canPool && !d.canGrant) return <p className="cr-bp-fine" data-cr-bp-acc-noperm="">{t('crBpAccNoPerm')}</p>;
            const flip = (u, x) => set('users', x ? [...form.users.filter(n => n !== u), u] : form.users.filter(n => n !== u));
            const q = find.trim().toLowerCase();
            const rows = d.users.rows.filter(u => !q || u.username.toLowerCase().includes(q) || String(u.display_name || '').toLowerCase().includes(q));
            const poolHint = d.pools.state === 'error' ? t('crBpPoolsFailed') : d.pools.state === 'loading' ? t('crNcReading') : t('crBpFPoolHint');
            // the server takes CR_BP_ACC_MAX accounts per deploy: then only a ticked one can be changed
            const full = form.users.length >= CR_BP_ACC_MAX;
            return (
                <div className="cr-bp-acc" data-cr-bp-acc="">
                    {d.canPool && (
                        <div className="cr-nc-form">
                            <CrBpField id="pool" label={t('crBpFPool')} error={d.err('pool')} hint={poolHint} tone={d.pools.state === 'error' ? 'warning' : undefined}>
                                <select id="cr-nc-bp-pool" className="cr-select" value={form.pool} onChange={e => set('pool', e.target.value)}
                                    disabled={d.pools.state === 'loading'} data-cr-bp-dep="pool">
                                    <option value="">{t('crBpPoolNone')}</option>
                                    {d.pools.rows.map(p => <option key={p} value={p}>{p}</option>)}
                                </select>
                            </CrBpField>
                        </div>
                    )}
                    {d.canGrant && (
                        <div className="cr-bp-acc-users">
                            <span className="cr-nc-label" id="cr-bp-acc-users">{t('crBpFAccUsers')}</span>
                            <p className="cr-bp-fine">{t('crBpFAccUsersHint')}</p>
                            {d.users.state === 'loading' && <p className="cr-bp-fine" data-cr-bp-acc-users="loading">{t('crNcReading')}</p>}
                            {d.users.state === 'error' && <CrUpdNote tone="warning" id="bp-acc-users">{t('crBpAccUsersFailed')}</CrUpdNote>}
                            {d.users.state === 'ok' && (
                                <>
                                    {d.users.rows.length > 6 && (
                                        <input className="cr-input" value={find} onChange={e => setFind(e.target.value)} placeholder={t('crBpAccFind')}
                                            aria-label={t('crBpAccFind')} data-cr-bp-acc-find="" />
                                    )}
                                    <div className="cr-bp-acc-list" role="group" aria-labelledby="cr-bp-acc-users">
                                        {rows.map(u => (
                                            <CrBpToggle key={u.username} checked={form.users.includes(u.username)} onChange={x => flip(u.username, x)}
                                                label={u.display_name && u.display_name !== u.username ? `${u.username} (${u.display_name})` : u.username}
                                                disabled={full && !form.users.includes(u.username)} data-cr-bp-acc-user={u.username} />
                                        ))}
                                        {!rows.length && <span className="cr-bp-fine">{t('crBpAccNoUsers')}</span>}
                                    </div>
                                    {full && <p className="cr-bp-fine" data-cr-bp-acc-max="">{crFill(t('crBpAccMax'), { n: CR_BP_ACC_MAX })}</p>}
                                </>
                            )}
                            {form.users.length > 0 && (
                                <div className="cr-nc-form">
                                    <CrBpField id="level" label={t('crBpFAccLevel')} error={d.err('access')} hint={t(CR_BP_ACCESS_HINT[form.level] || 'crBpAccOperateHint')}>
                                        <select id="cr-nc-bp-level" className="cr-select" value={form.level} onChange={e => set('level', e.target.value)} data-cr-bp-dep="level">
                                            {!form.level && <option value="" disabled>{t('crBpErrPick')}</option>}
                                            {Object.keys(CR_BP_ACCESS_WORD).map(l => (
                                                <option key={l} value={l} disabled={!crBpHoldsAll(d, crBpAccList(l))}>
                                                    {t(CR_BP_ACCESS_WORD[l])}{crBpHoldsAll(d, crBpAccList(l)) ? '' : ` (${t('crBpAccOverOwn')})`}
                                                </option>
                                            ))}
                                        </select>
                                    </CrBpField>
                                </div>
                            )}
                        </div>
                    )}
                </div>
            );
        }

        // the settings of the blueprint this one VM gets, then HA and who gets the VM, each folded until it is
        // opened (HA and access read the cluster's HA groups, pools and the accounts when they open first). A
        // deploy refused by a setting opens its group
        function CrBpDeployMore({ d }) {
            const { t } = useTranslation();
            const [open, setOpen] = useState({ set: false, ha: false, access: false });
            const bad = Object.keys(d.ovErrs).join(' ');
            useEffect(() => { if (d.ovTried && bad) setOpen(o => ({ ...o, set: true, ha: o.ha || /^ha_| ha_/.test(bad) })); }, [d.ovTried, bad]);
            useEffect(() => { if (d.server && d.server.field && CR_BP_DEP_KEYS[d.server.field]) setOpen(o => ({ ...o, [d.server.field.startsWith('ha_') ? 'ha' : 'set']: true })); }, [d.server]);
            useEffect(() => { if (d.server && ['pool', 'access'].includes(d.server.field)) setOpen(o => ({ ...o, access: true })); }, [d.server]);
            useEffect(() => { if (open.ha || open.access) d.setWant(w => ({ ha: w.ha || open.ha, access: w.access || open.access })); }, [open.ha, open.access]);
            const n = d.changed.filter(k => CR_BP_DEP_KEYS[k] !== 'ha').length;
            const fold = (id, title, badge, children) => (
                <details className="cr-bp-more" open={open[id]} onToggle={e => { const o = e.currentTarget.open; setOpen(x => (x[id] === o ? x : { ...x, [id]: o })); }}
                    data-cr-bp-more={id}>
                    <summary><span>{title}</span>{badge}</summary>
                    <div className="cr-bp-more-body">{open[id] ? children : null}</div>
                </details>
            );
            const who = (d.form.pool ? 1 : 0) + d.form.users.length;
            return (
                <div className="cr-bp-mores">
                    {fold('set', t('crBpMoreSettings'), n ? <span data-cr-bp-changed={n}><CrBadge tone="info" dot={false}>{crFill(t('crBpChangedN'), { n })}</CrBadge></span> : null, (
                        <>
                            <p className="cr-bp-fine">{t('crBpMoreSettingsHint')}</p>
                            <CrNcGroup id="bpov-hw" title={t('crBpGroupHw')}><CrBpHwFields v={d.view} /></CrNcGroup>
                            <CrNcGroup id="bpov-net" title={t('crBpGroupNet')}><CrBpNetFields v={d.view} /></CrNcGroup>
                            <CrNcGroup id="bpov-ci" title={t('crBpGroupCi')}><CrBpCiFields v={d.view} upgrade /></CrNcGroup>
                            <div className="cr-nc-form"><CrBpTagsField v={d.view} /></div>
                        </>
                    ))}
                    {fold('ha', t('crBpGroupHa'), <CrBadge tone={d.ha ? 'success' : 'neutral'} dot={false}>{t(d.ha ? 'crBpHaOn' : 'crBpHaOff')}</CrBadge>, (
                        <CrBpHaFields v={d.view} ha={d.canHa ? d.haRead : null} can={d.canHa} />
                    ))}
                    {fold('access', t('crBpGroupAccess'), who ? <CrBadge tone="info" dot={false}>{crFill(t('crBpAccessN'), { n: who })}</CrBadge> : null, (
                        <CrBpAccessFields d={d} />
                    ))}
                </div>
            );
        }

        // LW Dec 2026 - where a deploy goes (cluster, unless the create wizard has it fixed, node,
        // template, storage) and what the VM is called, as fields of a cr-nc-form grid
        function CrBpWhereFields({ d, cluster }) {
            const { t } = useTranslation();
            const { tplSrc, targets, form, set, setVmidTyped, nodes, stores, tpl, err, tplRows, away, storeRows, longName, tplHint } = d;
            return (
                <>
                    {cluster && (
                        <CrBpField id="cluster_id" label={t('crBpFCluster')} error={err('cluster_id')}>
                            <select id="cr-nc-bp-cluster_id" className="cr-select" value={form.cluster_id} onChange={e => set('cluster_id', e.target.value)} data-cr-bp-dep="cluster_id">
                                {targets.map(c => <option key={c.id} value={c.id}>{c.display_name || c.name}</option>)}
                            </select>
                        </CrBpField>
                    )}
                    <CrBpField id="node" label={t('crBpFNode')} error={err('node')}
                        hint={nodes.state === 'error' ? crFill(t('crBpNodesFailed'), { reason: nodes.why }) : nodes.state === 'ok' && !nodes.rows.length ? t('crBpNoNodes') : ''}>
                        <select id="cr-nc-bp-node" className="cr-select" value={form.node} onChange={e => set('node', e.target.value)}
                            disabled={nodes.state !== 'ok' || !nodes.rows.length} data-cr-bp-dep="node">
                            {nodes.state === 'loading' && <option value="">{t('crNcReading')}</option>}
                            {nodes.rows.map(n => <option key={n} value={n}>{n}</option>)}
                        </select>
                    </CrBpField>
                    {tplSrc && (
                        <CrBpField id="template_vmid" label={t('crBpFTemplate')} wide error={err('template_vmid')} hint={tplHint()}
                            tone={tpl.state === 'error' || (tpl.state === 'ok' && !tplRows.length) ? 'warning' : undefined}>
                            <select id="cr-nc-bp-template_vmid" className="cr-select" value={form.template_vmid} onChange={e => set('template_vmid', e.target.value)}
                                disabled={tpl.state !== 'ok' || !tplRows.length} data-cr-bp-dep="template_vmid">
                                <option value="">{tpl.state === 'loading' ? t('crNcReading') : t('crBpFTemplatePick')}</option>
                                {tplRows.map(x => {
                                    const why = crBpTplWhy(x, t);
                                    return (
                                        <option key={x.vmid} value={String(x.vmid)} disabled={!!why} data-cr-bp-tpl-why={why || undefined}>
                                            {`${x.name || 'VM'} (${x.vmid}) · ${x.node || ''} · ${x.ostype || ''}${why ? ` (${why})` : ''}`}
                                        </option>
                                    );
                                })}
                            </select>
                        </CrBpField>
                    )}
                    <CrBpField id="storage" label={t('crBpFStorage')} error={err('storage')}
                        hint={stores.state === 'error' ? crFill(t('crBpStoragesFailed'), { reason: stores.why })
                            : stores.state === 'ok' && !stores.rows.length ? t('crBpNoStorages')
                            : stores.state === 'ok' && away ? crFill(t(storeRows.length ? 'crBpStorageSharedOnly' : 'crBpStorageNoShared'), { node: away }) : ''}
                        tone={stores.state === 'ok' && away && !storeRows.length ? 'warning' : undefined}>
                        <select id="cr-nc-bp-storage" className="cr-select" value={form.storage} onChange={e => set('storage', e.target.value)}
                            disabled={stores.state !== 'ok' || !storeRows.length} data-cr-bp-dep="storage">
                            {stores.state === 'loading' && <option value="">{t('crNcReading')}</option>}
                            {storeRows.map(x => <option key={x} value={x}>{x}</option>)}
                        </select>
                    </CrBpField>
                    <CrBpField id="vmname" label={t('crBpFVmName')} error={err('name')}
                        hint={longName ? crFill(t('crBpWinNameLong'), { n: CR_BP_WIN_NAME }) : ''} tone={longName ? 'warning' : undefined}>
                        <input id="cr-nc-bp-vmname" className="cr-input" value={form.name} spellCheck={false} maxLength={63} onChange={e => set('name', e.target.value)} data-cr-bp-dep="name" />
                    </CrBpField>
                    <CrBpField id="vmid" label={t('crBpFVmid')} error={err('vmid')} hint={t('crBpFVmidHint')}>
                        <input id="cr-nc-bp-vmid" className="cr-input" inputMode="numeric" value={form.vmid}
                            onChange={e => { setVmidTyped(true); set('vmid', e.target.value); }} data-cr-bp-dep="vmid" />
                    </CrBpField>
                </>
            );
        }

        // the address of a static IP configuration and the password of this one VM, as fields of a cr-nc-form grid
        function CrBpGuestCiFields({ d }) {
            const { t } = useTranslation();
            const { win, form, set, err, ipMode } = d;
            const [showPw, setShowPw] = useState(false);
            return (
                <>
                    {ipMode === 'static' && (
                        <>
                            <CrBpField id="ip" label={t('crBpFIp')} error={err('ip')}>
                                <input id="cr-nc-bp-ip" className="cr-input cr-nc-mono-input" value={form.ip} spellCheck={false} placeholder="10.0.0.5/24" onChange={e => set('ip', e.target.value)} data-cr-bp-dep="ip" />
                            </CrBpField>
                            <CrBpField id="gw" label={t('crBpFGw')} error={err('gw')}>
                                <input id="cr-nc-bp-gw" className="cr-input cr-nc-mono-input" value={form.gw} spellCheck={false} placeholder="10.0.0.1" onChange={e => set('gw', e.target.value)} data-cr-bp-dep="gw" />
                            </CrBpField>
                        </>
                    )}
                    <CrBpField id="password" label={t(win ? 'crBpFPasswordWin' : 'crBpFPassword')} error={err('password')} hint={t(win ? 'crBpFPasswordHintWin' : 'crBpFPasswordHint')}>
                        <div className="cr-bp-pw">
                            <input id="cr-nc-bp-password" type={showPw ? 'text' : 'password'} className="cr-input" value={form.password} autoComplete="new-password"
                                spellCheck={false} required={win} onChange={e => set('password', e.target.value)} data-cr-bp-dep="password" />
                            <CrButton icon={<Icons.Eye />} aria-pressed={showPw} title={t('crBpPwShow')} aria-label={t('crBpPwShow')}
                                onClick={() => setShowPw(x => !x)} data-cr-bp-pw-show="" />
                        </div>
                    </CrBpField>
                </>
            );
        }

        // the notes under a deploy: whose keys go into the VM, the bridges the node does not have
        function CrBpDeployNotes({ d, bp }) {
            const { t } = useTranslation();
            return (
                <>
                    {d.access && (
                        <CrUpdNote tone="info" id="bp-access">
                            <span data-cr-bp-access={bp.created_by || ''}>{d.access}</span>
                        </CrUpdNote>
                    )}
                    {d.missing.length > 0 && (
                        <CrUpdNote tone="warning" id="bp-bridges">
                            <span data-cr-bp-bridge-missing={d.missing.join(' ')}>
                                {crFill(t(d.vnets.state === 'ok' ? 'crBpBridgeMissing' : 'crBpBridgeMissingNoVnet'), { bridges: d.missing.join(', '), node: d.form.node })}
                            </span>
                        </CrUpdNote>
                    )}
                </>
            );
        }

        // The deploy dialog: where to, then the progress of the deploy it started
        function CrBpDeploy({ bp, clusters, clusterId, authFetch, canWrite, nav, onClose, onStarted }) {
            const { t } = useTranslation();
            const d = crBpUseDeploy({ bp, clusters, clusterId, authFetch, t, onStarted });
            const { tplSrc, targets, form, set, tpl, busy, server, dep, setRow, go, cl, done, guest, general, folded, ipMode, eff, canStart } = d;
            const openGuest = () => {
                const g = guest();
                onClose();
                nav.openGuest(dep.cid, g);
            };
            const footer = dep ? (
                <>
                    {done && nav && typeof nav.openGuest === 'function' && (
                        <CrButton variant="primary" onClick={openGuest} data-cr-bp-open-guest={dep.vmid}>{crFill(t('crBpOpenGuest'), { vmid: dep.vmid })}</CrButton>
                    )}
                    <CrButton onClick={onClose} data-cr-bp-deploy-close="">{t('close')}</CrButton>
                </>
            ) : (
                <>
                    <CrButton onClick={onClose} disabled={busy} data-cr-bp-deploy-cancel="">{t('cancel')}</CrButton>
                    <CrButton variant="primary" onClick={go} disabled={busy || !canWrite || !targets.length} data-cr-bp-deploy-go="">{busy ? t('crBpStarting') : t('crBpDeployGo')}</CrButton>
                </>
            );
            return (
                <CrUpdDialog id="bp-deploy" sticky busy={busy} onCancel={onClose} footer={footer}
                    title={crFill(t(dep ? 'crBpProgTitle' : 'crBpDeployTitle'), { name: bp.name })}
                    sub={dep && cl ? `${cl.display_name || cl.name} · ${dep.node}` : undefined}>
                    {dep ? <CrBpProgress dep={dep} onRow={setRow} /> : (
                        <div className="cr-bp-deploy" data-cr-bp-deploy-form={bp.id} data-cr-bp-src={tplSrc ? 'template' : 'library'}>
                            {(general || folded) && <CrUpdNote tone="error" id="bp-deploy">{server.msg}</CrUpdNote>}
                            {!targets.length ? <CrUpdNote tone="warning" id="bp-noclusters">{t('crBpNoClusters')}</CrUpdNote> : (
                                <div className="cr-nc-form">
                                    <CrBpWhereFields d={d} cluster />
                                    <CrBpGuestCiFields d={d} />
                                </div>
                            )}
                            {targets.length > 0 && (
                                <>
                                    <CrBpToggle checked={form.start && canStart} disabled={!canStart} onChange={x => set('start', x)} label={t('crBpFStartNow')} data-cr-bp-dep="start" />
                                    {!canStart && <p className="cr-bp-fine" data-cr-bp-nostart="">{t('crBpNoStartPerm')}</p>}
                                    <CrBpDeployMore d={d} />
                                </>
                            )}
                            {!tplSrc && <CrBpTemplateHint tpl={tpl} />}
                            <p className="cr-bp-fine" data-cr-bp-summary="">
                                {crFill(t('crBpDeploySummary'), { hw: crBpHw(eff, t), net: crBpNet(eff, t), ip: t(CR_BP_IP_WORD[ipMode] || 'crBpIpDhcp') })}
                            </p>
                            <CrBpDeployNotes d={d} bp={bp} />
                        </div>
                    )}
                </CrUpdDialog>
            );
        }

        // --- the page ------------------------------------------------------------------------------

        // canRead: the account holds vm.create (the routes ask for it); canWrite: it may use it here
        // (not on a standby). nav: the task center's navigation, for the guest a deploy made.
        // For the page around it: prefillTemplate (a library template_id, or { template_id } so the
        // same image opens the editor again) opens a new blueprint of that image; onSaved(bp, isNew)
        // follows a save, onDeleted(bp) a delete, onDeployed(dep) a deploy the server took
        function CrBlueprints({ cluster, clusters, authFetch, addToast, canRead, canWrite, nav, prefillTemplate, onSaved, onDeleted, onDeployed }) {
            const { t } = useTranslation();
            const { haReadOnly } = useAuth();
            const cid = cluster && cluster.id;
            const [list, setList] = useState({ state: 'loading', rows: [], why: '' });
            const [editor, setEditor] = useState(null);
            const [deploy, setDeploy] = useState(null);
            const [del, setDel] = useState(null);
            const [delBusy, setDelBusy] = useState(false);
            const [bridges, setBridges] = useState([]);
            const write = canWrite && !haReadOnly;

            const loadList = async () => {
                if (!canRead) return;
                setList(l => ({ ...l, state: l.state === 'ok' ? 'ok' : 'loading' }));
                const read = await crDriftRead(authFetch, `${API_URL}/blueprints`);
                if (read.state === 'ok') setList({ state: 'ok', rows: Array.isArray(read.body.blueprints) ? read.body.blueprints : [], why: '' });
                else setList({ state: 'error', rows: [], why: crDriftReadText(read, t) });
            };
            useEffect(() => { loadList(); }, [canRead]);

            // the bridges of one online node of this cluster, once, for the NIC fields of the editor
            const openEditor = (bp, templateId) => {
                setEditor({ bp, templateId: templateId || '' });
                if (bridges.length || !cid) return;
                const metrics = nav && typeof nav.nodesOf === 'function' ? nav.nodesOf(cid) : null;
                const node = metrics ? Object.keys(metrics).sort(crCompare).find(n => !metrics[n] || metrics[n].status !== 'offline') : null;
                if (!node) return;
                crDriftRead(authFetch, `${API_URL}/clusters/${encodeURIComponent(cid)}/nodes/${encodeURIComponent(node)}/network`).then(read => {
                    if (read.state === 'ok') setBridges(crBpBridges(read.body));
                });
            };
            const prefillId = typeof prefillTemplate === 'string' ? prefillTemplate
                : prefillTemplate && typeof prefillTemplate.template_id === 'string' ? prefillTemplate.template_id : '';
            useEffect(() => {
                if (prefillId && canRead && write) openEditor(null, prefillId);
            }, [prefillTemplate]);

            const saved = (bp, isNew) => {
                setEditor(null);
                addToast(t(isNew ? 'crBpCreated' : 'crBpSaved'), 'success');
                loadList();
                if (typeof onSaved === 'function') onSaved(bp, isNew);
            };
            // a deploy of a template source may have remembered its template for the cluster
            const started = (bp, dep) => {
                if (crBpIsTpl(bp)) loadList();
                if (typeof onDeployed === 'function') {
                    onDeployed({ deployment_id: dep.id, blueprint_id: bp.id, cluster_id: dep.cid, node: dep.node, vmid: dep.vmid, name: dep.name });
                }
            };
            const remove = async () => {
                if (!del) return;
                setDelBusy(true);
                const res = await crBpSend(authFetch, `${API_URL}/blueprints/${encodeURIComponent(del.id)}`, 'DELETE');
                setDelBusy(false);
                if (res.ok) {
                    setDel(null);
                    addToast(t('crBpDeleted'), 'success');
                    loadList();
                    if (typeof onDeleted === 'function') onDeleted(del);
                    return;
                }
                addToast(crBpSendText(res, t), 'error');
            };

            const why = !write ? t(haReadOnly ? 'crBpStandby' : 'crBpNeedsPerm') : undefined;
            const cols = [
                { key: 'name', label: t('crBpColName'), flex: true, min: 140, sortValue: r => r.name || '', render: r => (
                    <span className="cr-bp-name" data-cr-bp-row={r.id} title={r.description || undefined}>
                        <span className="cr-strong">{r.name}</span>
                        {r.description && <span className="cr-bp-desc">{r.description}</span>}
                    </span>) },
                { key: 'source', label: t('crBpColSource'), flex: true, min: 160, sortValue: r => crBpSourceText(r, t), render: r => {
                    if (crBpIsTpl(r)) {
                        const here = crBpMapped(r, cid);
                        return (
                            <span className="cr-bp-src" data-cr-bp-source-cell="template" data-cr-bp-os={crBpIsWin(r) ? 'windows' : 'linux'} title={t('crBpSrcTemplateHint')}>
                                <CrBadge tone="info" dot={false}>{crBpSourceText(r, t)}</CrBadge>
                                {here && <span className="cr-bp-src-vmid" title={crFill(t('crBpSrcMappedHere'), { vmid: here })}>{crFill(t('crBpSrcMappedHere'), { vmid: here })}</span>}
                            </span>
                        );
                    }
                    return r.template_missing
                        ? <span data-cr-bp-image="missing" title={t('crBpImageGoneHint')}><CrBadge tone="warning">{t('crBpImageGone')}</CrBadge></span>
                        : <span data-cr-bp-source-cell="library" data-cr-bp-image={r.template_id}>{crBpSourceText(r, t)}</span>;
                } },
                { key: 'hw', label: t('crBpColHw'), width: 190, sortable: false, render: r => <span className="cr-bp-hw" title={crBpHw(r, t)}>{crBpHw(r, t)}</span> },
                { key: 'net', label: t('crBpColNet'), flex: true, min: 120, sortValue: r => crBpNet(r, t), render: r => (
                    <span className="cr-bp-net" title={crBpNet(r, t)} data-cr-bp-net={r.id}>{crBpNet(r, t)}</span>) },
                { key: 'ip', label: t('crBpColIp'), width: 72, sortValue: r => r.ip_mode || '', render: r => t(CR_BP_IP_WORD[r.ip_mode] || 'crBpIpDhcp') },
                { key: 'by', label: t('crBpColBy'), width: 90, sortValue: r => r.created_by || '', render: r => r.created_by || '' },
                { key: 'act', label: '', width: 176, sortable: false, render: r => (
                    <span className="cr-bp-acts">
                        <CrButton className="cr-btn-xs" icon={<Icons.Play />} disabled={!write || (!crBpIsTpl(r) && r.template_missing)}
                            title={!crBpIsTpl(r) && r.template_missing ? t('crBpImageGoneHint') : why} onClick={e => { e.stopPropagation(); setDeploy(r); }} data-cr-bp-deploy={r.id}>{t('crBpDeploy')}</CrButton>
                        {r.can_edit && (
                            <>
                                <CrButton className="cr-btn-xs" icon={<Icons.Edit />} disabled={!write} title={why}
                                    onClick={e => { e.stopPropagation(); openEditor(r); }} data-cr-bp-edit={r.id}>{t('edit')}</CrButton>
                                <CrButton className="cr-btn-xs" variant="danger" icon={<Icons.Trash2 />} disabled={!write} title={why || crFill(t('crBpDeleteTitle'), { name: r.name })}
                                    onClick={e => { e.stopPropagation(); setDel(r); }} data-cr-bp-delete={r.id} aria-label={crFill(t('crBpDeleteTitle'), { name: r.name })} />
                            </>
                        )}
                    </span>) },
            ];

            const badges = (
                <>
                    {list.state === 'ok' && <CrBadge tone="neutral" dot={false}>{list.rows.length}</CrBadge>}
                    <span data-cr-bp-scope="all"><CrBadge tone="info" dot={false} title={t('crBpAllClustersHint')}>{t('crBpAllClusters')}</CrBadge></span>
                </>
            );
            if (!canRead) {
                return (
                    <CrNcSection id="bp" className="cr-bp" data-cr-bp="" title={t('crBpTitle')} desc={t('crBpDesc')}>
                        <CrNcState id="bp" kind="info" data-cr-bp-noperm="">{t('crBpNoPerm')}</CrNcState>
                    </CrNcSection>
                );
            }
            return (
                <div className="cr-bp" data-cr-bp="">
                    <CrNcSection id="bp" title={t('crBpTitle')} desc={t('crBpDesc')} badge={badges}
                        actions={<CrButton variant="primary" icon={<Icons.Plus />} disabled={!write} title={why} onClick={() => openEditor(null)} data-cr-bp-new="">{t('crBpNew')}</CrButton>}>
                        {haReadOnly && <CrNcState id="bp-standby" kind="info">{t('crBpStandby')}</CrNcState>}
                        {list.state === 'loading' ? <CrNcState id="bp" kind="loading" />
                            : list.state === 'error' ? <CrNcState id="bp" kind="error" onRetry={loadList} data-cr-bp-error="">{crFill(t('crBpReadFailed'), { reason: list.why })}</CrNcState>
                            : !list.rows.length ? <CrNcState id="bp-empty" kind="info" data-cr-bp-empty="">{t('crBpEmpty')}</CrNcState>
                            : <CrTable id="bp-list" columns={cols} rows={list.rows} rowKey={r => r.id} ariaLabel={t('crBpTitle')} rowHeight={40}
                                initialSort={{ key: 'name', dir: 'asc' }} showCount={false} columnMenu={false} />}
                    </CrNcSection>
                    {editor && (
                        <CrBpEditor bp={editor.bp} templateId={editor.templateId} authFetch={authFetch} bridges={bridges}
                            onCancel={() => setEditor(null)} onSaved={saved} />
                    )}
                    {deploy && (
                        <CrBpDeploy bp={deploy} clusters={clusters} clusterId={cid} authFetch={authFetch} canWrite={write} nav={nav}
                            onClose={() => setDeploy(null)} onStarted={dep => started(deploy, dep)} />
                    )}
                    {del && (
                        <CrNcConfirm id="bp-delete" title={crFill(t('crBpDeleteTitle'), { name: del.name })} goLabel={t('delete')} busy={delBusy}
                            onCancel={() => setDel(null)} onConfirm={remove}>
                            <p>{t('crBpDeleteText')}</p>
                        </CrNcConfirm>
                    )}
                </div>
            );
        }
