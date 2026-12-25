        // ═══════════════════════════════════════════════════════════
        // Corporate Layout - Redesigned: the create wizard - LW Dec 2026
        // A new VM or container in the steps of the Proxmox VE wizards (VM: General, OS, System,
        // Disks, CPU, Memory, Network, Confirm; container: General, Template, Disks, CPU, Memory,
        // Network, DNS, Confirm), built from the kit of the redesign. Confirm shows what goes to
        // Proxmox VE as the server's preview route builds it, nothing is copied from the server
        // here. Modern, Cloud and classic Corporate keep CreateVmModal (create_modals.js).
        // LW Dec 2026 - a VM can start from a blueprint picked in General: the wizard then takes the
        // steps of a blueprint deploy (where to, hardware, network, Cloud-Init, HA and access, confirm) filled
        // from the blueprint, and deploys it with what was changed (cr_blueprints.js holds the rules). (#1220)
        // ═══════════════════════════════════════════════════════════

        const CR_CW_STEPS = {
            qemu: ['general', 'os', 'system', 'disks', 'cpu', 'memory', 'network', 'confirm'],
            lxc: ['general', 'template', 'disks', 'cpu', 'memory', 'network', 'dns', 'confirm'],
        };
        const CR_CW_STEP_WORD = {
            general: 'crCwStepGeneral', os: 'crCwStepOs', system: 'crCwStepSystem', disks: 'crCwStepDisks', cpu: 'crCwStepCpu',
            memory: 'crCwStepMemory', network: 'crCwStepNetwork', template: 'crCwStepTemplate', dns: 'crCwStepDns', confirm: 'crCwStepConfirm',
        };
        // the step a body field of a refusal belongs to ('additional_disks[1].size' is a disk)
        const CR_CW_FIELD_STEP = {
            vmid: 'general', node: 'general', name: 'general', pool: 'general', tags: 'general', description: 'general',
            startup_order: 'general', startup_up: 'general', startup_down: 'general', protection: 'general', onboot: 'general',
            ha_enabled: 'general', ha_group: 'general',
            cd_mode: 'os', iso: 'os', ostype: 'os', virtio_iso: 'os',
            vga: 'system', machine: 'system', bios: 'system', efi_disk: 'system', efi_storage: 'system', efi_format: 'system',
            efi_pre_enroll: 'system', scsihw: 'system', agent: 'system', tpm_storage: 'system', tpm_version: 'system', tpm_format: 'system',
            storage: 'disks',
            sockets: 'cpu', cores: 'cpu', cpu: 'cpu', cpu_flags: 'cpu', vcpus: 'cpu', cpulimit: 'cpu', cpuunits: 'cpu', cpu_affinity: 'cpu', numa: 'cpu',
            memory: 'memory', ballooning: 'memory', min_memory: 'memory', shares: 'memory', allow_ksm: 'memory',
            start: 'confirm',
            // a container's
            hostname: 'general', password: 'general', password_again: 'general', ssh_public_keys: 'general', unprivileged: 'general',
            nesting: 'general', keyctl: 'general', fuse: 'general', mknod: 'general', mount: 'general', features: 'general',
            template: 'template', tmpl_storage: 'template', swap: 'memory',
        };
        function crCwFieldStep(field) {
            if (!field) return '';
            if (CR_CW_FIELD_STEP[field]) return CR_CW_FIELD_STEP[field];
            if (/^disk_|^rootfs_|^additional_disks/.test(field)) return 'disks';
            if (/^net_/.test(field)) return 'network';
            if (/^dns_/.test(field)) return 'dns';
            return '';
        }

        // the server's patterns (pegaprox/core/manager.py), so the wizard refuses what it refuses
        const CR_CW_POOL = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+){0,2}$/;
        const CR_CW_TAG = /^[A-Za-z0-9_][A-Za-z0-9_\-+.]*$/;
        const CR_CW_TAGS_MAX = 64;
        const CR_CW_CPU_TYPE = /^(?:custom-)?[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}$/;
        const CR_CW_CPUSET = /^[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*$/;
        const CR_CW_MAC = /^[a-f0-9][02468ace](?::[a-f0-9]{2}){5}$/i;
        const CR_CW_IMPORT = /^([A-Za-z][A-Za-z0-9\-_.]*[A-Za-z0-9]):import\/[A-Za-z0-9\-.+=_]+\.(?:qcow2|raw|vmdk)$/;
        const CR_CW_SIZE = /^\d+(\.\d{1,3})?$/;
        const CR_CW_MBPS = /^[0-9]+(?:\.[0-9]{1,3})?$/;
        const CR_CW_CPU_LIMIT = /^[0-9]+(?:\.[0-9]{1,2})?$/;
        // a container's: NIC name, a mount point's idmap, an OpenSSH key line (a group after each dash:
        // the Tailwind check reads a dash and a bracket as a class), a rate
        const CR_CW_CT_NIC = /^[A-Za-z0-9_.-]{1,15}$/;
        const CR_CW_IDMAP = /^(?:passthrough|[ug]:[0-9]+:[0-9]+:[1-9][0-9]*(?:;[ug]:[0-9]+:[0-9]+:[1-9][0-9]*)*)$/;
        const CR_CW_SSH_KEY = /^(?:ssh-(?:[a-z0-9-]+)|ecdsa-sha2-(?:[a-z0-9-]+)|sk-(?:[a-z0-9@.-]+))\s+[A-Za-z0-9+\/=]+(?:\s.*)?$/;
        const CR_CW_NUMBER = /^[0-9]+(?:\.[0-9]+)?$/;
        const CR_CW_KEYS_MAX = 65536;
        // pve-container's mount options; the rootfs takes no nodev or noexec
        const CR_CW_MOUNT_OPTS = ['discard', 'lazytime', 'noatime', 'nodev', 'noexec', 'nosuid'];
        const CR_CW_ROOTFS_OPTS = ['discard', 'lazytime', 'noatime', 'nosuid'];
        // the pve-container releases that took these options (the server refuses them on an older node)
        const CR_CW_CT_SINCE = { keepattrs: '6.1.2', idmap: '6.1.6', host_managed: '6.0.15' };
        // pve-manager's FileSelector: the architecture in a template's name, only one it knows
        const CR_CW_TPL_ARCH = /_([a-z][a-z0-9]*)\.tar(?:\.\w+)?$/;
        const CR_CW_TPL_ARCHES = ['amd64', 'arm64', 'i386', 'riscv64'];
        // qemu-server's Drive.pm: the slots of each bus; ide2 is the CD drive, ide3 the driver drive
        const CR_CW_BUS_SLOTS = { scsi: 31, virtio: 16, sata: 6, ide: 4 };
        const CR_CW_BUS_NAME = { scsi: 'SCSI', virtio: 'VirtIO Block', sata: 'SATA', ide: 'IDE' };
        const CR_CW_LIMITS = ['mbps_rd', 'mbps_wr', 'iops_rd', 'iops_wr'];
        const CR_CW_LIMIT_WORD = { mbps_rd: 'crCwMbpsRd', mbps_wr: 'crCwMbpsWr', iops_rd: 'crCwIopsRd', iops_wr: 'crCwIopsWr',
                                   mbps_rd_max: 'crCwMbpsRdMax', mbps_wr_max: 'crCwMbpsWrMax', iops_rd_max: 'crCwIopsRdMax', iops_wr_max: 'crCwIopsWrMax' };
        const CR_CW_CACHE = [['', 'crCwCacheDefault'], ['directsync', 'crCwCacheDirectsync'], ['writethrough', 'crCwCacheWritethrough'],
                             ['writeback', 'crCwCacheWriteback'], ['unsafe', 'crCwCacheUnsafe'], ['none', 'crCwCacheNone']];
        const CR_CW_FORMAT_ORDER = ['raw', 'qcow2', 'vmdk'];
        const CR_CW_FORMAT_NAME = { raw: 'Raw', qcow2: 'QCOW2', vmdk: 'VMDK' };
        // the SCSI controllers and NICs by their model; the ESXi ones say where they come from
        const CR_CW_SCSI_NAME = { 'virtio-scsi-single': 'VirtIO SCSI single', 'virtio-scsi-pci': 'VirtIO SCSI', lsi: 'LSI 53C895A',
                                  lsi53c810: 'LSI 53C810', megasas: 'MegaRAID SAS 8708EM2', pvscsi: 'PVSCSI' };
        const CR_CW_NIC_FIRST = ['virtio', 'e1000', 'e1000e', 'rtl8139', 'vmxnet3'];
        const CR_CW_NIC_NAME = { e1000: 'Intel E1000', e1000e: 'Intel E1000E', rtl8139: 'Realtek RTL8139' };
        const CR_CW_OS_GROUPS = [['crCwOsGrpLinux', ['l26', 'l24']],
                                 ['crCwOsGrpWindows', ['win11', 'win10', 'win8', 'win7', 'wvista', 'w2k8', 'w2k3', 'w2k', 'wxp']],
                                 ['crCwOsGrpOther', ['solaris', 'other']]];
        // the Windows versions the VirtIO driver ISO is for
        const CR_CW_WIN_DRIVERS = ['win11', 'win10', 'win8', 'win7', 'wvista', 'w2k8'];
        const CR_CW_CPU_FALLBACK = ['host', 'max', 'kvm64', 'qemu64', 'x86-64-v2', 'x86-64-v2-AES', 'x86-64-v3', 'x86-64-v4'];
        const CR_CW_MACHINE_FALLBACK = ['q35', 'pc-q35-11.0+pve1', 'pc-q35-10.1', 'pc-q35-9.2+pve1', 'pc-q35-8.2', 'pc-q35-7.2',
                                        'i440fx', 'pc-i440fx-11.0+pve1', 'pc-i440fx-10.1', 'pc-i440fx-9.2+pve1', 'pc-i440fx-8.2', 'pc-i440fx-7.2'];
        const CR_CW_ADV_KEY = 'pegaprox.crCreate.advanced';
        const CR_CW_GIB = 1073741824;
        // LW Dec 2026 - how long Confirm waits for the preview, its body included, before it offers Retry
        const CR_CW_PREVIEW_MS = 45000;

        // the four quick starts of the classic wizard, without its emoji (create_modals.js keeps them)
        const CR_CW_PRESETS = [
            { id: 'ubuntu', label: 'crCwPresetUbuntu', icon: 'Monitor',
              set: { ostype: 'l26', cores: 2, sockets: 1, memory: 2048, cpu: 'x86-64-v2-AES', agent: true, bios: 'seabios', machine: '',
                     scsihw: 'virtio-scsi-single', net_model: 'virtio' },
              disk: { type: 'scsi', size: '32', discard: true, iothread: true } },
            { id: 'winserver', label: 'crCwPresetWinServer', icon: 'Server',
              set: { ostype: 'win11', cores: 4, sockets: 1, memory: 4096, cpu: 'x86-64-v2-AES', agent: true, bios: 'ovmf', machine: 'q35',
                     scsihw: 'virtio-scsi-single', net_model: 'virtio' },
              disk: { type: 'scsi', size: '64', discard: true } },
            // Windows 11 setup refuses a VM without a TPM
            { id: 'win11', label: 'crCwPresetWin11', icon: 'Monitor', tpm: true,
              set: { ostype: 'win11', cores: 4, sockets: 1, memory: 8192, cpu: 'x86-64-v2-AES', agent: true, bios: 'ovmf', machine: 'q35',
                     scsihw: 'virtio-scsi-single', net_model: 'virtio', tpm_version: 'v2.0' },
              disk: { type: 'scsi', size: '64' } },
            { id: 'minimal', label: 'crCwPresetMinimal', icon: 'Zap',
              set: { ostype: 'l26', cores: 1, sockets: 1, memory: 512, cpu: 'x86-64-v2-AES', agent: false, bios: 'seabios', net_model: 'virtio' },
              disk: { type: 'virtio', size: '8', ssd: false } },
        ];

        const crCwT = crVcT;
        const crCwTrim = (v) => (v === undefined || v === null ? '' : String(v).trim());
        const crCwWhole = (v, lo, hi) => /^\d+$/.test(crCwTrim(v)) && Number(v) >= lo && (hi === undefined || Number(v) <= hi);
        // a typed whole number goes out as a number, anything else as typed (the server says why)
        const crCwNum = (v) => (/^\d+$/.test(crCwTrim(v)) ? Number(crCwTrim(v)) : crCwTrim(v));
        const crCwIsWin = (os) => /^(win|w2k|wvista|wxp)/.test(os || '');

        // PVE's OSDefaults for a guest OS, with the driver drive or without; Windows 7 and newer get
        // SATA without it (its own AHCI driver, the IDE slots stay free for the CD drives)
        function crCwOsDefaults(os, drivers) {
            const d = { disk_type: 'scsi', net_model: 'virtio', scsihw: 'virtio-scsi-single', bios: 'seabios', machine: '', tpm: false, memory: 2048 };
            if (CR_CW_WIN_DRIVERS.includes(os)) {
                d.disk_type = drivers ? 'scsi' : 'sata';
                d.net_model = drivers ? 'virtio' : 'e1000';
                if (os === 'win11') Object.assign(d, { bios: 'ovmf', machine: 'q35', tpm: true, memory: 4096 });
            } else if (['w2k3', 'w2k', 'wxp'].includes(os)) {
                Object.assign(d, { disk_type: 'ide', net_model: os === 'w2k3' ? 'e1000' : 'rtl8139', scsihw: 'lsi' });
            } else if (os !== 'l26') {
                Object.assign(d, { disk_type: 'ide', net_model: 'e1000' });
            }
            return d;
        }

        let crCwDiskSeq = 0;
        function crCwNewDisk(kind, over) {
            return {
                id: ++crCwDiskSeq, kind: kind || 'new', type: 'scsi', storage: '', size: '32', format: '', cache: '',
                discard: true, iothread: true, ssd: false, ro: false, backup: true, replicate: true, aio: '',
                mbps_rd: '', mbps_wr: '', iops_rd: '', iops_wr: '', mbps_rd_max: '', mbps_wr_max: '', iops_rd_max: '', iops_wr_max: '',
                import_storage: '', import_from: '', ...(over || {}),
            };
        }

        function crCwVmStart(node) {
            return {
                node: node || '', vmid: '', name: '',
                pool: '', ha_enabled: false, ha_group: '',
                onboot: false, startup_order: '', startup_up: '', startup_down: '', tags: [], description: '', protection: false,
                cd_mode: '', iso: '', ostype: 'l26', virtio_cd: false, virtio_iso: '',
                vga: '', machine: '', bios: 'seabios', efi_disk: true, efi_storage: '', efi_format: '', efi_pre_enroll: true,
                scsihw: 'virtio-scsi-single', agent: true, tpm: false, tpm_storage: '', tpm_version: 'v2.0', tpm_format: '',
                disks: [crCwNewDisk('new')],
                sockets: '1', cores: '2', cpu: 'x86-64-v2-AES', vcpus: '', cpulimit: '', cpuunits: '', cpu_affinity: '', numa: false, cpu_flags: {},
                memory: 2048, ballooning: true, min_memory: '', shares: '', allow_ksm: true,
                net_none: false, net_bridge: '', net_tag: '', net_firewall: true, net_model: 'virtio', net_macaddr: '',
                net_disconnect: false, net_mtu: '', net_rate: '', net_queues: '',
                start: false,
            };
        }

        // the formats a storage takes (formats.supported of the node's list) and PVE's preselect:
        // qcow2 where it is taken, else raw; null where the row says nothing about formats
        function crCwFormats(rows, name) {
            const row = (rows || []).find(s => s.storage === name);
            const fm = row && row.formats;
            if (!fm || !Array.isArray(fm.supported)) return null;
            const rank = (x) => (CR_CW_FORMAT_ORDER.includes(x) ? CR_CW_FORMAT_ORDER.indexOf(x) : CR_CW_FORMAT_ORDER.length);
            const list = fm.supported.filter(x => x !== 'subvol').sort((a, b) => rank(a) - rank(b));
            if (!list.length) return null;
            const pick = list.includes('qcow2') ? 'qcow2' : list.includes('raw') ? 'raw' : (list.includes(fm.default) ? fm.default : list[0]);
            return { list, pick };
        }
        // what goes out: the format picked when the storage takes it, else its preselect
        function crCwFormat(rows, name, chosen) {
            const info = crCwFormats(rows, name);
            if (!info) return '';
            return info.list.includes(chosen) ? chosen : info.pick;
        }

        // the slot each disk gets, by the server's rule: disk 0 is <bus>0, each further disk the next
        // number of its bus from 1, past ide2 and (with the driver drive) ide3; null: none left
        function crCwSlots(disks, drivers) {
            const cds = new Set(['ide2']);
            if (drivers) cds.add('ide3');
            const next = {};
            return disks.map((d, i) => {
                if (i === 0) return `${d.type}0`;
                let n = next[d.type] || 1;
                while (cds.has(`${d.type}${n}`)) n++;
                if (n >= CR_CW_BUS_SLOTS[d.type]) return null;
                next[d.type] = n + 1;
                return `${d.type}${n}`;
            });
        }

        // the body field of a disk's option: disk 0 is flat (disk_size, storage), the others in additional_disks
        function crCwDiskField(i, key) {
            if (i === 0) return key === 'storage' ? 'storage' : `disk_${key === 'type' ? 'type' : key}`;
            return `additional_disks[${i - 1}].${key}`;
        }

        // pool, tags, notes, start order, protection, start at boot and HA: a VM's and a container's alike
        function crCwPlaceBody(b, f, x) {
            if (f.pool) b.pool = f.pool;
            if (f.tags.length) b.tags = f.tags.slice();
            if (f.description) b.description = f.description;
            ['startup_order', 'startup_up', 'startup_down'].forEach(k => { if (crCwTrim(f[k]) !== '') b[k] = crCwNum(f[k]); });
            b.protection = !!f.protection;
            b.onboot = !!f.onboot;
            if (x.canHa && f.ha_enabled) {
                b.ha_enabled = true;
                if (x.haGroups && x.haGroups.mode === 'groups' && x.haGroups.names.includes(f.ha_group)) b.ha_group = f.ha_group;
            }
        }

        // the request body of POST .../qemu (and its preview) from the wizard's state; nothing of the
        // UI (filters, folds, what was touched) goes in
        function crCwVmBody(f, x) {
            const b = { vmid: crCwNum(f.vmid) };
            if (crCwTrim(f.name)) b.name = crCwTrim(f.name);
            crCwPlaceBody(b, f, x);
            b.ostype = f.ostype;
            b.cd_mode = f.cd_mode || 'none';
            if (b.cd_mode === 'iso') b.iso = f.iso;
            const drivers = CR_CW_WIN_DRIVERS.includes(f.ostype) && f.virtio_cd && !!f.virtio_iso;
            if (drivers) b.virtio_iso = f.virtio_iso;
            if (f.vga) b.vga = f.vga;
            if (f.machine) b.machine = f.machine;
            b.bios = f.bios;
            const main = f.disks[0] ? f.disks[0].storage : '';
            if (f.bios === 'ovmf') {
                b.efi_disk = !!f.efi_disk;
                if (f.efi_disk) {
                    b.efi_storage = f.efi_storage || main;
                    const fmt = crCwFormat(x.storages, b.efi_storage, f.efi_format);
                    if (fmt) b.efi_format = fmt;
                    b.efi_pre_enroll = !!f.efi_pre_enroll;
                }
            }
            b.scsihw = f.scsihw;
            b.agent = !!f.agent;
            if (f.tpm) {
                b.tpm_storage = f.tpm_storage || main;
                b.tpm_version = f.tpm_version;
                const fmt = crCwFormat(x.storages, b.tpm_storage, f.tpm_format);
                if (fmt) b.tpm_format = fmt;
            }
            const extra = [];
            f.disks.forEach((d, i) => {
                const o = { type: d.type, storage: d.storage };
                if (d.kind === 'import') o.import_from = d.import_from;
                else o.size = crCwTrim(d.size);
                const fmt = crCwFormat(x.storages, d.storage, d.format);
                if (fmt) o.format = fmt;
                if (d.cache) o.cache = d.cache;
                o.discard = !!d.discard;
                o.iothread = !!d.iothread;
                o.ssd = d.type !== 'virtio' && !!d.ssd;
                if (d.ro && (d.type === 'scsi' || d.type === 'virtio')) o.ro = true;
                if (!d.backup) o.backup = false;
                if (!d.replicate) o.replicate = false;
                if (d.aio) o.aio = d.aio;
                CR_CW_LIMITS.forEach(k => {
                    if (crCwTrim(d[k]) !== '') o[k] = crCwTrim(d[k]);
                    if (crCwTrim(d[`${k}_max`]) !== '') o[`${k}_max`] = crCwTrim(d[`${k}_max`]);
                });
                if (i > 0) { extra.push(o); return; }
                Object.keys(o).forEach(k => { b[crCwDiskField(0, k)] = o[k]; });
            });
            if (extra.length) b.additional_disks = extra;
            b.sockets = crCwNum(f.sockets);
            b.cores = crCwNum(f.cores);
            b.cpu = f.cpu;
            const flags = {};
            Object.keys(f.cpu_flags).forEach(k => { if (f.cpu_flags[k] === '+' || f.cpu_flags[k] === '-') flags[k] = f.cpu_flags[k]; });
            if (Object.keys(flags).length) b.cpu_flags = flags;
            ['vcpus', 'cpulimit', 'cpuunits'].forEach(k => { if (crCwTrim(f[k]) !== '') b[k] = crCwTrim(f[k]); });
            if (crCwTrim(f.cpu_affinity) !== '' && !x.rootRefused) b.cpu_affinity = crCwTrim(f.cpu_affinity);
            b.numa = !!f.numa;
            b.memory = crCwNum(f.memory);
            b.ballooning = !!f.ballooning;
            if (f.ballooning && crCwTrim(f.min_memory) !== '') {
                b.min_memory = crCwNum(f.min_memory);
                if (crCwTrim(f.shares) !== '' && Number(f.min_memory) < Number(f.memory)) b.shares = crCwNum(f.shares);
            }
            b.allow_ksm = !!f.allow_ksm;
            if (f.net_none) {
                b.net_none = true;
            } else {
                b.net_bridge = f.net_bridge;
                b.net_model = f.net_model;
                b.net_firewall = !!f.net_firewall;
                b.net_disconnect = !!f.net_disconnect;
                if (crCwTrim(f.net_tag) !== '') b.net_tag = crCwNum(f.net_tag);
                if (crCwTrim(f.net_macaddr) !== '') b.net_macaddr = crCwTrim(f.net_macaddr);
                if (crCwTrim(f.net_rate) !== '') b.net_rate = crCwTrim(f.net_rate);
                if (f.net_model === 'virtio') {
                    if (crCwTrim(f.net_mtu) !== '') b.net_mtu = crCwNum(f.net_mtu);
                    if (crCwTrim(f.net_queues) !== '') b.net_queues = crCwNum(f.net_queues);
                }
            }
            b.start = !!f.start;
            return b;
        }

        // node and ID of General, a VM's and a container's alike
        function crCwCheckId(f, x, bad) {
            if (!f.node) bad('node', 'required');
            const id = crCwTrim(f.vmid);
            if (!crCwWhole(id, 100, 999999999)) bad('vmid', 'crCwVmidRange');
            else if (x.idCheck && String(x.idCheck.vmid) === id) {
                if (x.idCheck.free === false) bad('vmid', 'crCwVmidUsed', { id });
                else if (x.idCheck.in_range === false && x.idCheck.range) bad('vmid', 'crCwVmidTenant', { start: x.idCheck.range[0], end: x.idCheck.range[1] });
            }
        }
        // pool, start order, tags and notes
        function crCwCheckPlace(f, bad) {
            if (f.pool && !CR_CW_POOL.test(f.pool)) bad('pool', 'required');
            ['startup_order', 'startup_up', 'startup_down'].forEach(k => {
                if (crCwTrim(f[k]) !== '' && !crCwWhole(f[k], 0, 1000000000)) bad(k, 'crCwWholeRange', { min: 0, max: 1000000000 });
            });
            if (f.tags.length > CR_CW_TAGS_MAX) bad('tags', 'crCwTagsMax', { n: CR_CW_TAGS_MAX });
            const badTag = f.tags.find(tg => !CR_CW_TAG.test(tg));
            if (badTag) bad('tags', 'crCwTagBad', { tag: badTag });
            if (f.description.length > CR_VC_DESC_MAX) bad('description', 'crVcErrDesc', { n: f.description.length, over: f.description.length - CR_VC_DESC_MAX });
        }

        // The checks of one step: [{field, msg, args}], the same rules the server has. x carries what
        // the wizard read (storages, ISOs, bridges, the answer about the typed ID)
        function crCwCheckVm(step, f, x) {
            const out = [];
            const bad = (field, msg, args) => out.push({ field, msg, args: args || {} });
            if (step === 'general') {
                crCwCheckId(f, x, bad);
                const name = crCwTrim(f.name);
                if (name && (!CR_VC_DNS.test(name) || name.length > 255)) bad('name', 'crVcErrName', { v: name });
                crCwCheckPlace(f, bad);
            }
            if (step === 'os') {
                if (f.cd_mode === 'iso' && !f.iso) bad('iso', 'crCwIsoRequired');
                if (CR_CW_WIN_DRIVERS.includes(f.ostype) && f.virtio_cd && !f.virtio_iso) bad('virtio_iso', 'required');
            }
            if (step === 'system') {
                const names = (x.storages || []).map(s => s.storage);
                if (x.storagesOk && f.bios === 'ovmf' && f.efi_disk && f.efi_storage && !names.includes(f.efi_storage)) bad('efi_storage', 'required');
                if (x.storagesOk && f.tpm && f.tpm_storage && !names.includes(f.tpm_storage)) bad('tpm_storage', 'required');
            }
            if (step === 'disks') {
                const names = (x.storages || []).map(s => s.storage);
                if (x.storagesOk && !names.length) bad('storage', 'crCwNoDiskStorage', { node: f.node });
                const slots = crCwSlots(f.disks, x.drivers);
                f.disks.forEach((d, i) => {
                    const fld = (k) => crCwDiskField(i, k);
                    if (!slots[i]) bad(fld('type'), 'crCwNoSlot', { bus: CR_CW_BUS_NAME[d.type] });
                    if (x.storagesOk && names.length && !names.includes(d.storage)) bad(fld('storage'), 'required');
                    if (x.storagesFailed && !crCwTrim(d.storage)) bad(fld('storage'), 'required');
                    if (d.kind === 'import') {
                        if (!CR_CW_IMPORT.test(d.import_from || '')) bad(fld('import_from'), 'crCwImportRequired');
                    } else if (!CR_CW_SIZE.test(crCwTrim(d.size)) || Number(d.size) < 0.001) {
                        bad(fld('size'), 'diskSizeInvalid');
                    }
                    CR_CW_LIMITS.forEach(k => {
                        const v = crCwTrim(d[k]);
                        const top = crCwTrim(d[`${k}_max`]);
                        const iops = k.startsWith('iops');
                        const ok = (s) => (iops ? crCwWhole(s, 10, 999999999) : CR_CW_MBPS.test(s) && Number(s) >= 1 && Number(s) < 1e7);
                        if (v !== '' && !ok(v)) bad(fld(k), iops ? 'crCwWholeMin' : 'crCwLimitBad', { min: iops ? 10 : 1 });
                        if (top !== '' && (v === '' || !ok(top) || Number(top) < Number(v))) bad(fld(`${k}_max`), 'crCwBurstNeedsLimit');
                    });
                });
            }
            if (step === 'cpu') {
                if (!crCwWhole(f.sockets, 1)) bad('sockets', 'crCwWholeMin', { min: 1 });
                if (!crCwWhole(f.cores, 1)) bad('cores', 'crCwWholeMin', { min: 1 });
                if (!CR_CW_CPU_TYPE.test(f.cpu || '')) bad('cpu', 'required');
                const total = crCwWhole(f.sockets, 1) && crCwWhole(f.cores, 1) ? Number(f.sockets) * Number(f.cores) : null;
                if (crCwTrim(f.vcpus) !== '' && total && !crCwWhole(f.vcpus, 1, total)) bad('vcpus', 'crCwWholeRange', { min: 1, max: total });
                const lim = crCwTrim(f.cpulimit);
                if (lim !== '' && !(CR_CW_CPU_LIMIT.test(lim) && Number(lim) <= 128)) bad('cpulimit', 'crCwNumberRange', { min: 0, max: 128 });
                if (crCwTrim(f.cpuunits) !== '' && !crCwWhole(f.cpuunits, 1, 10000)) bad('cpuunits', 'crCwWholeRange', { min: 1, max: 10000 });
                const aff = crCwTrim(f.cpu_affinity);
                if (aff !== '' && !x.rootRefused) {
                    const ok = CR_CW_CPUSET.test(aff) && aff.split(',').every(p => {
                        const [lo, hi] = p.split('-');
                        return Number(lo) <= Number(hi === undefined ? lo : hi) && Number(hi === undefined ? lo : hi) < 8192;
                    });
                    if (!ok) bad('cpu_affinity', 'crCwAffinityBad');
                }
            }
            if (step === 'memory') {
                if (!crCwWhole(f.memory, 16)) bad('memory', 'crCwMemoryMin');
                const min = crCwTrim(f.min_memory);
                if (f.ballooning && min !== '') {
                    if (!crCwWhole(min, 0)) bad('min_memory', 'crCwWholeMin', { min: 0 });
                    else if (crCwWhole(f.memory, 16) && Number(min) > Number(f.memory)) bad('min_memory', 'minMemoryAboveMemory');
                }
                // the shares go out only with a minimum below the memory (crCwVmBody), the field is off otherwise
                const sent = f.ballooning && min !== '' && crCwWhole(min, 0) && Number(min) < Number(f.memory);
                if (sent && crCwTrim(f.shares) !== '' && !crCwWhole(f.shares, 0, 50000)) bad('shares', 'crCwWholeRange', { min: 0, max: 50000 });
            }
            if (step === 'network' && !f.net_none) {
                const names = (x.bridges || []).map(b => b.iface);
                if (!f.net_bridge || (x.bridgesOk && !names.includes(f.net_bridge))) bad('net_bridge', 'crCwBridgeRequired');
                if (crCwTrim(f.net_tag) !== '' && !crCwWhole(f.net_tag, 1, 4094)) bad('net_tag', 'vlanTagInvalid');
                const mac = crCwTrim(f.net_macaddr);
                if (mac && (!CR_CW_MAC.test(mac) || mac === '00:00:00:00:00:00')) bad('net_macaddr', 'macAddressInvalid');
                const rate = crCwTrim(f.net_rate);
                if (rate !== '' && !CR_CW_MBPS.test(rate)) bad('net_rate', 'rateInvalid');
                if (f.net_model === 'virtio') {
                    const mtu = crCwTrim(f.net_mtu);
                    if (mtu !== '' && !(mtu === '1' || crCwWhole(mtu, 576, 65520))) bad('net_mtu', 'crCwMtuVm');
                    if (crCwTrim(f.net_queues) !== '' && !crCwWhole(f.net_queues, 1, 64)) bad('net_queues', 'crCwWholeRange', { min: 1, max: 64 });
                }
            }
            return out;
        }

        // --- a container ---------------------------------------------------------------------------

        // the root disk (disks[0]) and each mount point: a new volume of a container
        let crCwMpSeq = 0;
        function crCwNewVol(over) {
            return {
                id: `v${++crCwMpSeq}`, kind: 'new', storage: '', size: '8', path: '', backup: true, ro: false, quota: false, acl: '',
                mountoptions: [], replicate: true, keepattrs: false, idmap: '', ...(over || {}),
            };
        }

        function crCwCtStart(node) {
            return {
                node: node || '', vmid: '', hostname: '',
                password: '', password_again: '', ssh_public_keys: '',
                unprivileged: true, nesting: true, keyctl: false, fuse: false, mknod: false, mount_nfs: false, mount_cifs: false,
                pool: '', ha_enabled: false, ha_group: '',
                onboot: false, startup_order: '', startup_up: '', startup_down: '', tags: [], description: '', protection: false,
                tmpl_storage: '', template: '', all_arch: false,
                disks: [crCwNewVol()],
                cores: '1', cpulimit: '', cpuunits: '',
                memory: 512, swap: 512,
                net_name: 'eth0', net_bridge: '', net_tag: '', net_firewall: true, net_macaddr: '',
                net_ip_type: 'dhcp', net_ip: '', net_gw: '', net_ip6_type: 'static', net_ip6: '', net_gw6: '',
                net_disconnected: false, net_mtu: '', net_rate: '', net_host_managed: false,
                dns_domain: '', dns_servers: '',
                start: false,
            };
        }

        // the body field of a container volume's option: the rootfs is flat (storage, disk_size, rootfs_quota),
        // the mount points in additional_disks
        function crCwCtField(i, key) {
            if (i === 0) return key === 'storage' ? 'storage' : key === 'size' ? 'disk_size' : `rootfs_${key}`;
            return `additional_disks[${i - 1}].${key}`;
        }

        // the first /mnt/dataN no mount point has
        function crCwFreePath(disks) {
            const used = new Set(disks.slice(1).map(d => crCwTrim(d.path).replace(/\/+$/, '')));
            let n = 0;
            while (used.has(`/mnt/data${n}`)) n++;
            return `/mnt/data${n}`;
        }

        const crCwZfs = (rows, name) => ['zfs', 'zfspool'].includes(((rows || []).find(s => s.storage === name) || {}).type);

        // the options of a volume the body takes; a quota where PVE has none for it is left out
        function crCwVolOpts(d, root, f, x) {
            const o = {};
            if (!root && d.ro) o.ro = true;
            if (d.quota && !f.unprivileged && !crCwZfs(x.storages, d.storage)) o.quota = true;
            if (d.acl === '1' || d.acl === '0') o.acl = d.acl;
            const allowed = root ? CR_CW_ROOTFS_OPTS : CR_CW_MOUNT_OPTS;
            const opts = allowed.filter(m => d.mountoptions.includes(m));
            if (opts.length) o.mountoptions = opts;
            if (!d.replicate) o.replicate = false;
            return o;
        }

        // the request body of POST .../lxc (and its preview); the password check field stays here
        function crCwCtBody(f, x) {
            const b = { vmid: crCwNum(f.vmid) };
            if (crCwTrim(f.hostname)) b.hostname = crCwTrim(f.hostname);
            crCwPlaceBody(b, f, x);
            b.template = f.template;
            if (f.password) b.password = f.password;
            if (crCwTrim(f.ssh_public_keys)) b.ssh_public_keys = crCwTrim(f.ssh_public_keys);
            b.unprivileged = !!f.unprivileged;
            // nesting, keyctl and mknod are an unprivileged container's, a mount a privileged one's;
            // after a refusal for want of root@pam none of the flags only root@pam may set goes out
            b.nesting = !!(f.unprivileged && f.nesting);
            const root = !x.rootRefused;
            b.keyctl = root && !!(f.unprivileged && f.keyctl);
            b.fuse = root && !!f.fuse;
            b.mknod = root && !!(f.unprivileged && f.mknod);
            const mount = [f.mount_nfs && 'nfs', f.mount_cifs && 'cifs'].filter(Boolean);
            if (root && !f.unprivileged && mount.length) b.mount = mount.join(';');
            const extra = [];
            f.disks.forEach((d, i) => {
                const opts = crCwVolOpts(d, i === 0, f, x);
                if (i === 0) {
                    b.storage = d.storage;
                    b.disk_size = crCwTrim(d.size);
                    Object.keys(opts).forEach(k => { b[`rootfs_${k}`] = opts[k]; });
                    return;
                }
                const mp = { storage: d.storage, size: crCwTrim(d.size), path: crCwTrim(d.path), backup: !!d.backup, ...opts };
                if (d.keepattrs) mp.keepattrs = true;
                if (crCwTrim(d.idmap)) mp.idmap = crCwTrim(d.idmap);
                extra.push(mp);
            });
            if (extra.length) b.additional_disks = extra;
            b.cores = crCwNum(f.cores);
            ['cpulimit', 'cpuunits'].forEach(k => { if (crCwTrim(f[k]) !== '') b[k] = crCwTrim(f[k]); });
            b.memory = crCwNum(f.memory);
            b.swap = crCwNum(f.swap);
            b.net_name = crCwTrim(f.net_name);
            b.net_bridge = f.net_bridge;
            b.net_firewall = !!f.net_firewall;
            // static with no address: no IP configuration (the server never gets 'manual')
            b.net_ip_type = f.net_ip_type;
            if (f.net_ip_type === 'static' && crCwTrim(f.net_ip)) {
                b.net_ip = crCwTrim(f.net_ip);
                if (crCwTrim(f.net_gw)) b.net_gw = crCwTrim(f.net_gw);
            }
            b.net_ip6_type = f.net_ip6_type;
            if (f.net_ip6_type === 'static' && crCwTrim(f.net_ip6)) {
                b.net_ip6 = crCwTrim(f.net_ip6);
                if (crCwTrim(f.net_gw6)) b.net_gw6 = crCwTrim(f.net_gw6);
            }
            if (crCwTrim(f.net_tag) !== '') b.net_tag = crCwNum(f.net_tag);
            if (crCwTrim(f.net_macaddr) !== '') b.net_macaddr = crCwTrim(f.net_macaddr);
            b.net_disconnected = !!f.net_disconnected;
            if (crCwTrim(f.net_mtu) !== '') b.net_mtu = crCwNum(f.net_mtu);
            if (crCwTrim(f.net_rate) !== '') b.net_rate = crCwTrim(f.net_rate);
            if (f.net_host_managed) b.net_host_managed = true;
            const domains = crCwTrim(f.dns_domain).split(/\s+/).filter(Boolean);
            if (domains.length) b.dns_domain = domains.join(' ');
            const servers = crCwTrim(f.dns_servers).split(/[;,\s]+/).filter(Boolean);
            if (servers.length) b.dns_servers = servers.join(' ');
            b.start = !!f.start;
            return b;
        }

        // IPv4 and IPv6 as Python's ipaddress reads them: no leading zero in IPv4, eight groups or '::'
        const crCwIp4 = (v) => /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(String(v));
        function crCwIp6(v) {
            const s = String(v);
            if (!/^[0-9a-f:.]+$/i.test(s) || (s.match(/::/g) || []).length > 1 || s.includes(':::')) return false;
            const halves = s.split('::').map(h => (h === '' ? [] : h.split(':')));
            const last = halves[halves.length - 1];
            let n = halves.reduce((c, h) => c + h.length, 0);
            if (last.length && last[last.length - 1].includes('.')) {
                if (!crCwIp4(last.pop())) return false;
                n += 1;
            }
            if (!halves.every(h => h.every(g => /^[0-9a-f]{1,4}$/i.test(g)))) return false;
            return halves.length === 2 ? n <= 7 : n === 8;
        }
        function crCwCidr(v, ver) {
            const [addr, len, more] = crCwTrim(v).split('/');
            if (more !== undefined || len === undefined || !/^\d{1,3}$/.test(len)) return false;
            return ver === 4 ? crCwIp4(addr) && Number(len) <= 32 : crCwIp6(addr) && Number(len) <= 128;
        }
        // a name server: IPv4, IPv6, or a link-local IPv6 with its interface (fe80::1%eth0)
        function crCwNameserver(v) {
            const [addr, scope, more] = String(v).split('%');
            if (scope === undefined) return crCwIp4(addr) || crCwIp6(addr);
            return more === undefined && scope !== '' && /^fe[89ab]/i.test(addr) && crCwIp6(addr);
        }

        // the architecture of a template, where its name says one PVE knows
        function crCwTplArch(volid) {
            const m = CR_CW_TPL_ARCH.exec(String(volid || ''));
            return m && CR_CW_TPL_ARCHES.includes(m[1]) ? m[1] : '';
        }

        function crCwCheckCt(step, f, x) {
            const out = [];
            const bad = (field, msg, args) => out.push({ field, msg, args: args || {} });
            if (step === 'general') {
                crCwCheckId(f, x, bad);
                const name = crCwTrim(f.hostname);
                if (name && (!CR_VC_DNS.test(name) || name.length > 255)) bad('hostname', 'crCwHostnameBad');
                // in characters as the server counts them: an emoji is two UTF-16 units
                if (f.password && [...f.password].length < 5) bad('password', 'ctPasswordTooShort');
                else if (f.password !== f.password_again) bad('password_again', 'passwordsDoNotMatch');
                const keys = f.ssh_public_keys || '';
                if (new TextEncoder().encode(keys).length > CR_CW_KEYS_MAX) bad('ssh_public_keys', 'crCwSshKeysMax');
                else {
                    const n = keys.split(/\r\n|\r|\n/).findIndex(l => crCwTrim(l) && !CR_CW_SSH_KEY.test(crCwTrim(l)));
                    if (n >= 0) bad('ssh_public_keys', 'crCwSshKeyBad', { n: n + 1 });
                }
                if (!f.password && !crCwTrim(keys)) bad('password', 'ctCredentialRequired');
                crCwCheckPlace(f, bad);
            }
            if (step === 'template' && !f.template) bad('template', 'ctTemplateRequired');
            if (step === 'disks') {
                const names = (x.storages || []).map(s => s.storage);
                if (x.storagesOk && !names.length) bad('storage', 'crCwNoCtStorage', { node: f.node });
                const seen = new Set();
                f.disks.forEach((d, i) => {
                    const fld = (k) => crCwCtField(i, k);
                    if (x.storagesOk && names.length && !names.includes(d.storage)) bad(fld('storage'), 'required');
                    if (x.storagesFailed && !crCwTrim(d.storage)) bad(fld('storage'), 'required');
                    if (!CR_CW_SIZE.test(crCwTrim(d.size)) || Number(d.size) < 0.001) bad(fld('size'), 'diskSizeInvalid');
                    if (i === 0) return;
                    // pve-lxc-mp-string: absolute, no comma, no /./ or /../ in it
                    const path = crCwTrim(d.path);
                    if (!path.startsWith('/') || path.includes(',') || /\/\.\.?(?:\/|$)/.test(path)) bad(fld('path'), 'mountPointPathInvalid');
                    else if (seen.has(path.replace(/\/+$/, ''))) bad(fld('path'), 'crCwMpPathTwice');
                    seen.add(path.replace(/\/+$/, ''));
                    if (crCwTrim(d.idmap) && !CR_CW_IDMAP.test(crCwTrim(d.idmap))) bad(fld('idmap'), 'mountPointIdmapInvalid');
                });
            }
            if (step === 'cpu') {
                if (!crCwWhole(f.cores, 1, 8192)) bad('cores', 'crCwWholeRange', { min: 1, max: 8192 });
                const lim = crCwTrim(f.cpulimit);
                if (lim !== '' && !(CR_CW_CPU_LIMIT.test(lim) && Number(lim) <= 8192)) bad('cpulimit', 'crCwNumberRange', { min: 0, max: 8192 });
                if (crCwTrim(f.cpuunits) !== '' && !crCwWhole(f.cpuunits, 1, 10000)) bad('cpuunits', 'crCwWholeRange', { min: 1, max: 10000 });
            }
            if (step === 'memory') {
                if (!crCwWhole(f.memory, 16)) bad('memory', 'crCwMemoryMin');
                if (!crCwWhole(f.swap, 0)) bad('swap', 'crCwWholeMin', { min: 0 });
            }
            if (step === 'network') {
                if (!CR_CW_CT_NIC.test(crCwTrim(f.net_name))) bad('net_name', 'crCwNicNameBad');
                const names = (x.bridges || []).map(b => b.iface);
                if (!f.net_bridge || (x.bridgesOk && !names.includes(f.net_bridge))) bad('net_bridge', 'crCwBridgeRequired');
                if (crCwTrim(f.net_tag) !== '' && !crCwWhole(f.net_tag, 1, 4094)) bad('net_tag', 'vlanTagInvalid');
                const mac = crCwTrim(f.net_macaddr);
                if (mac && (!CR_CW_MAC.test(mac) || mac === '00:00:00:00:00:00')) bad('net_macaddr', 'macAddressInvalid');
                [[4, 'net_ip_type', 'net_ip', 'net_gw', 'ipv4CidrInvalid', 'ipv4GwInvalid', crCwIp4],
                 [6, 'net_ip6_type', 'net_ip6', 'net_gw6', 'ipv6CidrInvalid', 'ipv6GwInvalid', crCwIp6]].forEach(([ver, mode, ip, gw, ipMsg, gwMsg, isIp]) => {
                    if (f[mode] !== 'static') return;
                    const a = crCwTrim(f[ip]);
                    const g = crCwTrim(f[gw]);
                    if (a && !crCwCidr(a, ver)) bad(ip, ipMsg);
                    if (g && !isIp(g)) bad(gw, gwMsg);
                    else if (g && !a) bad(gw, 'crCwGwNeedsIp');
                });
                const mtu = crCwTrim(f.net_mtu);
                if (mtu !== '' && !crCwWhole(mtu, 64, 65535)) bad('net_mtu', 'mtuInvalid', { min: 64, max: 65535 });
                if (crCwTrim(f.net_rate) !== '' && !CR_CW_NUMBER.test(crCwTrim(f.net_rate))) bad('net_rate', 'rateInvalid');
                if (f.net_host_managed && f.net_ip6_type === 'slaac' && !f.net_disconnected) bad('net_host_managed', 'crCwHostManagedSlaac');
            }
            if (step === 'dns') {
                const domain = crCwTrim(f.dns_domain).split(/\s+/).filter(Boolean);
                if (domain.some(d => !CR_VC_DNS.test(d) || d.length > 255)) bad('dns_domain', 'crCwDnsDomainBad');
                const wrong = crCwTrim(f.dns_servers).split(/[;,\s]+/).filter(Boolean).find(s => !crCwNameserver(s));
                if (wrong) bad('dns_servers', 'crCwDnsServerBad', { v: wrong });
            }
            return out;
        }

        // one request of the wizard: {ok, status, data, error, code}
        // LW Dec 2026 - opts.ctrl cancels the call, opts.ms is a deadline over the request and its body
        // both: a body that stalls is no answer (timedOut), not an answer without JSON
        async function crCwCall(getAuthHeaders, method, path, body, opts) {
            const ctrl = opts && (opts.ctrl || (opts.ms ? new AbortController() : null));
            const timer = ctrl && opts.ms ? setTimeout(() => ctrl.abort(), opts.ms) : null;
            try {
                const res = await fetch(`${API_URL}${path}`, {
                    method, credentials: 'include', signal: ctrl ? ctrl.signal : undefined,
                    headers: { ...getAuthHeaders(), ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
                    body: body !== undefined ? JSON.stringify(body) : undefined,
                });
                const data = await res.json().catch(e => { if (e && e.name === 'AbortError') throw e; return null; });
                const said = !!data && typeof data === 'object' && !Array.isArray(data);
                return { ok: res.ok, status: res.status, data, error: said ? PegaProxApiErrors.said(data, '') : '', code: said && typeof data.code === 'string' ? data.code : '' };
            } catch (e) {
                return { ok: false, status: 0, data: null, error: '', code: '', timedOut: !!(e && e.name === 'AbortError') };
            } finally {
                if (timer) clearTimeout(timer);
            }
        }

        const crCwGib = (bytes) => Math.round((Number(bytes) || 0) / CR_CW_GIB * 10) / 10;
        const crCwBase = (cid, node) => `/clusters/${encodeURIComponent(cid)}/nodes/${encodeURIComponent(node)}`;

        // the reads of one node, again on a node change; an answer of a node left meanwhile is dropped
        function useCrCwNode(getAuthHeaders, clusterId, node, kind) {
            const [rd, setRd] = useState({});
            const tok = useRef(0);
            const list = (key, path, filter) => {
                const my = tok.current;
                setRd(r => ({ ...r, [key]: { state: 'loading', rows: (r[key] && r[key].rows) || [] } }));
                crCwCall(getAuthHeaders, 'GET', path).then(r => {
                    if (tok.current !== my) return;
                    const ok = r.ok && Array.isArray(r.data);
                    const rows = ok ? r.data.filter(x => x && typeof x === 'object').filter(filter || (() => true)) : [];
                    setRd(prev => ({ ...prev, [key]: { state: ok ? 'ok' : 'error', rows, error: r.error } }));
                });
            };
            const base = node ? crCwBase(clusterId, node) : '';
            const reads = kind === 'qemu' ? {
                storages: () => list('storages', `${base}/storage?content=images`, s => !s.select_existing),
                isoStorages: () => list('isoStorages', `${base}/storage?content=iso`),
                isos: () => list('isos', `${base}/isos`, s => typeof s.volid === 'string'),
                imports: () => list('imports', `${base}/storage?content=import`),
                bridges: () => list('bridges', `${base}/networks`, b => typeof b.iface === 'string'),
            } : {
                storages: () => list('storages', `${base}/storage?content=rootdir`, s => !s.select_existing),
                tmplStorages: () => list('tmplStorages', `${base}/storage?content=vztmpl`),
                bridges: () => list('bridges', `${base}/networks`, b => typeof b.iface === 'string'),
            };
            useEffect(() => {
                tok.current++;
                setRd({});
                if (!node) return;
                Object.keys(reads).forEach(k => reads[k]());
            }, [clusterId, node]);
            const images = (storage) => list(`img:${storage}`, `${base}/storage/${encodeURIComponent(storage)}/content?content=import`,
                (c) => typeof c.volid === 'string' && CR_CW_IMPORT.test(c.volid));
            const templates = (storage) => list(`tpl:${storage}`, `${base}/storage/${encodeURIComponent(storage)}/content?content=vztmpl`,
                (c) => typeof c.volid === 'string' && c.volid.startsWith(`${storage}:`));
            return { rd, reload: (k) => reads[k] && reads[k](), images, templates };
        }

        const crCwRows = (x) => (x && x.state === 'ok' ? x.rows : []);

        // --- small parts ---------------------------------------------------------------------------

        // a fold of advanced options, held by the wizard so it keeps its state across steps and follows
        // the Advanced switch; alert opens it while it holds a marked field
        function CrCwFold({ id, title, count, alert, open, onToggle, onOpen, children }) {
            const shown = open || alert;
            // opened for a marked field, it stays open once the field is fixed
            useEffect(() => { if (alert && !open && onOpen) onOpen(); }, [alert]);
            return (
                <div className="cr-vc-adv" data-cr-cw-fold={id} data-open={shown ? '1' : '0'}>
                    <button type="button" className="cr-vc-fold cr-vc-adv-head" aria-expanded={shown} onClick={onToggle}>
                        {shown ? <Icons.ChevronDown className="w-3.5 h-3.5" /> : <Icons.ChevronRight className="w-3.5 h-3.5" />}
                        <span>{title}</span>
                        {count > 0 && <span className="cr-vc-chip">{count}</span>}
                    </button>
                    {shown && <div className="cr-vc-adv-body">{children}</div>}
                </div>
            );
        }

        // the tip of the kit, kept inside the scrolling body of the wizard: it opens below (above where there
        // is no room below) and moves sideways where its edge would be cut off
        let crCwTipSeq = 0;
        function CrCwTip({ text, label }) {
            const id = useMemo(() => `cr-cw-tip-${++crCwTipSeq}`, []);
            const ref = useRef(null);
            const place = () => {
                const el = ref.current;
                const tip = el && el.querySelector('.cr-vc-tip-text');
                const box = el && el.closest('.cr-sb-dbody');
                if (!tip || !box) return;
                Object.assign(tip.style, { top: 'calc(100% + 6px)', bottom: 'auto', transform: '' });
                const b = box.getBoundingClientRect();
                let r = tip.getBoundingClientRect();
                if (r.bottom > b.bottom - 4 && el.getBoundingClientRect().top - b.top > r.height + 12) {
                    Object.assign(tip.style, { top: 'auto', bottom: 'calc(100% + 6px)' });
                    r = tip.getBoundingClientRect();
                }
                let dx = 0;
                if (r.left < b.left + 8) dx = b.left + 8 - r.left;
                else if (r.right > b.right - 8) dx = b.right - 8 - r.right;
                if (dx) tip.style.transform = `translateX(calc(-50% + ${Math.round(dx)}px))`;
            };
            return (
                <span className="cr-vc-tip" ref={ref} onMouseEnter={place} onFocus={place}>
                    <button type="button" className="cr-vc-tip-btn" aria-label={label} aria-describedby={id}><Icons.Info className="w-3.5 h-3.5" /></button>
                    <span role="tooltip" id={id} className="cr-vc-tip-text">{text}</span>
                </span>
            );
        }

        // an on/off switch of the kit with the wizard's field hook (hook: more data-* for the input)
        function CrCwToggle({ field, checked, onChange, label, tip, disabled, hook }) {
            const id = `cr-cw-${field.replace(/[^A-Za-z0-9_-]/g, '-')}`;
            return (
                <div className="cr-vc-toggle">
                    <label className="cr-vc-switch" htmlFor={id}>
                        <input id={id} data-cr-cw-field={field} type="checkbox" role="switch" checked={!!checked} disabled={disabled}
                            onChange={(e) => onChange(e.target.checked)} {...(hook || {})} />
                        <span className="cr-vc-switch-track" aria-hidden="true"><span className="cr-vc-switch-thumb"></span></span>
                        <span className="cr-vc-switch-label">{label}</span>
                    </label>
                    {tip && <CrCwTip label={label} text={tip} />}
                </div>
            );
        }

        // label, control, hint and the field's error line; group: the control is a group, no input to label
        const crCwFieldId = (field) => `cr-cw-${field.replace(/[^A-Za-z0-9_-]/g, '-')}`;

        function CrCwF({ w, field, label, tip, hint, children, wide, group }) {
            const msg = w.err(field);
            return (
                <CrVcField label={label} htmlFor={group ? undefined : w.id(field)} wide={wide} hint={hint}
                    tip={tip ? <CrCwTip label={label} text={tip} /> : undefined}>
                    {children}
                    {msg && <p id={`${w.id(field)}-err`} className="cr-vc-error" role="alert" data-cr-cw-error={field}>{msg}</p>}
                </CrVcField>
            );
        }

        // a few short exclusive choices as the kit's segmented control, as high as a field beside it
        function CrCwSeg({ field, value, options, onPick, label }) {
            return (
                <div className="cr-seg cr-cw-seg" role="radiogroup" aria-label={label} data-cr-cw-field={field}>
                    {options.map(o => (
                        <button key={o.v} type="button" role="radio" aria-checked={value === o.v} disabled={o.disabled}
                            data-cr-cw-choice={o.v} className={value === o.v ? 'active' : undefined} onClick={() => onPick(o.v)}>
                            {o.label}
                        </button>
                    ))}
                </div>
            );
        }

        // exclusive choices with a line that says what each one is, as the kit's choice tiles
        function CrCwChoice({ field, value, options, onPick, label, disabled }) {
            return (
                <div className="cr-vc-choice cr-cw-choice" role="radiogroup" aria-label={label} data-cr-cw-field={field}>
                    {options.map(o => (
                        <button key={o.v} type="button" role="radio" aria-checked={value === o.v} disabled={disabled || o.disabled}
                            data-cr-cw-choice={o.v} className={`cr-vc-choice-btn${value === o.v ? ' cr-vc-choice-on' : ''}`}
                            onClick={() => onPick(o.v)}>
                            <strong>{o.label}</strong>{o.desc && <span>{o.desc}</span>}
                        </button>
                    ))}
                </div>
            );
        }

        // the Tags card of the new guest, as the VM config has it: chips, an input (Enter adds) and the
        // cluster's tags as suggestions
        function CrCwTags({ w }) {
            const { t, f } = w;
            const [text, setText] = useState('');
            const [bad, setBad] = useState('');
            const [suggest, setSuggest] = useState(false);
            const add = (raw) => {
                const v = crCwTrim(raw);
                if (!v) return;
                if (!CR_CW_TAG.test(v)) { setBad(crCwT(t, 'crCwTagBad', { tag: v })); return; }
                setBad('');
                if (!f.tags.includes(v)) w.set('tags', [...f.tags, v]);
                setText('');
            };
            const offered = (w.clusterTags || []).map(c => c && c.name).filter(n => typeof n === 'string' && n && !f.tags.includes(n)
                && (!text || n.toLowerCase().includes(text.toLowerCase())));
            const open = suggest && offered.length > 0;
            const msg = bad || w.err('tags');
            return (
                <CrVcSection id="tags" title={t('tags')}>
                    <div className="cr-vc-tags" data-cr-cw-tags="">
                        {f.tags.map(tag => (
                            <span key={tag} className="cr-vc-tag" data-cr-cw-tag={tag}>
                                {tag}
                                <button type="button" className="cr-vc-tag-x" aria-label={`${t('crVcTagRemove')} ${tag}`}
                                    onClick={() => w.set('tags', f.tags.filter(x => x !== tag))}><Icons.X className="w-3 h-3" /></button>
                            </span>
                        ))}
                        <span className="cr-vc-tag-add">
                            <input id={w.id('tags')} data-cr-cw-field="tags" className={`cr-input${msg ? ' cr-vc-invalid' : ''}`} value={text}
                                placeholder={t('crVcTagAdd')} autoComplete="off" spellCheck={false} aria-label={t('tags')} aria-invalid={msg ? 'true' : undefined}
                                role="combobox" aria-expanded={open} aria-autocomplete="list"
                                onChange={(e) => { setText(e.target.value); setBad(''); setSuggest(true); }}
                                onFocus={() => setSuggest(true)} onBlur={() => setTimeout(() => setSuggest(false), 150)}
                                onKeyDown={(e) => {
                                    if (e.key === 'Enter') { e.preventDefault(); add(text); }
                                    // the open list closes first, the next Escape closes the dialog
                                    if (e.key === 'Escape' && open) { e.preventDefault(); e.stopPropagation(); setSuggest(false); }
                                }} />
                            {open && (
                                <span className="cr-vc-suggest" role="listbox" data-cr-cw-suggest="">
                                    {offered.slice(0, 30).map(n => (
                                        <button key={n} type="button" role="option" aria-selected="false" className="cr-menu-item"
                                            onMouseDown={(e) => { e.preventDefault(); add(n); }}>{n}</button>
                                    ))}
                                </span>
                            )}
                        </span>
                    </div>
                    {msg && <p id={`${crCwFieldId('tags')}-err`} className="cr-vc-error" role="alert" data-cr-cw-error="tags">{msg}</p>}
                </CrVcSection>
            );
        }

        // the Notes card, the description of the guest with its count as the VM config has it
        function CrCwNotes({ w }) {
            const { t, f } = w;
            const msg = w.err('description');
            return (
                <CrVcSection id="notes" title={t('crCwNotes')}>
                    <textarea id={w.id('description')} {...w.ctl('description', 'cr-vc-textarea cr-cw-notes')} rows={3} value={f.description}
                        aria-label={t('crCwNotes')} onChange={(e) => w.set('description', e.target.value)} />
                    <div className="cr-vc-count">{crCwT(t, 'crVcDescCount', { n: f.description.length, max: CR_VC_DESC_MAX })}</div>
                    {msg && <p id={`${crCwFieldId('description')}-err`} className="cr-vc-error" role="alert" data-cr-cw-error="description">{msg}</p>}
                </CrVcSection>
            );
        }

        // a storage select, "name (N GiB free)": the free space is in the option, no bar under the select
        function CrCwStorage({ w, field, value, rows, onPick, label, size }) {
            const { t } = w;
            // LW Dec 2026 - an unread list (a 403 for a caller without storage.view) is typed in, as the
            // bridge is: the create takes a storage the list does not show, and PVE checks it
            if (w.rd.storages && w.rd.storages.state === 'error') {
                return (
                    <CrCwF w={w} field={field} label={label}>
                        <input id={w.id(field)} {...w.ctl(field, 'cr-input cr-vc-input cr-mono')} value={value || ''} spellCheck={false}
                            autoComplete="off" placeholder="local-lvm" data-cr-cw-storage-typed="" onChange={(e) => onPick(e.target.value.trim())} />
                    </CrCwF>
                );
            }
            const row = rows.find(s => s.storage === value);
            const free = row ? crCwGib(row.avail) : null;
            const over = row && size && CR_CW_SIZE.test(crCwTrim(size)) && Number(size) > free;
            return (
                <CrCwF w={w} field={field} label={label}
                    hint={over ? crCwT(t, 'crCwSizeOverFree', { storage: value }) : undefined}>
                    <select id={w.id(field)} {...w.ctl(field, 'cr-select cr-vc-input')} value={value} onChange={(e) => onPick(e.target.value)}>
                        {!row && <option value="">{t('crCwPick')}</option>}
                        {rows.map(s => (
                            <option key={s.storage} value={s.storage}>
                                {`${s.storage} (${crCwT(t, 'crCwFree', { n: crCwGib(s.avail) })})`}
                            </option>
                        ))}
                    </select>
                </CrCwF>
            );
        }

        function CrCwFormat({ w, field, storage, value, rows, onPick }) {
            const { t } = w;
            const info = crCwFormats(rows, storage);
            return (
                <CrCwF w={w} field={field} label={t('crCwFormat')}>
                    <select id={w.id(field)} {...w.ctl(field, 'cr-select cr-vc-input')} value={info ? crCwFormat(rows, storage, value) : ''}
                        disabled={!info || info.list.length <= 1} onChange={(e) => onPick(e.target.value)}>
                        {!info && <option value="">{t('crCwFormatStorage')}</option>}
                        {info && info.list.map(x => <option key={x} value={x}>{CR_CW_FORMAT_NAME[x] || x}</option>)}
                    </select>
                </CrCwF>
            );
        }

        // --- a VM from a blueprint -----------------------------------------------------------------

        // the blueprints the account sees, to pick one from (read when the picker opens first)
        function CrCwBpPicker({ w }) {
            const { t } = w;
            const b = w.bp;
            const rows = b.list.rows.slice().sort((x, y) => crCompare(x.name || '', y.name || ''));
            return (
                <div className="cr-cw-bp" data-cr-cw-bp-list={b.list.state}>
                    <p className="cr-vc-hint">{t('crCwBpPickHint')}</p>
                    {(b.list.state === 'loading' || b.list.state === 'idle') && <CrNcState id="cw-bp" kind="loading" />}
                    {b.list.state === 'error' && <CrNcState id="cw-bp" kind="error" onRetry={b.reload}>{crFill(t('crBpReadFailed'), { reason: b.list.why })}</CrNcState>}
                    {b.list.state === 'ok' && !rows.length && <CrNcState id="cw-bp-empty" kind="info">{t('crCwBpNone')}</CrNcState>}
                    {rows.length > 0 && (
                        <div className="cr-cw-bp-rows" role="list">
                            {rows.map(r => {
                                const gone = !crBpIsTpl(r) && r.template_missing;
                                // the list item holds the button, which stays a button to a screen reader
                                return (
                                    <div key={r.id} className="cr-cw-bp-item" role="listitem">
                                        <button type="button" className="cr-cw-bp-row" disabled={gone}
                                            title={gone ? t('crBpImageGoneHint') : r.description || undefined} onClick={() => b.pick(r)} data-cr-cw-bp-pick={r.id}>
                                            <span className="cr-strong">{r.name}</span>
                                            <span className="cr-cw-bp-meta">{gone ? t('crBpImageGone') : `${crBpSourceText(r, t)} · ${crBpHw(r, t)}`}</span>
                                        </button>
                                    </div>
                                );
                            })}
                        </div>
                    )}
                    {b.manage && <button type="button" className="cr-vc-link" onClick={b.manage} data-cr-cw-bp-manage="">{t('crCwBpManage')}</button>}
                </div>
            );
        }

        const CR_CW_BP_STEPS = ['general', 'hardware', 'network', 'cloudinit', 'access', 'confirm'];
        const CR_CW_BP_STEP_WORD = { general: 'crCwStepGeneral', hardware: 'crBpGroupHw', network: 'crBpGroupNet', cloudinit: 'crBpGroupCi',
                                     access: 'crCwBpStepAccess', confirm: 'crCwStepConfirm' };

        // the step of a field of a blueprint deploy (one the checks or a refusal of the server name)
        function crCwBpStep(field) {
            if (['cluster_id', 'node', 'storage', 'template_vmid', 'name', 'vmid', 'tags'].includes(field)) return 'general';
            if (['cores', 'memory', 'disk_gb', 'cpu'].includes(field)) return 'hardware';
            if (field === 'nics' || /^nic\d/.test(field || '')) return 'network';
            if (['ciuser', 'sshkeys', 'ip_mode', 'nameserver', 'searchdomain', 'ciupgrade', 'ip', 'gw', 'password'].includes(field)) return 'cloudinit';
            if (/^ha_/.test(field || '') || field === 'pool' || field === 'access') return 'access';
            return '';
        }

        // the words of the settings a deploy changed, once each
        const crCwBpChangedWords = (keys, t) => [...new Set(keys.map(k => {
            const lock = CR_BP_DEP_KEYS[k] || k;
            return t((CR_BP_LOCKS.find(([l]) => l === lock) || [lock, lock])[1]);
        }))];

        function CrCwBpConfirm({ d, bp }) {
            const { t } = useTranslation();
            const e = d.eff;
            const access = [d.form.pool ? crFill(t('crCwBpPoolSum'), { pool: d.form.pool }) : '',
                            d.form.users.length ? `${d.form.users.join(', ')} (${t(CR_BP_ACCESS_WORD[d.form.level] || 'crBpAccOperate')})` : ''].filter(Boolean).join(' · ');
            const tiles = [
                ['node', t('crVcNode'), d.form.node || '-'], ['vmid', t('crVcVmId'), crBpBlank(d.form.vmid) ? t('crCwBpNextId') : d.form.vmid, 'num'],
                ['name', t('name'), d.form.name], ['storage', t('crBpFStorage'), d.form.storage || '-'],
                ['hw', t('crBpColHw'), crBpHw(e, t), 'num'], ['network', t('crCwStepNetwork'), crBpNet(e, t)],
                ['ip', t('crBpColIp'), t(CR_BP_IP_WORD[d.ipMode] || 'crBpIpDhcp')],
                ['ha', t('crBpGroupHa'), d.ha ? `${crFill(t('crCwBpHaSum'), { r: e.ha_max_restart, l: e.ha_max_relocate })}${e.ha_group ? ` · ${e.ha_group}` : ''}` : t('crBpHaOff')],
                ['access', t('crBpGroupAccess'), access || t('crCwBpAccessNone')],
            ];
            const words = crCwBpChangedWords(d.changed, t);
            return (
                <>
                    <CrVcSection id="summary" title={t('crCwSecSummary')}>
                        <div className="cr-vc-state cr-cw-sum" data-cr-cw-bp-summary="">
                            {tiles.map(([id, k, v, how]) => (
                                <div key={id} className="cr-vc-kv" data-cr-cw-tile={id}>
                                    <span>{k}</span>
                                    <strong className={how === 'num' ? 'cr-cw-num' : undefined} title={String(v)}>{v}</strong>
                                </div>
                            ))}
                        </div>
                        <p className="cr-vc-hint" data-cr-cw-bp-changed={d.changed.join(' ')}>
                            {words.length ? crFill(t('crCwBpChanged'), { name: bp.name, list: words.join(', ') }) : crFill(t('crCwBpUnchanged'), { name: bp.name })}
                        </p>
                    </CrVcSection>
                    {!d.tplSrc && <CrBpTemplateHint tpl={d.tpl} />}
                    <CrBpDeployNotes d={d} bp={bp} />
                    <div className="cr-cw-startrow">
                        <CrBpToggle checked={d.form.start && d.canStart} disabled={!d.canStart || d.busy} onChange={x => d.set('start', x)} label={t('crBpFStartNow')} data-cr-bp-dep="start" />
                        {!d.canStart && <p className="cr-vc-hint">{t('crBpNoStartPerm')}</p>}
                        {d.canStart && d.ha && d.form.start && <p className="cr-vc-hint">{t('crCwBpHaStarts')}</p>}
                    </div>
                </>
            );
        }

        // The wizard once a blueprint is picked: the steps of a deploy of it onto this cluster, filled from the
        // blueprint; a locked setting shows, unchanged. initial: {node, vmid, name} of the wizard so far.
        // onBack goes back to an empty VM, onOpenGuest(cid, guest) opens the guest a finished deploy made
        function CrCwBlueprint({ bp, clusterId, clusterName, authFetch, initial, onBack, onClose, onOpenGuest }) {
            const { t } = useTranslation();
            const { haReadOnly } = useAuth();
            const clusters = useMemo(() => [{ id: clusterId, name: clusterName || clusterId, cluster_type: 'proxmox' }], [clusterId, clusterName]);
            const d = crBpUseDeploy({ bp, clusters, clusterId, authFetch, t, onStarted: () => {}, initial });
            const [at, setAt] = useState(0);
            const [reached, setReached] = useState(0);
            const headRef = useRef(null);
            const rootRef = useRef(null);
            const sid = CR_CW_BP_STEPS[at];
            const bad = (step) => [...Object.keys(d.errs), ...Object.keys(d.ovErrs)].filter(k => crCwBpStep(k) === step);
            useEffect(() => {
                const box = rootRef.current && rootRef.current.closest('.cr-sb-dbody');
                if (box) box.scrollTop = 0;
                if (headRef.current) headRef.current.focus({ preventScroll: true });
                // HA and access read the cluster's HA groups, its pools and the accounts when their step opens
                if (sid === 'access') d.setWant({ ha: true, access: true });
            }, [at]);
            // a refusal of the server opens the step of the field it names
            useEffect(() => {
                const step = d.server && d.server.field ? crCwBpStep(d.server.field) : '';
                if (step) setAt(CR_CW_BP_STEPS.indexOf(step));
            }, [d.server]);
            // a step after one with an error: that one opens and says what is wrong
            const go = (n) => {
                if (d.busy || n === at) return;
                const first = n > at ? CR_CW_BP_STEPS.slice(0, n).find(x => bad(x).length) : null;
                if (first) {
                    d.touch();
                    setAt(CR_CW_BP_STEPS.indexOf(first));
                    return;
                }
                setAt(n);
                setReached(r => Math.max(r, n));
            };
            const deploy = () => {
                const first = CR_CW_BP_STEPS.find(x => bad(x).length);
                if (first) {
                    d.touch();
                    setAt(CR_CW_BP_STEPS.indexOf(first));
                    return;
                }
                d.go();
            };
            const label = (x) => t(CR_CW_BP_STEP_WORD[x]);
            const n = bad(sid).length;
            const why = d.dep ? '' : d.tried && n ? crCwT(t, 'crCwWhyFields', { n }) : haReadOnly && sid === 'confirm' ? t('crBpStandby') : '';
            const views = {
                general: (
                    <>
                        <CrVcSection id="bp" title={t('crCwBpSec')}
                            aside={<button type="button" className="cr-vc-link" onClick={onBack} disabled={d.busy} data-cr-cw-bp-leave="">{t('crCwBpLeave')}</button>}>
                            <p className="cr-cw-bp-picked" data-cr-cw-bp-picked={bp.id}>
                                <span className="cr-strong">{bp.name}</span>
                                <span className="cr-cw-bp-meta">{`${crBpSourceText(bp, t)} · ${crBpHw(bp, t)}`}</span>
                            </p>
                            {bp.description && <p className="cr-vc-hint">{bp.description}</p>}
                            {Array.isArray(bp.locked) && bp.locked.length > 0 && (
                                <p className="cr-vc-hint" data-cr-cw-bp-locks={bp.locked.join(' ')}>{crFill(t('crCwBpLocked'), { list: crCwBpChangedWords(bp.locked, t).join(', ') })}</p>
                            )}
                        </CrVcSection>
                        <CrVcSection id="where" title={t('crCwBpSecWhere')}>
                            <div className="cr-nc-form">
                                <CrBpWhereFields d={d} cluster={false} />
                                <CrBpTagsField v={d.view} />
                            </div>
                            {!d.tplSrc && <CrBpTemplateHint tpl={d.tpl} />}
                        </CrVcSection>
                    </>
                ),
                hardware: <CrVcSection id="hw" title={t('crBpGroupHw')}><CrBpHwFields v={d.view} /></CrVcSection>,
                network: (
                    <CrVcSection id="net" title={t('crBpGroupNet')}>
                        <CrBpNetFields v={d.view} />
                        <CrBpDeployNotes d={{ ...d, access: '' }} bp={bp} />
                    </CrVcSection>
                ),
                cloudinit: (
                    <CrVcSection id="ci" title={t('crBpGroupCi')}>
                        <CrBpCiFields v={d.view} upgrade />
                        <div className="cr-nc-form"><CrBpGuestCiFields d={d} /></div>
                        {d.access && <CrUpdNote tone="info" id="bp-access"><span data-cr-bp-access={bp.created_by || ''}>{d.access}</span></CrUpdNote>}
                    </CrVcSection>
                ),
                access: (
                    <>
                        <CrVcSection id="ha" title={t('crBpGroupHa')}><CrBpHaFields v={d.view} ha={d.canHa ? d.haRead : null} can={d.canHa} /></CrVcSection>
                        <CrVcSection id="acc" title={t('crBpGroupAccess')}><CrBpAccessFields d={d} /></CrVcSection>
                    </>
                ),
                confirm: <CrCwBpConfirm d={d} bp={bp} />,
            };
            const done = d.dep && d.done;
            const footer = d.dep ? (
                <>
                    {done && typeof onOpenGuest === 'function' && (
                        <CrButton variant="primary" onClick={() => onOpenGuest(clusterId, d.guest())} data-cr-bp-open-guest={d.dep.vmid}>{crFill(t('crBpOpenGuest'), { vmid: d.dep.vmid })}</CrButton>
                    )}
                    <CrButton onClick={onClose} data-cr-cw-cancel="">{t('close')}</CrButton>
                </>
            ) : (
                <>
                    <span className="cr-cw-why" data-cr-cw-why="" title={why}>{why}</span>
                    <CrButton onClick={onClose} disabled={d.busy} data-cr-cw-cancel="">{t('cancel')}</CrButton>
                    {at > 0 && <CrButton icon={<Icons.ArrowLeft />} onClick={() => setAt(at - 1)} disabled={d.busy} data-cr-cw-back="">{t('back')}</CrButton>}
                    {sid === 'confirm' ? (
                        <CrButton variant="primary" icon={<Icons.Play />} onClick={deploy} disabled={d.busy || haReadOnly} data-cr-cw-bp-deploy="">
                            {d.busy ? t('crBpStarting') : t('crCwBpDeploy')}
                        </CrButton>
                    ) : (
                        <CrButton variant="primary" onClick={() => go(at + 1)} data-cr-cw-next="">{t('next')}</CrButton>
                    )}
                </>
            );
            return (
                <CrUpdDialog id="create-qemu" title={crCwT(t, 'crCwTitleVm', { cluster: clusterName || clusterId })}
                    sub={crFill(t('crCwBpSub'), { name: bp.name, node: d.form.node || '-', id: crCwTrim(d.form.vmid) || '-' })}
                    busy={d.busy} onCancel={onClose} footer={footer} wide sticky>
                    <div className="cr-cw" data-cr-cw="bp" data-cr-cw-bp={bp.id} ref={rootRef}>
                        {d.dep ? <CrBpProgress dep={d.dep} onRow={d.setRow} /> : (
                            <>
                                <div className="cr-cw-stepbar">
                                    <CrSteps id="create-bp" steps={CR_CW_BP_STEPS.map(x => ({ id: x, label: label(x) }))} at={at} reached={reached}
                                        onPick={d.busy ? null : go} label={t('crCwSteps')} />
                                </div>
                                <div className="cr-cw-step" data-cr-cw-step={sid}>
                                    <h3 tabIndex={-1} className="cr-sr-only" ref={headRef}>{label(sid)}</h3>
                                    {d.general && <CrUpdNote tone="error" id="cw-bp-server"><span data-cr-cw-server-error="">{d.server.msg}</span></CrUpdNote>}
                                    <div className="cr-bp-deploy" data-cr-bp-deploy-form={bp.id} data-cr-bp-src={d.tplSrc ? 'template' : 'library'}>
                                        {views[sid]}
                                    </div>
                                </div>
                            </>
                        )}
                    </div>
                </CrUpdDialog>
            );
        }

        // --- the VM steps --------------------------------------------------------------------------

        function CrCwVmGeneral({ w }) {
            const { t, f } = w;
            const arm = (w.nodeRows.find(n => n.node === f.node) || {}).arch === 'arm64';
            return (
                <>
                    <CrVcSection id="quick" title={t('crCwSecQuick')}
                        aside={w.bp ? (
                            <button type="button" className="cr-vc-link" onClick={w.bp.toggle} aria-expanded={w.bp.open} data-cr-cw-blueprints="">{t('crCwFromBlueprint')}</button>
                        ) : w.onBlueprints ? <button type="button" className="cr-vc-link" onClick={w.onBlueprints} data-cr-cw-blueprints="">{t('crCwFromBlueprint')}</button> : null}>
                        {w.bp && w.bp.open && <CrCwBpPicker w={w} />}
                        <div className="cr-cw-presets" role="group" aria-label={t('crCwSecQuick')}>
                            {CR_CW_PRESETS.map(p => {
                                const I = Icons[p.icon];
                                return (
                                    <button key={p.id} type="button" className={`cr-cw-preset${w.preset === p.id ? ' cr-cw-preset-on' : ''}`}
                                        aria-pressed={w.preset === p.id} data-cr-cw-preset={p.id} onClick={() => w.applyPreset(p)}>
                                        <span className="cr-ico" aria-hidden="true"><I /></span>{t(p.label)}
                                    </button>
                                );
                            })}
                        </div>
                    </CrVcSection>
                    <CrVcSection id="identity" title={t('crVcSecIdentity')}>
                        <CrCwIdentity w={w} />
                        {arm && <CrUpdNote tone="warning" id="arm">{crCwT(t, 'crCwArmNode', { node: f.node })}</CrUpdNote>}
                    </CrVcSection>
                    <CrCwGuestCards w={w} />
                </>
            );
        }

        // node, ID and the name a VM (name) or a container (hostname) gets, with the server's default
        function CrCwIdentity({ w }) {
            const { t, f } = w;
            const ct = w.kind === 'lxc';
            const key = ct ? 'hostname' : 'name';
            const fallback = `${ct ? 'ct' : 'vm'}-${crCwTrim(f.vmid)}`;
            return (
                <div className="cr-vc-grid">
                    <CrCwF w={w} field="node" label={t('crVcNode')}>
                        <select id={w.id('node')} {...w.ctl('node', 'cr-select cr-vc-input')} value={f.node} onChange={(e) => w.set('node', e.target.value)}>
                            {!f.node && <option value="">{t('crCwPick')}</option>}
                            {w.nodeRows.map(n => (
                                <option key={n.node} value={n.node} disabled={n.status !== 'online'}>
                                    {n.status === 'online' ? n.node : `${n.node} (${t('crCwOffline')})`}
                                </option>
                            ))}
                        </select>
                    </CrCwF>
                    <CrCwF w={w} field="vmid" label={ct ? t('crCwCtId') : t('crVcVmId')}
                        hint={w.range ? crCwT(t, 'crCwVmidTenant', { start: w.range[0], end: w.range[1] }) : undefined}>
                        <input id={w.id('vmid')} {...w.ctl('vmid', 'cr-input cr-vc-input')} type="number" min="100" step="1" value={f.vmid}
                            onChange={(e) => w.set('vmid', e.target.value)} onBlur={() => w.checkVmid()} />
                    </CrCwF>
                    <CrCwF w={w} field={key} label={ct ? t('hostname') : t('name')}
                        hint={crCwTrim(f[key]) || !crCwTrim(f.vmid) ? undefined : crCwT(t, 'crCwNameDefault', { name: fallback })}>
                        <input id={w.id(key)} {...w.ctl(key, 'cr-input cr-vc-input')} value={f[key]} spellCheck={false} autoComplete="off"
                            placeholder={fallback} onChange={(e) => w.set(key, e.target.value)} />
                    </CrCwF>
                </div>
            );
        }

        // pool and HA of a VM or a container; nothing else is placement, so the card is left out
        // for a user who may set neither
        function CrCwPlacement({ w }) {
            const { t, f } = w;
            const pools = w.pools;
            if (!w.canPool && !w.canHa) return null;
            return (
                <CrVcSection id="placement" title={t('crCwSecPlacement')}>
                    <div className="cr-vc-grid">
                        {w.canPool && (
                            <CrCwF w={w} field="pool" label={t('crCwPool')} tip={t('crCwTipPool')}
                                hint={pools.state === 'error' ? t('crCwPoolsUnread') : undefined}>
                                <select id={w.id('pool')} {...w.ctl('pool', 'cr-select cr-vc-input')} value={f.pool} onChange={(e) => w.set('pool', e.target.value)}>
                                    <option value="">{t('crCwPoolNone')}</option>
                                    {crCwRows(pools).map(p => <option key={p.poolid} value={p.poolid}>{p.poolid}</option>)}
                                    {f.pool && !crCwRows(pools).some(p => p.poolid === f.pool) && <option value={f.pool}>{f.pool}</option>}
                                </select>
                            </CrCwF>
                        )}
                        {w.canHa && (
                            <div className="cr-vc-field">
                                <div className="cr-vc-label-row"><span className="cr-vc-label">{t('crCwHaLbl')}</span></div>
                                <CrCwToggle field="ha_enabled" checked={f.ha_enabled} label={t('crCwHa')} tip={t('crCwTipHa')}
                                    onChange={(c) => w.set('ha_enabled', c)} />
                            </div>
                        )}
                        {w.canHa && f.ha_enabled && w.haGroups && w.haGroups.mode === 'groups' && (
                            <CrCwF w={w} field="ha_group" label={t('haGroup')}>
                                <select id={w.id('ha_group')} {...w.ctl('ha_group', 'cr-select cr-vc-input')} value={f.ha_group} onChange={(e) => w.set('ha_group', e.target.value)}>
                                    <option value="">{t('noHaGroup')}</option>
                                    {w.haGroups.names.map(g => <option key={g} value={g}>{g}</option>)}
                                </select>
                            </CrCwF>
                        )}
                        {w.canHa && f.ha_enabled && w.haGroups && w.haGroups.mode === 'rules' && (
                            <p className="cr-vc-hint" data-cr-cw-ha-rules="">{t('haGroupsAreRules')}</p>
                        )}
                    </div>
                </CrVcSection>
            );
        }

        // the Start and shutdown card of the VM config's Options: start at boot, the order with its
        // delays, protection
        function CrCwStartup({ w }) {
            const { t, f } = w;
            return (
                <CrVcSection id="start" title={t('crVcSecStart')}>
                    <CrCwToggle field="onboot" checked={f.onboot} label={t('crCwOnboot')} tip={t('crCwTipOnboot')} onChange={(c) => w.set('onboot', c)} />
                    <div className="cr-vc-grid">
                        {[['startup_order', 'crCwStartOrder', t('crCwAny')], ['startup_up', 'crCwStartUp', t('default')], ['startup_down', 'crCwStartDown', t('default')]].map(([k, lbl, ph]) => (
                            <CrCwF key={k} w={w} field={k} label={t(lbl)} tip={k === 'startup_order' ? t('crCwTipStartOrder') : undefined}>
                                <input id={w.id(k)} {...w.ctl(k, 'cr-input cr-vc-input')} type="number" min="0" step="1" value={f[k]} placeholder={ph}
                                    onChange={(e) => w.set(k, e.target.value)} />
                            </CrCwF>
                        ))}
                    </div>
                    <CrCwToggle field="protection" checked={f.protection} label={t('crCwProtection')} tip={t('crCwTipProtection')} onChange={(c) => w.set('protection', c)} />
                </CrVcSection>
            );
        }

        // the cards of General after the guest's own: placement, start and shutdown, tags, notes
        function CrCwGuestCards({ w }) {
            return (
                <>
                    <CrCwPlacement w={w} />
                    <CrCwStartup w={w} />
                    <CrCwTags w={w} />
                    <CrCwNotes w={w} />
                </>
            );
        }

        function CrCwVmOs({ w }) {
            const { t, f } = w;
            const [filter, setFilter] = useState('');
            const isoRows = crCwRows(w.rd.isos);
            const isoState = w.rd.isos ? w.rd.isos.state : 'loading';
            const noIsoStorage = w.rd.isoStorages && w.rd.isoStorages.state === 'ok' && w.rd.isoStorages.rows.length === 0;
            // each ISO once, grouped by its storage
            const seen = new Set();
            const isos = isoRows.filter(r => (seen.has(r.volid) ? false : seen.add(r.volid)));
            const shown = isos.filter(r => !filter || r.volid.toLowerCase().includes(filter.toLowerCase()) || r.volid === f.iso);
            // LW Dec 2026 - no prototype: a storage named constructor groups as any other name
            const byStore = Object.create(null);
            shown.forEach(r => { const s = r.volid.split(':')[0]; (byStore[s] = byStore[s] || []).push(r); });
            const fileOf = (v) => v.replace(/^[^:]+:(iso\/)?/, '');
            const win = CR_CW_WIN_DRIVERS.includes(f.ostype);
            const virtio = [...isos.filter(r => /virtio/i.test(r.volid)), ...isos.filter(r => !/virtio/i.test(r.volid))];
            return (
                <>
                    <CrVcSection id="cd" title={t('crCwSecCd')}>
                        <CrCwF w={w} field="cd_mode" label={t('crCwCdMedia')} group>
                            <CrCwSeg field="cd_mode" value={f.cd_mode} label={t('crCwCdMedia')} onPick={(v) => w.set('cd_mode', v)} options={[
                                { v: 'iso', label: t('crCwCdIso'), disabled: noIsoStorage },
                                // LW Dec 2026 - the node's own drive is for admins, the server refuses it to anyone else
                                ...(w.isAdmin ? [{ v: 'cdrom', label: t('crCwCdPhysical') }] : []),
                                { v: 'none', label: t('noMedia') },
                            ]} />
                        </CrCwF>
                        {noIsoStorage && <CrNcState id="iso" kind="info">{crCwT(t, 'crCwNoIsoStorage', { node: f.node })}</CrNcState>}
                        {f.cd_mode === 'iso' && (
                            isoState === 'error' ? <CrNcState id="isos" kind="error" onRetry={() => w.reload('isos')}>{t('crCwReadFailed')}</CrNcState>
                            : isoState === 'loading' && !isos.length ? <CrNcState id="isos" kind="loading" />
                            : (
                                <div className="cr-vc-grid cr-vc-grid-2">
                                    <div className="cr-vc-field">
                                        <div className="cr-vc-label-row"><label className="cr-vc-label" htmlFor="cr-cw-isofilter">{t('crCwIsoFilter')}</label></div>
                                        <span className="cr-cw-search">
                                            <span className="cr-ico" aria-hidden="true"><Icons.Search className="w-3.5 h-3.5" /></span>
                                            <input id="cr-cw-isofilter" className="cr-input cr-vc-input" value={filter} spellCheck={false} autoComplete="off"
                                                data-cr-cw-filter="iso" onChange={(e) => setFilter(e.target.value)}
                                                onKeyDown={(e) => { if (e.key === 'Escape' && filter) { e.preventDefault(); e.stopPropagation(); setFilter(''); } }} />
                                        </span>
                                    </div>
                                    <CrCwF w={w} field="iso" label={t('crCwIsoImage')}>
                                        <select id={w.id('iso')} {...w.ctl('iso', 'cr-select cr-vc-input')} value={f.iso} onChange={(e) => w.set('iso', e.target.value)}>
                                            <option value="">{t('crCwPick')}</option>
                                            {Object.keys(byStore).sort(crCompare).map(s => (
                                                <optgroup key={s} label={s}>
                                                    {byStore[s].map(r => <option key={r.volid} value={r.volid} title={r.volid}>{fileOf(r.volid)}</option>)}
                                                </optgroup>
                                            ))}
                                        </select>
                                    </CrCwF>
                                </div>
                            )
                        )}
                        {f.cd_mode === 'cdrom' && <p className="cr-vc-hint" data-cr-cw-cd-hint="cdrom">{t('crCwCdPhysicalHint')}</p>}
                        {f.cd_mode === 'none' && <p className="cr-vc-hint" data-cr-cw-cd-hint="none">{t('crCwCdNoneHint')}</p>}
                    </CrVcSection>
                    <CrVcSection id="guestos" title={t('crCwSecGuestOs')}>
                        <div className="cr-vc-grid cr-vc-grid-2">
                            <CrCwF w={w} field="ostype" label={t('crCwGuestOs')} hint={t('crVcOsHint')}>
                                <select id={w.id('ostype')} {...w.ctl('ostype', 'cr-select cr-vc-input')} value={f.ostype} onChange={(e) => w.setOs(e.target.value)}>
                                    {CR_CW_OS_GROUPS.map(([g, list]) => (
                                        <optgroup key={g} label={t(g)}>
                                            {list.map(v => <option key={v} value={v}>{t((CR_VC_OS.find(o => o[0] === v) || [v, v])[1])}</option>)}
                                        </optgroup>
                                    ))}
                                </select>
                            </CrCwF>
                            {win && (
                                <div className="cr-vc-col">
                                    <CrCwToggle field="virtio_cd" checked={f.virtio_cd} label={t('crCwVirtioCd')} tip={t('crCwTipVirtioCd')}
                                        onChange={(c) => w.setDrivers(c)} />
                                    {f.virtio_cd && (
                                        <CrCwF w={w} field="virtio_iso" label={t('crCwVirtioIso')}>
                                            <select id={w.id('virtio_iso')} {...w.ctl('virtio_iso', 'cr-select cr-vc-input')} value={f.virtio_iso}
                                                onChange={(e) => w.set('virtio_iso', e.target.value)}>
                                                <option value="">{t('crCwPick')}</option>
                                                {virtio.map(r => <option key={r.volid} value={r.volid} title={r.volid}>{r.volid}</option>)}
                                            </select>
                                        </CrCwF>
                                    )}
                                </div>
                            )}
                        </div>
                        {w.osNote && <CrUpdNote id="osdefaults">{w.osNote}</CrUpdNote>}
                    </CrVcSection>
                </>
            );
        }

        function CrCwVmSystem({ w }) {
            const { t, f } = w;
            const rows = crCwRows(w.rd.storages);
            const main = f.disks[0] ? f.disks[0].storage : '';
            const machines = (Array.isArray(w.hw && w.hw.machine_types) ? w.hw.machine_types.map(m => m && m.value).filter(v => typeof v === 'string' && v) : [])
                .filter(v => v !== 'pc');
            const mlist = machines.length ? machines : CR_CW_MACHINE_FALLBACK;
            if (f.machine && !mlist.includes(f.machine)) mlist.push(f.machine);
            const q35 = mlist.filter(v => /q35/.test(v));
            const pc = mlist.filter(v => !/q35/.test(v));
            const scsiOn = f.disks.some(d => d.type === 'scsi');
            const scsiList = (Array.isArray(w.hw && w.hw.scsi_controllers) ? w.hw.scsi_controllers.map(s => s && s.value) : [])
                .filter(v => CR_CW_SCSI_NAME[v]);
            const scsi = scsiList.length ? CR_VC_SCSI.filter(([v]) => scsiList.includes(v)) : CR_VC_SCSI;
            return (
                <>
                    <CrVcSection id="firmware" title={t('crVcSecFirmware')}>
                        <div className="cr-vc-hw-cols">
                            <div className="cr-vc-col">
                                <CrCwF w={w} field="bios" label={t('crVcFirmwareLbl')} tip={t('crVcTipBios')}>
                                    <CrCwChoice field="bios" value={f.bios} label={t('crVcFirmwareLbl')} onPick={(v) => w.set('bios', v)} options={[
                                        { v: 'seabios', label: 'SeaBIOS', desc: t('crVcBiosSea') },
                                        { v: 'ovmf', label: 'OVMF (UEFI)', desc: t('crVcBiosOvmf') },
                                    ]} />
                                </CrCwF>
                                {f.bios === 'ovmf' && (
                                    <>
                                        <CrCwToggle field="efi_disk" checked={f.efi_disk} label={t('crCwAddEfi')} tip={t('crCwTipEfi')} onChange={(c) => w.set('efi_disk', c)} />
                                        {!f.efi_disk && <CrUpdNote tone="warning" id="efioff">{t('crCwEfiOff')}</CrUpdNote>}
                                        {f.efi_disk && (
                                            <>
                                                <div className="cr-vc-grid cr-vc-grid-2">
                                                    <CrCwStorage w={w} field="efi_storage" label={t('crCwEfiStorage')} rows={rows} value={f.efi_storage || main}
                                                        onPick={(v) => w.setMany({ efi_storage: v, efi_format: '' })} />
                                                    <CrCwFormat w={w} field="efi_format" storage={f.efi_storage || main} value={f.efi_format} rows={rows}
                                                        onPick={(v) => w.set('efi_format', v)} />
                                                </div>
                                                <CrCwToggle field="efi_pre_enroll" checked={f.efi_pre_enroll} label={t('crCwPreEnroll')} tip={t('crVcTipSecureBoot')}
                                                    onChange={(c) => w.set('efi_pre_enroll', c)} />
                                            </>
                                        )}
                                    </>
                                )}
                            </div>
                            <div className="cr-vc-col">
                                <CrCwF w={w} field="machine" label={t('machine')} tip={t('crVcTipMachine')}>
                                    <select id={w.id('machine')} {...w.ctl('machine', 'cr-select cr-vc-input')} value={f.machine} onChange={(e) => w.set('machine', e.target.value)}>
                                        <option value="">{t('crVcMachDefault')}</option>
                                        {q35.length > 0 && <optgroup label="q35">{q35.map(v => <option key={v} value={v}>{v}</option>)}</optgroup>}
                                        {pc.length > 0 && <optgroup label="i440fx">{pc.map(v => <option key={v} value={v}>{v}</option>)}</optgroup>}
                                    </select>
                                </CrCwF>
                                <CrCwF w={w} field="vga" label={t('crCwVga')} tip={t('crVcTipVga')}>
                                    <select id={w.id('vga')} {...w.ctl('vga', 'cr-select cr-vc-input')} value={f.vga} onChange={(e) => w.set('vga', e.target.value)}>
                                        <option value="">{t('crCwVgaDefault')}</option>
                                        {CR_VC_VGA.map(([v, k]) => <option key={v} value={v}>{t(k)}</option>)}
                                    </select>
                                </CrCwF>
                            </div>
                        </div>
                    </CrVcSection>
                    <div className="cr-vc-cols cr-cw-cols">
                        <CrVcSection id="controller" title={t('crCwSecController')}>
                            <CrCwF w={w} field="scsihw" label={t('crCwScsihw')} tip={t('crVcTipScsi')} hint={scsiOn ? undefined : t('crCwScsihwUnused')}>
                                <select id={w.id('scsihw')} {...w.ctl('scsihw', 'cr-select cr-vc-input')} value={f.scsihw} onChange={(e) => w.set('scsihw', e.target.value)}>
                                    {scsi.map(([v, k]) => <option key={v} value={v}>{`${CR_CW_SCSI_NAME[v]} - ${t(k)}`}</option>)}
                                </select>
                            </CrCwF>
                            <CrCwToggle field="agent" checked={f.agent} label={t('crCwAgent')} tip={t('crCwTipAgent')} onChange={(c) => w.set('agent', c)} />
                        </CrVcSection>
                        <CrVcSection id="tpm" title={t('crCwSecTpm')}>
                            <CrCwToggle field="tpm" checked={f.tpm} label={t('crCwAddTpm')} tip={t('crVcTipTpm')} onChange={(c) => w.set('tpm', c)} />
                            {f.tpm && (
                                <>
                                    <div className="cr-vc-grid cr-vc-grid-2">
                                        <CrCwStorage w={w} field="tpm_storage" label={t('crCwTpmStorage')} rows={rows} value={f.tpm_storage || main}
                                            onPick={(v) => w.setMany({ tpm_storage: v, tpm_format: '' })} />
                                        <CrCwFormat w={w} field="tpm_format" storage={f.tpm_storage || main} value={f.tpm_format} rows={rows}
                                            onPick={(v) => w.set('tpm_format', v)} />
                                    </div>
                                    <CrCwF w={w} field="tpm_version" label={t('crCwTpmVersion')} group>
                                        <CrCwSeg field="tpm_version" value={f.tpm_version} label={t('crCwTpmVersion')} onPick={(v) => w.set('tpm_version', v)}
                                            options={[{ v: 'v2.0', label: '2.0' }, { v: 'v1.2', label: '1.2' }]} />
                                    </CrCwF>
                                </>
                            )}
                            {f.ostype === 'win11' && (!f.tpm || f.tpm_version !== 'v2.0') && <CrUpdNote tone="warning" id="win11tpm">{t('crCwWin11Tpm')}</CrUpdNote>}
                        </CrVcSection>
                    </div>
                </>
            );
        }

        function CrCwDisk({ w, d, i, slot, rows }) {
            const { t, f } = w;
            const fld = (k) => crCwDiskField(i, k);
            const set = (patch) => w.setDisk(i, patch);
            const imp = d.kind === 'import';
            const imports = crCwRows(w.rd.imports);
            const imgRead = d.import_storage ? w.rd[`img:${d.import_storage}`] : null;
            const images = crCwRows(imgRead);
            const img = images.find(c => c.volid === d.import_from);
            const threadOk = d.type === 'virtio' || (d.type === 'scsi' && f.scsihw === 'virtio-scsi-single');
            const roOk = d.type === 'scsi' || d.type === 'virtio';
            const busFree = (bus) => crCwSlots(f.disks.map((x, n) => (n === i ? { ...x, type: bus } : x)), w.drivers)[i] !== null;
            const advKeys = ['ro', 'backup', 'replicate', 'aio', ...CR_CW_LIMITS, ...CR_CW_LIMITS.map(k => `${k}_max`)];
            const advCount = (d.ro ? 1 : 0) + (d.backup ? 0 : 1) + (d.replicate ? 0 : 1) + (d.aio ? 1 : 0)
                + [...CR_CW_LIMITS, ...CR_CW_LIMITS.map(k => `${k}_max`)].filter(k => crCwTrim(d[k]) !== '').length;
            const sizeText = imp ? (img ? `${crCwGib(img.size)} GiB` : '-') : (CR_CW_SIZE.test(crCwTrim(d.size)) ? `${crCwTrim(d.size)} GiB` : '-');
            useEffect(() => {
                if (imp && d.import_storage && !imgRead) w.images(d.import_storage);
            }, [imp, d.import_storage]);
            return (
                <div className="cr-vc-card cr-cw-disk" data-cr-cw-disk={i} data-kind={d.kind}>
                    <div className="cr-vc-card-head">
                        <span className="cr-ico" aria-hidden="true"><Icons.HardDrive className="w-4 h-4" /></span>
                        <span className="cr-vc-card-id cr-mono" data-cr-cw-slot={slot || ''}>{slot || '-'}</span>
                        {d.storage && <span className="cr-vc-chip">{d.storage}</span>}
                        <span className="cr-vc-card-meta">{sizeText}</span>
                        {imp && <span className="cr-vc-chip" data-cr-cw-import="">{t('crCwImported')}</span>}
                        <div className="cr-vc-card-acts">
                            <button type="button" className="cr-icon-btn" aria-label={t('crCwRemoveDisk')} title={t('crCwRemoveDisk')}
                                disabled={f.disks.length <= 1} data-cr-cw-remove={i} onClick={() => w.removeDisk(i)}>
                                <span className="cr-ico" aria-hidden="true"><Icons.Trash /></span>
                            </button>
                        </div>
                    </div>
                    {imp && (
                        <div className="cr-cw-grid-3">
                            <CrCwF w={w} field={fld('import_storage')} label={t('crCwImportStorage')}>
                                <select id={w.id(fld('import_storage'))} {...w.ctl(fld('import_storage'), 'cr-select cr-vc-input')} value={d.import_storage}
                                    onChange={(e) => set({ import_storage: e.target.value, import_from: '' })}>
                                    {!d.import_storage && <option value="">{t('crCwPick')}</option>}
                                    {imports.map(s => <option key={s.storage} value={s.storage}>{s.storage}</option>)}
                                </select>
                            </CrCwF>
                            <CrCwF w={w} field={fld('import_from')} label={t('crCwImportImage')} wide
                                hint={img ? crCwT(t, 'crCwImportSize', { size: `${crCwGib(img.size)} GiB` }) : undefined}>
                                {imgRead && imgRead.state === 'error' ? (
                                    <CrNcState id={`img-${i}`} kind="error" onRetry={() => w.images(d.import_storage)}>{t('crCwReadFailed')}</CrNcState>
                                ) : (
                                    <select id={w.id(fld('import_from'))} {...w.ctl(fld('import_from'), 'cr-select cr-vc-input')} value={d.import_from}
                                        onChange={(e) => set({ import_from: e.target.value })}>
                                        <option value="">{imgRead && imgRead.state === 'loading' ? t('crNcReading') : (images.length ? t('crCwPick') : t('crCwNoImages'))}</option>
                                        {images.map(c => {
                                            const name = c.volid.replace(/^[^:]+:import\//, '');
                                            return <option key={c.volid} value={c.volid} title={c.volid}>{`${name} · ${c.format || name.split('.').pop()} · ${crCwGib(c.size)} GiB`}</option>;
                                        })}
                                    </select>
                                )}
                            </CrCwF>
                        </div>
                    )}
                    <div className="cr-cw-grid-4">
                        <CrCwF w={w} field={fld('type')} label={t('crCwBus')} tip={i === 0 && crCwIsWin(f.ostype) ? t('crCwTipBusWindows') : undefined}>
                            <select id={w.id(fld('type'))} {...w.ctl(fld('type'), 'cr-select cr-vc-input')} value={d.type}
                                onChange={(e) => w.setDisk(i, { type: e.target.value }, i === 0 ? 'disk_type' : null)}>
                                {Object.keys(CR_CW_BUS_SLOTS).map(b => <option key={b} value={b} disabled={b !== d.type && !busFree(b)}>{CR_CW_BUS_NAME[b]}</option>)}
                            </select>
                        </CrCwF>
                        <CrCwStorage w={w} field={fld('storage')} label={imp ? t('crCwTargetStorage') : t('crCwStorage')} rows={rows} value={d.storage}
                            size={imp ? null : d.size} onPick={(v) => set({ storage: v, format: '' })} />
                        {imp ? (
                            <div className="cr-vc-field">
                                <div className="cr-vc-label-row"><span className="cr-vc-label">{t('crCwSizeGib')}</span></div>
                                <div className="cr-vc-ro" data-cr-cw-import-size="">{img ? crCwGib(img.size) : '-'}</div>
                            </div>
                        ) : (
                            <CrCwF w={w} field={fld('size')} label={t('crCwSizeGib')}>
                                <input id={w.id(fld('size'))} {...w.ctl(fld('size'), 'cr-input cr-vc-input')} type="number" min="0.001" step="1" value={d.size}
                                    onChange={(e) => set({ size: e.target.value })} />
                            </CrCwF>
                        )}
                        <CrCwFormat w={w} field={fld('format')} storage={d.storage} value={d.format} rows={rows} onPick={(v) => set({ format: v })} />
                    </div>
                    <div className="cr-cw-diskrow">
                        <CrCwF w={w} field={fld('cache')} label={t('crVcDiskCache')} tip={t('crVcTipDiskCache')}>
                            <select id={w.id(fld('cache'))} {...w.ctl(fld('cache'), 'cr-select cr-vc-input')} value={d.cache} onChange={(e) => set({ cache: e.target.value })}>
                                {CR_CW_CACHE.map(([v, k]) => <option key={v} value={v}>{t(k)}</option>)}
                            </select>
                        </CrCwF>
                        <div className="cr-cw-switches">
                            <CrCwToggle field={fld('discard')} checked={d.discard} label={t('crVcDiskDiscard')} tip={t('crVcTipDiskDiscard')} onChange={(c) => set({ discard: c })} />
                            <CrCwToggle field={fld('iothread')} checked={d.iothread && threadOk} disabled={!threadOk} label={t('crVcDiskIothread')}
                                tip={t('crVcTipDiskIothreadScsi')} onChange={(c) => set({ iothread: c })} />
                            {d.type !== 'virtio' && (
                                <CrCwToggle field={fld('ssd')} checked={d.ssd} label={t('crVcDiskSsd')} tip={t('crVcTipDiskSsd')} onChange={(c) => set({ ssd: c })} />
                            )}
                        </div>
                    </div>
                    {!threadOk && <p className="cr-vc-hint" data-cr-cw-why-off={fld('iothread')}>{t('crCwIothreadNo')}</p>}
                    <CrCwFold id={`disk-${d.id}`} title={t('crVcAdvanced')} count={advCount} alert={advKeys.some(k => w.err(fld(k)))} {...w.fold(`disk-${d.id}`)}>
                        <div className="cr-cw-diskrow">
                            <CrCwF w={w} field={fld('aio')} label={t('crVcDiskAio')} tip={t('crVcTipDiskAio')}>
                                <select id={w.id(fld('aio'))} {...w.ctl(fld('aio'), 'cr-select cr-vc-input')} value={d.aio} onChange={(e) => set({ aio: e.target.value })}>
                                    <option value="">{t('crCwAioDefault')}</option>
                                    {['io_uring', 'native', 'threads'].map(v => <option key={v} value={v}>{v}</option>)}
                                </select>
                            </CrCwF>
                            <div className="cr-cw-switches">
                                <CrCwToggle field={fld('ro')} checked={d.ro && roOk} disabled={!roOk} label={t('crVcDiskRo')} tip={t('crVcTipDiskRo')} onChange={(c) => set({ ro: c })} />
                                <CrCwToggle field={fld('backup')} checked={d.backup} label={t('crVcDiskBackup')} tip={t('crVcTipDiskBackup')} onChange={(c) => set({ backup: c })} />
                                <CrCwToggle field={fld('replicate')} checked={d.replicate} label={t('crVcDiskReplicate')} tip={t('crVcTipDiskReplicate')} onChange={(c) => set({ replicate: c })} />
                            </div>
                        </div>
                        {!roOk && <p className="cr-vc-hint" data-cr-cw-why-off={fld('ro')}>{t('crCwRoNo')}</p>}
                        <h4 className="cr-vc-group-title">{t('crCwBandwidth')}</h4>
                        <div className="cr-cw-grid-4">
                            {[...CR_CW_LIMITS, ...CR_CW_LIMITS.map(k => `${k}_max`)].map(k => (
                                <CrCwF key={k} w={w} field={fld(k)} label={t(CR_CW_LIMIT_WORD[k])}>
                                    <input id={w.id(fld(k))} {...w.ctl(fld(k), 'cr-input cr-vc-input')} type="number" min={k.startsWith('iops') ? 10 : 1}
                                        step={k.startsWith('iops') ? 1 : 'any'} value={d[k]} placeholder={k.endsWith('_max') ? t('default') : t('crVcUnlimited')}
                                        onChange={(e) => set({ [k]: e.target.value })} />
                                </CrCwF>
                            ))}
                        </div>
                    </CrCwFold>
                </div>
            );
        }

        function CrCwVmDisks({ w }) {
            const { t, f } = w;
            const st = w.rd.storages;
            const rows = crCwRows(st);
            const slots = crCwSlots(f.disks, w.drivers);
            const imports = crCwRows(w.rd.imports);
            const gib = f.disks.reduce((n, d) => {
                if (d.kind !== 'import') return n + (CR_CW_SIZE.test(crCwTrim(d.size)) ? Number(d.size) : 0);
                const img = crCwRows(w.rd[`img:${d.import_storage}`]).find(c => c.volid === d.import_from);
                return n + (img ? (Number(img.size) || 0) / CR_CW_GIB : 0);
            }, 0);
            const sum = crCwT(t, f.disks.length === 1 ? 'crCwDiskSumOne' : 'crCwDisksSum', { n: f.disks.length, gib: Math.round(gib * 10) / 10 });
            return (
                <CrVcSection id="disks" title={t('crVcSecDisks')}
                    aside={<span className="cr-vc-sec-acts">
                        <span className="cr-vc-sec-sum" data-cr-cw-disks-sum="">{sum}</span>
                        {w.canImport && imports.length > 0 && (
                            <CrButton variant="ghost" className="cr-vc-group-act" icon={<Icons.Download />} onClick={() => w.addDisk('import')}
                                data-cr-cw-add="import">{t('crCwImportDisk')}</CrButton>
                        )}
                        <CrButton variant="primary" className="cr-vc-group-act" icon={<Icons.Plus />} onClick={() => w.addDisk('new')}
                            data-cr-cw-add="disk">{t('crCwAddDisk')}</CrButton>
                    </span>}>
                    {st && st.state === 'error' && <CrNcState id="storages" kind="error" onRetry={() => w.reload('storages')}>{t('crCwReadFailed')}</CrNcState>}
                    {(!st || st.state === 'loading') && !rows.length && <CrNcState id="storages" kind="loading" />}
                    {w.err('storage') && !rows.length && st && st.state === 'ok' && (
                        <p id={`${crCwFieldId('storage')}-err`} className="cr-vc-error" role="alert" data-cr-cw-error="storage">{w.err('storage')}</p>
                    )}
                    {st && st.state === 'ok' && !rows.length && !w.err('storage') && (
                        <CrNcState id="nostorage" kind="info">{crCwT(t, 'crCwNoDiskStorage', { node: f.node })}</CrNcState>
                    )}
                    {f.disks.map((d, i) => <CrCwDisk key={d.id} w={w} d={d} i={i} slot={slots[i]} rows={rows} />)}
                </CrVcSection>
            );
        }

        function CrCwVmCpu({ w }) {
            const { t, f } = w;
            const total = crCwWhole(f.sockets, 1) && crCwWhole(f.cores, 1) ? Number(f.sockets) * Number(f.cores) : null;
            const kind = crVcCpuKind(f.cpu);
            const types = [...(Array.isArray(w.hw && w.hw.cpu_types) && w.hw.cpu_types.length ? w.hw.cpu_types : CR_CW_CPU_FALLBACK)]
                .filter(x => typeof x === 'string');
            if (f.cpu && !types.includes(f.cpu)) types.unshift(f.cpu);
            const flags = f.cpu_flags;
            const on = Object.keys(flags).filter(k => flags[k] === '+');
            const flagCount = Object.keys(flags).filter(k => flags[k] === '+' || flags[k] === '-').length;
            const advKeys = ['vcpus', 'cpulimit', 'cpuunits', 'cpu_affinity'];
            const advCount = advKeys.filter(k => crCwTrim(f[k]) !== '').length + (f.numa ? 1 : 0) + flagCount;
            const totalTxt = total === null ? '-' : String(total);
            const setFlag = (flag, s) => {
                const next = { ...flags };
                if (s) next[flag] = s; else delete next[flag];
                w.set('cpu_flags', next);
            };
            return (
                <CrVcSection id="cpu" title={t('crVcSecCpu')}
                    aside={<span className="cr-vc-sec-sum" data-cr-cw-sum="cpu">{crCwT(t, 'crVcCpuSum', { n: totalTxt, type: f.cpu })}</span>}>
                    <div className="cr-vc-hw-cols">
                        <div className="cr-vc-col">
                            <div className="cr-vc-topo">
                                <CrCwF w={w} field="sockets" label={t('sockets')} tip={t('crVcTipSockets')}>
                                    <input id={w.id('sockets')} {...w.ctl('sockets', 'cr-input cr-vc-input')} type="number" min="1" step="1" value={f.sockets}
                                        onChange={(e) => w.set('sockets', e.target.value)} />
                                </CrCwF>
                                <span className="cr-vc-topo-op" aria-hidden="true">×</span>
                                <CrCwF w={w} field="cores" label={t('crVcCoresPerSocket')} tip={t('crVcTipCores')}>
                                    <input id={w.id('cores')} {...w.ctl('cores', 'cr-input cr-vc-input')} type="number" min="1" step="1" value={f.cores}
                                        onChange={(e) => w.set('cores', e.target.value)} />
                                </CrCwF>
                                <span className="cr-vc-topo-op" aria-hidden="true">=</span>
                                <div className="cr-vc-total" data-cr-cw-total={totalTxt}>
                                    <strong>{totalTxt}</strong>
                                    <span>{t('crVcTotalVcpus')}</span>
                                </div>
                            </div>
                            <CrCwF w={w} field="cpu" label={t('crCwCpuType')}>
                                <select id={w.id('cpu')} {...w.ctl('cpu', 'cr-select cr-vc-input')} value={f.cpu} onChange={(e) => w.set('cpu', e.target.value)}>
                                    {CR_VC_CPU_GROUPS.map(g => {
                                        const list = types.filter(x => crVcCpuGroup(x) === g);
                                        return list.length > 0 && (
                                            <optgroup key={g} label={t(`crVcCpuGrp_${g}`)}>
                                                {list.map(x => <option key={x} value={x}>{x}</option>)}
                                            </optgroup>
                                        );
                                    })}
                                </select>
                            </CrCwF>
                            <p className="cr-vc-hint" data-cr-cw-cpu-kind={kind}>{crCwT(t, `crVcCpuKind_${kind}`, { v: 'kvm64' })}</p>
                        </div>
                        <div className="cr-vc-col">
                            <div className="cr-vc-callout" data-cr-cw-migration={kind}>
                                <strong>{t('crVcMigTitle')}</strong>
                                <p>{t(`crVcMig_${kind}`)}</p>
                                {kind !== 'host' && <p>{t('crVcMigEnforce')}</p>}
                                {on.length > 0 && <p>{crCwT(t, 'crVcMigFlags', { flags: on.map(x => `+${x}`).join(', ') })}</p>}
                            </div>
                        </div>
                    </div>
                    <CrCwFold id="cpu-adv" title={t('crVcAdvCpu')} count={advCount} alert={advKeys.some(k => w.err(k)) || !!w.err('cpu_flags')} {...w.fold('cpu-adv')}>
                        <div className="cr-vc-grid">
                            <CrCwF w={w} field="vcpus" label={t('crVcLblVcpus')} tip={t('crVcTipVcpus')}>
                                <input id={w.id('vcpus')} {...w.ctl('vcpus', 'cr-input cr-vc-input')} type="number" min="1" step="1" value={f.vcpus}
                                    placeholder={total === null ? '' : crCwT(t, 'crVcAllOf', { n: total })} onChange={(e) => w.set('vcpus', e.target.value)} />
                            </CrCwF>
                            <CrCwF w={w} field="cpulimit" label={t('crVcLblCpulimit')} tip={t('crVcTipCpulimit')}>
                                <input id={w.id('cpulimit')} {...w.ctl('cpulimit', 'cr-input cr-vc-input')} type="number" min="0" max="128" step="0.01" value={f.cpulimit}
                                    placeholder={t('crVcUnlimited')} onChange={(e) => w.set('cpulimit', e.target.value)} />
                            </CrCwF>
                            <CrCwF w={w} field="cpuunits" label={t('crVcLblCpuunits')} tip={t('crVcTipCpuunits')}>
                                <input id={w.id('cpuunits')} {...w.ctl('cpuunits', 'cr-input cr-vc-input')} type="number" min="1" max="10000" step="1" value={f.cpuunits}
                                    placeholder="100" onChange={(e) => w.set('cpuunits', e.target.value)} />
                            </CrCwF>
                            <CrCwF w={w} field="cpu_affinity" label={t('crVcLblAffinity')} tip={t('crVcTipAffinity')}
                                hint={w.rootRefused ? pveRootReasonText(t, w.rootRefused) : t('crVcRootOnly')}>
                                <input id={w.id('cpu_affinity')} {...w.ctl('cpu_affinity', 'cr-input cr-vc-input cr-mono')} value={w.rootRefused ? '' : f.cpu_affinity}
                                    disabled={!!w.rootRefused} placeholder={t('crVcAffinityAny')} spellCheck={false} autoComplete="off"
                                    onChange={(e) => w.set('cpu_affinity', e.target.value)} />
                            </CrCwF>
                            <div className="cr-vc-field">
                                <div className="cr-vc-label-row"><span className="cr-vc-label">NUMA</span></div>
                                <CrCwToggle field="numa" checked={f.numa} label={t('crCwNuma')} tip={t('crVcTipNuma')} onChange={(c) => w.set('numa', c)} />
                            </div>
                        </div>
                        <CrCwFold id="cpu-flags" title={t('crVcFlagsTitle')} count={flagCount} alert={!!w.err('cpu_flags')} {...w.fold('cpu-flags')}>
                            <p className="cr-vc-hint">{t('crVcFlagsHint')}</p>
                            <div className="cr-vc-flag-grid" data-cr-cw-field="cpu_flags">
                                {CR_VC_FLAG_GROUPS.map(([gk, list]) => (
                                    <div className="cr-vc-flag-grp" key={gk} data-cr-vc-flag-grp={gk}>
                                        <div className="cr-vc-flag-grp-title">{t(gk)}</div>
                                        {list.map(flag => {
                                            const s = flags[flag] || '';
                                            return (
                                                <div className="cr-vc-flag" key={flag} data-cr-cw-flag={flag} data-state={s === '+' ? 'on' : s === '-' ? 'off' : 'default'}>
                                                    <span className="cr-vc-flag-name cr-mono">{flag}</span>
                                                    <CrCwTip label={flag} text={t(CR_VC_FLAG_TEXT[flag])} />
                                                    <span className="cr-vc-seg" role="radiogroup" aria-label={flag}>
                                                        {[['', 'crVcFlagDefault'], ['+', 'crVcFlagOn'], ['-', 'crVcFlagOff']].map(([v, k]) => (
                                                            <button key={k} type="button" role="radio" aria-checked={s === v}
                                                                className={`cr-vc-seg-btn${s === v ? ' cr-vc-seg-on' : ''}${s === v && v === '-' ? ' cr-vc-seg-off' : ''}`}
                                                                onClick={() => setFlag(flag, v)}>{t(k)}</button>
                                                        ))}
                                                    </span>
                                                </div>
                                            );
                                        })}
                                    </div>
                                ))}
                            </div>
                            {w.err('cpu_flags') && <p id={`${crCwFieldId('cpu_flags')}-err`} className="cr-vc-error" role="alert" data-cr-cw-error="cpu_flags">{w.err('cpu_flags')}</p>}
                        </CrCwFold>
                    </CrCwFold>
                </CrVcSection>
            );
        }

        function CrCwVmMemory({ w }) {
            const { t, f } = w;
            const nodeRow = w.nodeRows.find(n => n.node === f.node) || {};
            const nodeMib = Number(nodeRow.mem_total) ? Number(nodeRow.mem_total) / 1048576 : 0;
            const over = nodeMib && crCwWhole(f.memory, 16) && Number(f.memory) > nodeMib;
            const min = crCwTrim(f.min_memory);
            const below = f.ballooning && min !== '' && crCwWhole(min, 0) && Number(min) < Number(f.memory);
            const advKeys = ['min_memory', 'shares'];
            const advCount = (f.ballooning ? 0 : 1) + (min !== '' ? 1 : 0) + (crCwTrim(f.shares) !== '' ? 1 : 0) + (f.allow_ksm ? 0 : 1);
            const memGib = crCwWhole(f.memory, 1) ? Math.round(Number(f.memory) / 1024 * 100) / 100 : '-';
            return (
                <CrVcSection id="memory" title={t('crVcSecMemory')} aside={<span className="cr-vc-sec-sum" data-cr-cw-sum="memory">{`${memGib} GiB`}</span>}>
                    <div className="cr-vc-grid cr-vc-grid-2">
                        <CrCwF w={w} field="memory" label={t('crCwMemory')} tip={t('crVcTipMemory')}
                            hint={over ? crCwT(t, 'crCwMemoryOverNode', { node: f.node, gib: crCwGib(nodeRow.mem_total) }) : undefined}>
                            <div data-cr-cw-field="memory">
                                <CrVcSize id="cw-memory" t={t} label={t('crCwMemory')} value={f.memory} invalid={!!w.err('memory')}
                                    onValue={(v) => w.set('memory', v)} />
                            </div>
                        </CrCwF>
                    </div>
                    <CrCwFold id="memory-adv" title={t('crVcAdvMemory')} count={advCount} alert={advKeys.some(k => w.err(k))} {...w.fold('memory-adv')}>
                        <div className="cr-cw-switches">
                            <CrCwToggle field="ballooning" checked={f.ballooning} label={t('crVcBallooning')} tip={t('crVcTipBalloon')} onChange={(c) => w.set('ballooning', c)} />
                            <CrCwToggle field="allow_ksm" checked={f.allow_ksm} label={t('crCwKsm')} tip={t('crCwTipKsm')} onChange={(c) => w.set('allow_ksm', c)} />
                        </div>
                        <div className="cr-vc-grid cr-vc-grid-2">
                            <CrCwF w={w} field="min_memory" label={t('crVcMinMemory')} hint={!f.ballooning ? t('crVcMinOff') : (min === '' ? t('crVcMinUnset') : undefined)}>
                                <div data-cr-cw-field="min_memory">
                                    <CrVcSize id="cw-min_memory" t={t} label={t('crVcMinMemory')} value={f.ballooning ? f.min_memory : ''} disabled={!f.ballooning}
                                        invalid={!!w.err('min_memory')} placeholder={crCwTrim(f.memory)} onValue={(v) => w.set('min_memory', v === '' ? '' : String(v))} />
                                </div>
                            </CrCwF>
                            <CrCwF w={w} field="shares" label={t('crVcLblShares')} tip={t('crVcTipShares')} hint={below ? undefined : t('crCwSharesNeedMin')}>
                                <input id={w.id('shares')} {...w.ctl('shares', 'cr-input cr-vc-input')} type="number" min="0" max="50000" step="1"
                                    value={below ? f.shares : ''} disabled={!below} placeholder="1000" onChange={(e) => w.set('shares', e.target.value)} />
                            </CrCwF>
                        </div>
                    </CrCwFold>
                </CrVcSection>
            );
        }

        // the bridge of the NIC: from the node's list, or typed in when that list could not be read
        // (the create takes a bridge the list does not show, PVE checks it)
        function CrCwBridgePick({ w, br, local, vnets }) {
            const { t, f } = w;
            if (br && br.state === 'error') {
                return <input id={w.id('net_bridge')} {...w.ctl('net_bridge', 'cr-input cr-vc-input cr-mono')} value={f.net_bridge}
                    spellCheck={false} autoComplete="off" placeholder="vmbr0" data-cr-cw-bridge-typed=""
                    onChange={(e) => w.set('net_bridge', e.target.value.trim())} />;
            }
            return (
                <select id={w.id('net_bridge')} {...w.ctl('net_bridge', 'cr-select cr-vc-input')} value={f.net_bridge} onChange={(e) => w.set('net_bridge', e.target.value)}>
                    {!f.net_bridge && <option value="">{t('crCwPick')}</option>}
                    {local.length > 0 && <optgroup label={t('crVcNicLocal')}>{local.map(b => <option key={b.iface} value={b.iface}>{b.iface}</option>)}</optgroup>}
                    {vnets.length > 0 && <optgroup label={t('crVcNicVnets')}>{vnets.map(b => <option key={b.iface} value={b.iface}>{b.iface}</option>)}</optgroup>}
                </select>
            );
        }

        function CrCwVmNetwork({ w }) {
            const { t, f } = w;
            const br = w.rd.bridges;
            const rows = crCwRows(br);
            const local = rows.filter(b => b.source !== 'sdn');
            const vnets = rows.filter(b => b.source === 'sdn');
            const off = f.net_none;
            const virtio = f.net_model === 'virtio';
            const models = [...CR_CW_NIC_FIRST, ...CR_VC_NIC_MODELS.filter(m => !CR_CW_NIC_FIRST.includes(m)).sort()];
            const nicName = (m) => (m === 'virtio' ? t('crCwNicVirtio') : m === 'vmxnet3' ? t('crCwNicVmxnet3') : CR_CW_NIC_NAME[m] || m);
            const advKeys = ['net_mtu', 'net_rate', 'net_queues'];
            const advCount = (f.net_disconnect ? 1 : 0) + advKeys.filter(k => crCwTrim(f[k]) !== '').length;
            return (
                <CrVcSection id="nic" title={t('crCwSecNic')}
                    aside={<CrCwToggle field="net_none" checked={f.net_none} label={t('crCwNoNic')} onChange={(c) => w.set('net_none', c)} />}>
                    {off ? <p className="cr-vc-hint" data-cr-cw-nonic="">{t('crCwNoNicHint')}</p> : (
                        <>
                            {br && br.state === 'error' && <CrNcState id="bridges" kind="error" onRetry={() => w.reload('bridges')}>{t('crCwReadFailed')}</CrNcState>}
                            <div className="cr-vc-grid">
                                <CrCwF w={w} field="net_bridge" label={t('crVcNicBridge')} tip={t('crVcTipNicBridge')}>
                                    <CrCwBridgePick w={w} br={br} local={local} vnets={vnets} />
                                </CrCwF>
                                <CrCwF w={w} field="net_tag" label={t('crVcNicVlan')} tip={t('crVcTipNicVlan')}>
                                    <input id={w.id('net_tag')} {...w.ctl('net_tag', 'cr-input cr-vc-input')} type="number" min="1" max="4094" step="1" value={f.net_tag}
                                        placeholder={t('crCwNone')} onChange={(e) => w.set('net_tag', e.target.value)} />
                                </CrCwF>
                                <CrCwF w={w} field="net_model" label={t('crVcNicModel')} tip={t('crVcTipNicModel')}>
                                    <select id={w.id('net_model')} {...w.ctl('net_model', 'cr-select cr-vc-input')} value={f.net_model} onChange={(e) => w.set('net_model', e.target.value)}>
                                        {models.map(m => <option key={m} value={m}>{nicName(m)}</option>)}
                                    </select>
                                </CrCwF>
                                <CrCwF w={w} field="net_macaddr" label={t('crVcNicMac')} tip={t('crVcTipNicMac')}>
                                    <input id={w.id('net_macaddr')} {...w.ctl('net_macaddr', 'cr-input cr-vc-input cr-mono')} value={f.net_macaddr} placeholder={t('crCwAuto')}
                                        spellCheck={false} autoComplete="off" onChange={(e) => w.set('net_macaddr', e.target.value)} />
                                </CrCwF>
                                <div className="cr-vc-field">
                                    <div className="cr-vc-label-row"><span className="cr-vc-label">{t('crVcNicFirewall')}</span></div>
                                    <CrCwToggle field="net_firewall" checked={f.net_firewall} label={f.net_firewall ? t('crVcOn') : t('crVcOff')} tip={t('crVcTipNicFirewall')}
                                        onChange={(c) => w.set('net_firewall', c)} />
                                </div>
                            </div>
                            <CrCwFold id="network-adv" title={t('crVcAdvanced')} count={advCount} alert={advKeys.some(k => w.err(k))} {...w.fold('network-adv')}>
                                <CrCwToggle field="net_disconnect" checked={f.net_disconnect} label={t('crCwDisconnected')} tip={t('crVcTipNicLink')}
                                    onChange={(c) => w.set('net_disconnect', c)} />
                                <div className="cr-vc-grid">
                                    <CrCwF w={w} field="net_mtu" label={t('crCwMtu')} tip={t('crVcTipNicMtu')} hint={virtio ? undefined : t('crCwVirtioOnly')}>
                                        <input id={w.id('net_mtu')} {...w.ctl('net_mtu', 'cr-input cr-vc-input')} type="number" min="1" max="65520" step="1"
                                            value={virtio ? f.net_mtu : ''} disabled={!virtio} placeholder={t('crVcNicMtuBridge')} onChange={(e) => w.set('net_mtu', e.target.value)} />
                                    </CrCwF>
                                    <CrCwF w={w} field="net_rate" label={t('crVcNicRate')} tip={t('crVcTipNicRate')}>
                                        <input id={w.id('net_rate')} {...w.ctl('net_rate', 'cr-input cr-vc-input')} type="number" min="0" step="any" value={f.net_rate}
                                            placeholder={t('crVcUnlimited')} onChange={(e) => w.set('net_rate', e.target.value)} />
                                    </CrCwF>
                                    <CrCwF w={w} field="net_queues" label={t('crVcNicQueues')} tip={t('crVcTipNicQueues')} hint={virtio ? undefined : t('crCwVirtioOnly')}>
                                        <input id={w.id('net_queues')} {...w.ctl('net_queues', 'cr-input cr-vc-input')} type="number" min="1" max="64" step="1"
                                            value={virtio ? f.net_queues : ''} disabled={!virtio} placeholder={t('crCwNone')} onChange={(e) => w.set('net_queues', e.target.value)} />
                                    </CrCwF>
                                </div>
                            </CrCwFold>
                        </>
                    )}
                </CrVcSection>
            );
        }

        // --- the container steps -------------------------------------------------------------------

        // the root-only flags of a container: [state key, label, tip, which kind of container has it]
        const CR_CW_CT_FLAGS = [['keyctl', 'crCwKeyctl', 'crCwTipKeyctl', 'unpriv'], ['fuse', 'crCwFuse', 'crCwTipFuse', 'any'],
                                ['mknod', 'crCwMknod', 'crCwTipMknod', 'unpriv'], ['mount_nfs', 'crCwMountNfs', 'crCwTipMount', 'priv'],
                                ['mount_cifs', 'crCwMountCifs', 'crCwTipMount', 'priv']];

        function CrCwCtGeneral({ w }) {
            const { t, f } = w;
            const fileRef = useRef(null);
            const [fileErr, setFileErr] = useState('');
            // key files as PVE's wizard loads them: appended, one key a line; more than the server takes is refused here
            const loadKeys = (e) => {
                const files = Array.from((e.target && e.target.files) || []);
                e.target.value = '';
                if (!files.length) return;
                // the files together: many small ones are read and joined as well
                if (files.reduce((n, fl) => n + fl.size, 0) > CR_CW_KEYS_MAX) { setFileErr(t('crCwKeyFileTooBig')); return; }
                setFileErr('');
                Promise.all(files.map(fl => fl.text())).then(texts => {
                    const add = texts.map(x => x.trim()).filter(Boolean).join('\n');
                    if (add) w.setWith('ssh_public_keys', (old) => (crCwTrim(old) ? `${old.replace(/\s+$/, '')}\n${add}` : add));
                }).catch(() => setFileErr(t('crCwKeyFileUnread')));
            };
            const unpriv = !!f.unprivileged;
            const has = (which) => which === 'any' || (which === 'unpriv') === unpriv;
            const flagCount = CR_CW_CT_FLAGS.filter(([k, , , which]) => f[k] && has(which) && !w.rootRefused).length;
            const off = CR_CW_CT_FLAGS.filter(([, , , which]) => !has(which));
            const flagErr = ['features', 'keyctl', 'fuse', 'mknod', 'mount'].map(k => w.err(k)).find(Boolean) || '';
            return (
                <>
                    <CrVcSection id="identity" title={t('crVcSecIdentity')}>
                        <CrCwIdentity w={w} />
                    </CrVcSection>
                    <CrVcSection id="root" title={t('crCwSecRoot')}>
                        <div className="cr-vc-grid cr-vc-grid-2">
                            <CrCwF w={w} field="password" label={t('password')} hint={t('crCwPasswordHint')}>
                                <input id={w.id('password')} {...w.ctl('password', 'cr-input cr-vc-input')} type="password" autoComplete="new-password"
                                    value={f.password} onChange={(e) => w.set('password', e.target.value)} />
                            </CrCwF>
                            <CrCwF w={w} field="password_again" label={t('crCwPasswordAgain')}>
                                <input id={w.id('password_again')} {...w.ctl('password_again', 'cr-input cr-vc-input')} type="password" autoComplete="new-password"
                                    value={f.password_again} onChange={(e) => w.set('password_again', e.target.value)} />
                            </CrCwF>
                        </div>
                        <CrCwF w={w} field="ssh_public_keys" label={t('crCwSshKeys')} tip={t('crCwTipSshKeys')}>
                            <textarea id={w.id('ssh_public_keys')} {...w.ctl('ssh_public_keys', 'cr-vc-textarea cr-cw-notes cr-mono')} rows={3}
                                spellCheck={false} autoComplete="off" placeholder="ssh-ed25519 AAAA... user@host" value={f.ssh_public_keys}
                                onChange={(e) => w.set('ssh_public_keys', e.target.value)} />
                            <div className="cr-cw-keyrow">
                                <CrButton icon={<Icons.Upload />} onClick={() => fileRef.current && fileRef.current.click()} data-cr-cw-keyfile="">
                                    {t('crCwLoadKeyFile')}
                                </CrButton>
                                <input ref={fileRef} type="file" accept=".pub,.txt,text/plain" multiple hidden onChange={loadKeys} data-cr-cw-keyfile-input="" />
                                {fileErr && <p className="cr-vc-error" role="alert" data-cr-cw-error="keyfile">{fileErr}</p>}
                            </div>
                        </CrCwF>
                    </CrVcSection>
                    <CrVcSection id="container" title={t('crCwSecContainer')}>
                        <div className="cr-cw-switches">
                            <CrCwToggle field="unprivileged" checked={unpriv} label={t('crCwUnpriv')} tip={t('crCwTipUnpriv')} onChange={(c) => w.set('unprivileged', c)} />
                            <CrCwToggle field="nesting" checked={unpriv && f.nesting} disabled={!unpriv} label={t('crCwNesting')} tip={t('crCwTipNesting')}
                                onChange={(c) => w.set('nesting', c)} />
                        </div>
                        {!unpriv && <p className="cr-vc-hint" data-cr-cw-why-off="nesting">{`${t('crCwNesting')}: ${t('crCwUnprivOnly')}`}</p>}
                        <CrCwFold id="ct-features" title={t('crCwFeatures')} count={flagCount} alert={!!flagErr} {...w.fold('ct-features')}>
                            <p className="cr-vc-hint">{t('crCwRootFeatures')}</p>
                            {w.rootRefused && <CrUpdNote tone="warning" id="rootrefused">{pveRootReasonText(t, w.rootRefused)}</CrUpdNote>}
                            <div className="cr-cw-switches">
                                {CR_CW_CT_FLAGS.map(([k, label, tip, which]) => (
                                    <CrCwToggle key={k} field={k} checked={!!f[k] && has(which) && !w.rootRefused} disabled={!has(which) || !!w.rootRefused}
                                        label={t(label)} tip={t(tip)} onChange={(c) => w.set(k, c)} />
                                ))}
                            </div>
                            {!w.rootRefused && (
                                <p className="cr-vc-hint" data-cr-cw-why-off="features">
                                    {`${off.map(x => t(x[1])).join(', ')}: ${unpriv ? t('crCwPrivilegedOnly') : t('crCwUnprivOnly')}`}
                                </p>
                            )}
                            {flagErr && <p className="cr-vc-error" role="alert" data-cr-cw-error="features">{flagErr}</p>}
                        </CrCwFold>
                    </CrVcSection>
                    <CrCwGuestCards w={w} />
                </>
            );
        }

        const crCwCores = (t, v) => (crCwTrim(v) === '1' ? t('crCwCoresSumOne') : crCwT(t, 'crCwCoresSum', { n: crCwWhole(v, 1) ? Number(v) : '-' }));
        // a template's size: MiB below a GiB
        const crCwSizeText = (bytes) => (Number(bytes) >= CR_CW_GIB ? `${crCwGib(bytes)} GiB` : `${Math.max(1, Math.round((Number(bytes) || 0) / 1048576))} MiB`);
        // a template by its short name, without its storage and the archive's extension
        const crCwTplName = (volid) => String(volid || '').replace(/^[^:]+:(vztmpl\/)?/, '').replace(/\.tar(?:\.[A-Za-z0-9]+)?$/, '');

        function CrCwCtTemplate({ w }) {
            const { t, f } = w;
            const [filter, setFilter] = useState('');
            const st = w.rd.tmplStorages;
            const stores = crCwRows(st);
            const read = f.tmpl_storage ? w.rd[`tpl:${f.tmpl_storage}`] : null;
            const rows = crCwRows(read);
            // PVE's archFilter: a template of another architecture than the node's is hidden until asked for
            const nodeArch = (w.nodeRows.find(n => n.node === f.node) || {}).arch || 'amd64';
            const foreign = (r) => { const a = crCwTplArch(r.volid); return !!a && a !== nodeArch; };
            const hidden = f.all_arch ? 0 : rows.filter(r => foreign(r) && r.volid !== f.template).length;
            const shown = rows.filter(r => r.volid === f.template
                || ((f.all_arch || !foreign(r)) && (!filter || r.volid.toLowerCase().includes(filter.toLowerCase()))));
            const pickedArch = crCwTplArch(f.template);
            const fileOf = (v) => v.replace(/^[^:]+:(vztmpl\/)?/, '');
            return (
                <CrVcSection id="template" title={t('template')}>
                    {st && st.state === 'error' && <CrNcState id="tmplstorages" kind="error" onRetry={() => w.reload('tmplStorages')}>{t('crCwReadFailed')}</CrNcState>}
                    {(!st || st.state === 'loading') && !stores.length && <CrNcState id="tmplstorages" kind="loading" />}
                    {st && st.state === 'ok' && !stores.length && <CrNcState id="notmplstorage" kind="info">{crCwT(t, 'crCwNoTmplStorage', { node: f.node })}</CrNcState>}
                    {stores.length > 0 && (
                        <>
                            <div className="cr-vc-grid cr-vc-grid-2">
                                <CrCwF w={w} field="tmpl_storage" label={t('crCwTemplateStorage')}>
                                    <select id={w.id('tmpl_storage')} {...w.ctl('tmpl_storage', 'cr-select cr-vc-input')} value={f.tmpl_storage}
                                        onChange={(e) => w.setMany({ tmpl_storage: e.target.value, template: '' })}>
                                        {!f.tmpl_storage && <option value="">{t('crCwPick')}</option>}
                                        {stores.map(s => <option key={s.storage} value={s.storage}>{s.storage}</option>)}
                                    </select>
                                </CrCwF>
                                <div className="cr-vc-field">
                                    <div className="cr-vc-label-row"><label className="cr-vc-label" htmlFor="cr-cw-tplfilter">{t('crCwTemplateFilter')}</label></div>
                                    <span className="cr-cw-search">
                                        <span className="cr-ico" aria-hidden="true"><Icons.Search className="w-3.5 h-3.5" /></span>
                                        <input id="cr-cw-tplfilter" className="cr-input cr-vc-input" value={filter} spellCheck={false} autoComplete="off"
                                            data-cr-cw-filter="template" onChange={(e) => setFilter(e.target.value)}
                                            onKeyDown={(e) => { if (e.key === 'Escape' && filter) { e.preventDefault(); e.stopPropagation(); setFilter(''); } }} />
                                    </span>
                                </div>
                            </div>
                            <CrCwF w={w} field="template" label={t('template')} hint={crCwT(t, 'crCwNodeArch', { arch: nodeArch })}>
                                {read && read.state === 'error' ? (
                                    <CrNcState id="templates" kind="error" onRetry={() => w.templates(f.tmpl_storage)}>{t('crCwReadFailed')}</CrNcState>
                                ) : (
                                    <select id={w.id('template')} {...w.ctl('template', 'cr-select cr-vc-input')} value={f.template}
                                        onChange={(e) => w.set('template', e.target.value)}>
                                        <option value="">{!read || read.state === 'loading' ? t('crNcReading') : (rows.length ? t('crCwPick') : t('crCwNoTemplates'))}</option>
                                        {shown.map(r => (
                                            <option key={r.volid} value={r.volid} title={r.volid}>
                                                {`${fileOf(r.volid)} · ${crCwTplArch(r.volid) || '-'} · ${crCwSizeText(r.size)}`}
                                            </option>
                                        ))}
                                    </select>
                                )}
                            </CrCwF>
                            <CrCwToggle field="all_arch" checked={f.all_arch} label={t('crCwAllArch')} onChange={(c) => w.set('all_arch', c)} />
                            {hidden > 0 && <p className="cr-vc-hint" data-cr-cw-arch-hidden={hidden}>{crCwT(t, hidden === 1 ? 'crCwArchHiddenOne' : 'crCwArchHidden', { n: hidden })}</p>}
                            {pickedArch && pickedArch !== nodeArch && (
                                <CrUpdNote tone="warning" id="arch">{crCwT(t, 'crCwArchOther', { arch: pickedArch, node: f.node, nodeArch })}</CrUpdNote>
                            )}
                        </>
                    )}
                </CrVcSection>
            );
        }

        // the mount options of a volume as a row of boxes
        function CrCwMountOpts({ w, field, value, list, onPick }) {
            const { t } = w;
            return (
                <CrCwF w={w} field={field} label={t('crCwMountOpts')} group>
                    <div className="cr-cw-checks" role="group" aria-label={t('crCwMountOpts')} data-cr-cw-field={field}>
                        {list.map(o => (
                            <label key={o} className="cr-bp-check">
                                <input type="checkbox" checked={value.includes(o)} data-cr-cw-opt={o}
                                    onChange={(e) => onPick(e.target.checked ? [...value, o] : value.filter(x => x !== o))} />
                                <span className="cr-mono">{o}</span>
                            </label>
                        ))}
                    </div>
                </CrCwF>
            );
        }

        // the root disk (i 0) or a mount point of a container
        function CrCwVolume({ w, d, i, rows }) {
            const { t, f } = w;
            const root = i === 0;
            const fld = (k) => crCwCtField(i, k);
            const set = (patch) => w.setDisk(i, patch);
            const quotaOk = !f.unprivileged && !crCwZfs(rows, d.storage);
            const slot = root ? 'rootfs' : `mp${i - 1}`;
            const advKeys = ['ro', 'quota', 'acl', 'mountoptions', 'replicate', 'keepattrs', 'idmap'];
            const advCount = (!root && d.ro ? 1 : 0) + (d.quota && quotaOk ? 1 : 0) + (d.acl ? 1 : 0) + (d.mountoptions.length ? 1 : 0)
                + (d.replicate ? 0 : 1) + (!root && d.keepattrs ? 1 : 0) + (!root && crCwTrim(d.idmap) ? 1 : 0);
            return (
                <div className="cr-vc-card cr-cw-disk" data-cr-cw-disk={i} data-kind={root ? 'rootfs' : 'mp'}>
                    <div className="cr-vc-card-head">
                        <span className="cr-ico" aria-hidden="true"><Icons.HardDrive className="w-4 h-4" /></span>
                        <span className="cr-vc-card-id cr-mono" data-cr-cw-slot={slot}>{slot}</span>
                        {d.storage && <span className="cr-vc-chip">{d.storage}</span>}
                        <span className="cr-vc-card-meta">{CR_CW_SIZE.test(crCwTrim(d.size)) ? `${crCwTrim(d.size)} GiB` : '-'}</span>
                        {root ? <span className="cr-vc-card-meta">{t('crCwRootDisk')}</span>
                            : <span className="cr-vc-card-meta cr-mono">{crCwTrim(d.path)}</span>}
                        {!root && (
                            <div className="cr-vc-card-acts">
                                <button type="button" className="cr-icon-btn" aria-label={t('crCwRemoveMp')} title={t('crCwRemoveMp')}
                                    data-cr-cw-remove={i} onClick={() => w.removeDisk(i)}>
                                    <span className="cr-ico" aria-hidden="true"><Icons.Trash /></span>
                                </button>
                            </div>
                        )}
                    </div>
                    <div className={root ? 'cr-vc-grid cr-vc-grid-2' : 'cr-cw-grid-4'}>
                        <CrCwStorage w={w} field={fld('storage')} label={t('crCwStorage')} rows={rows} value={d.storage} size={d.size}
                            onPick={(v) => set({ storage: v })} />
                        <CrCwF w={w} field={fld('size')} label={t('crCwSizeGib')}>
                            <input id={w.id(fld('size'))} {...w.ctl(fld('size'), 'cr-input cr-vc-input')} type="number" min="0.001" step="1" value={d.size}
                                onChange={(e) => set({ size: e.target.value })} />
                        </CrCwF>
                        {!root && (
                            <CrCwF w={w} field={fld('path')} label={t('crCwMpPath')}>
                                <input id={w.id(fld('path'))} {...w.ctl(fld('path'), 'cr-input cr-vc-input cr-mono')} value={d.path} spellCheck={false}
                                    autoComplete="off" placeholder="/mnt/data0" onChange={(e) => set({ path: e.target.value })} />
                            </CrCwF>
                        )}
                        {!root && (
                            <div className="cr-vc-field">
                                <div className="cr-vc-label-row"><span className="cr-vc-label">{t('crVcDiskBackup')}</span></div>
                                <CrCwToggle field={fld('backup')} checked={d.backup} label={d.backup ? t('crVcOn') : t('crVcOff')} tip={t('crCwTipMpBackup')}
                                    onChange={(c) => set({ backup: c })} />
                            </div>
                        )}
                    </div>
                    <CrCwFold id={`disk-${d.id}`} title={t('crVcAdvanced')} count={advCount} alert={advKeys.some(k => w.err(fld(k)))} {...w.fold(`disk-${d.id}`)}>
                        <div className="cr-cw-switches">
                            {!root && <CrCwToggle field={fld('ro')} checked={d.ro} label={t('crVcDiskRo')} tip={t('crVcTipDiskRo')} onChange={(c) => set({ ro: c })} />}
                            <CrCwToggle field={fld('quota')} checked={d.quota && quotaOk} disabled={!quotaOk} label={t('crCwQuota')} tip={t('crCwTipQuota')}
                                onChange={(c) => set({ quota: c })} />
                            <CrCwToggle field={fld('replicate')} checked={d.replicate} label={t('crVcDiskReplicate')} tip={t('crVcTipDiskReplicate')}
                                onChange={(c) => set({ replicate: c })} />
                            {!root && (
                                <CrCwToggle field={fld('keepattrs')} checked={d.keepattrs} label={t('crCwKeepattrs')}
                                    tip={`${t('crCwTipKeepattrs')} ${crCwT(t, 'crCwNeedsVersion', { v: CR_CW_CT_SINCE.keepattrs })}`} onChange={(c) => set({ keepattrs: c })} />
                            )}
                        </div>
                        {!quotaOk && <p className="cr-vc-hint" data-cr-cw-why-off={fld('quota')}>{t('crCwQuotaNo')}</p>}
                        {['ro', 'quota', 'replicate', 'keepattrs'].filter(k => w.err(fld(k))).map(k => (
                            <p key={k} id={`${crCwFieldId(fld(k))}-err`} className="cr-vc-error" role="alert" data-cr-cw-error={fld(k)}>{w.err(fld(k))}</p>
                        ))}
                        <div className="cr-cw-diskrow">
                            <CrCwF w={w} field={fld('acl')} label={t('crCwAcl')} tip={t('crCwTipAcl')} group>
                                <span className="cr-vc-seg" role="radiogroup" aria-label={t('crCwAcl')} data-cr-cw-field={fld('acl')}>
                                    {[['', 'crVcFlagDefault'], ['1', 'crVcOn'], ['0', 'crVcOff']].map(([v, k]) => (
                                        <button key={k} type="button" role="radio" aria-checked={d.acl === v} data-cr-cw-choice={v || 'default'}
                                            className={`cr-vc-seg-btn${d.acl === v ? ' cr-vc-seg-on' : ''}${d.acl === v && v === '0' ? ' cr-vc-seg-off' : ''}`}
                                            onClick={() => set({ acl: v })}>{t(k)}</button>
                                    ))}
                                </span>
                            </CrCwF>
                            <CrCwMountOpts w={w} field={fld('mountoptions')} value={d.mountoptions} list={root ? CR_CW_ROOTFS_OPTS : CR_CW_MOUNT_OPTS}
                                onPick={(v) => set({ mountoptions: v })} />
                        </div>
                        {!root && (
                            <CrCwF w={w} field={fld('idmap')} label={t('crCwIdmap')} tip={t('crCwTipIdmap')}
                                hint={crCwT(t, 'crCwNeedsVersion', { v: CR_CW_CT_SINCE.idmap })}>
                                <div className="cr-cw-inline">
                                    <input id={w.id(fld('idmap'))} {...w.ctl(fld('idmap'), 'cr-input cr-vc-input cr-mono')} value={d.idmap} spellCheck={false}
                                        autoComplete="off" placeholder="u:1000:1000:1;g:1000:1000:1" onChange={(e) => set({ idmap: e.target.value })} />
                                    <CrButton variant="ghost" onClick={() => set({ idmap: 'passthrough' })} data-cr-cw-passthrough={i}>{t('crCwIdmapPassthrough')}</CrButton>
                                </div>
                            </CrCwF>
                        )}
                    </CrCwFold>
                </div>
            );
        }

        function CrCwCtDisks({ w }) {
            const { t, f } = w;
            const st = w.rd.storages;
            const rows = crCwRows(st);
            const sum = crCwT(t, f.disks.length === 1 ? 'crCwDiskSumOne' : 'crCwDisksSum', { n: f.disks.length, gib: w.diskGib });
            return (
                <CrVcSection id="disks" title={t('crVcSecDisks')}
                    aside={<span className="cr-vc-sec-acts">
                        <span className="cr-vc-sec-sum" data-cr-cw-disks-sum="">{sum}</span>
                        <CrButton variant="primary" className="cr-vc-group-act" icon={<Icons.Plus />} onClick={() => w.addDisk('mp')}
                            data-cr-cw-add="mp">{t('crCwAddMp')}</CrButton>
                    </span>}>
                    {st && st.state === 'error' && <CrNcState id="storages" kind="error" onRetry={() => w.reload('storages')}>{t('crCwReadFailed')}</CrNcState>}
                    {(!st || st.state === 'loading') && !rows.length && <CrNcState id="storages" kind="loading" />}
                    {w.err('storage') && !rows.length && st && st.state === 'ok' && (
                        <p id={`${crCwFieldId('storage')}-err`} className="cr-vc-error" role="alert" data-cr-cw-error="storage">{w.err('storage')}</p>
                    )}
                    {st && st.state === 'ok' && !rows.length && !w.err('storage') && (
                        <CrNcState id="nostorage" kind="info">{crCwT(t, 'crCwNoCtStorage', { node: f.node })}</CrNcState>
                    )}
                    {f.disks.map((d, i) => <CrCwVolume key={d.id} w={w} d={d} i={i} rows={rows} />)}
                </CrVcSection>
            );
        }

        function CrCwCtCpu({ w }) {
            const { t, f } = w;
            const nodeRow = w.nodeRows.find(n => n.node === f.node) || {};
            const over = Number(nodeRow.cpus) > 0 && crCwWhole(f.cores, 1) && Number(f.cores) > Number(nodeRow.cpus);
            const advKeys = ['cpulimit', 'cpuunits'];
            return (
                <CrVcSection id="cpu" title={t('crVcSecCpu')}
                    aside={<span className="cr-vc-sec-sum" data-cr-cw-sum="cpu">{crCwCores(t, f.cores)}</span>}>
                    <div className="cr-vc-grid">
                        <CrCwF w={w} field="cores" label={t('cores')} tip={t('crCwTipCtCores')}
                            hint={over ? crCwT(t, 'crCwCoresOverNode', { node: f.node, n: nodeRow.cpus }) : undefined}>
                            <input id={w.id('cores')} {...w.ctl('cores', 'cr-input cr-vc-input')} type="number" min="1" max="8192" step="1" value={f.cores}
                                onChange={(e) => w.set('cores', e.target.value)} />
                        </CrCwF>
                    </div>
                    <CrCwFold id="cpu-adv" title={t('crVcAdvCpu')} count={advKeys.filter(k => crCwTrim(f[k]) !== '').length}
                        alert={advKeys.some(k => w.err(k))} {...w.fold('cpu-adv')}>
                        <div className="cr-vc-grid">
                            <CrCwF w={w} field="cpulimit" label={t('crVcLblCpulimit')} tip={t('crVcTipCpulimit')}>
                                <input id={w.id('cpulimit')} {...w.ctl('cpulimit', 'cr-input cr-vc-input')} type="number" min="0" max="8192" step="0.01" value={f.cpulimit}
                                    placeholder={t('crVcUnlimited')} onChange={(e) => w.set('cpulimit', e.target.value)} />
                            </CrCwF>
                            <CrCwF w={w} field="cpuunits" label={t('crVcLblCpuunits')} tip={t('crCwTipCtCpuunits')}>
                                <input id={w.id('cpuunits')} {...w.ctl('cpuunits', 'cr-input cr-vc-input')} type="number" min="1" max="10000" step="1" value={f.cpuunits}
                                    placeholder="100" onChange={(e) => w.set('cpuunits', e.target.value)} />
                            </CrCwF>
                        </div>
                    </CrCwFold>
                </CrVcSection>
            );
        }

        function CrCwCtMemory({ w }) {
            const { t, f } = w;
            const nodeRow = w.nodeRows.find(n => n.node === f.node) || {};
            const nodeMib = Number(nodeRow.mem_total) ? Number(nodeRow.mem_total) / 1048576 : 0;
            const over = nodeMib && crCwWhole(f.memory, 16) && Number(f.memory) > nodeMib;
            const memGib = crCwWhole(f.memory, 1) ? Math.round(Number(f.memory) / 1024 * 100) / 100 : '-';
            return (
                <CrVcSection id="memory" title={t('crVcSecMemory')} aside={<span className="cr-vc-sec-sum" data-cr-cw-sum="memory">{`${memGib} GiB`}</span>}>
                    <div className="cr-vc-grid cr-vc-grid-2">
                        <CrCwF w={w} field="memory" label={t('crCwMemory')} tip={t('crCwTipCtMemory')}
                            hint={over ? crCwT(t, 'crCwMemoryOverNode', { node: f.node, gib: crCwGib(nodeRow.mem_total) }) : undefined}>
                            <div data-cr-cw-field="memory">
                                <CrVcSize id="cw-memory" t={t} label={t('crCwMemory')} value={f.memory} invalid={!!w.err('memory')}
                                    onValue={(v) => w.set('memory', v)} />
                            </div>
                        </CrCwF>
                        <CrCwF w={w} field="swap" label={t('swap')} tip={t('crCwTipSwap')}>
                            <div data-cr-cw-field="swap">
                                <CrVcSize id="cw-swap" t={t} label={t('swap')} value={f.swap} invalid={!!w.err('swap')} onValue={(v) => w.set('swap', v)} />
                            </div>
                        </CrCwF>
                    </div>
                </CrVcSection>
            );
        }

        // an IPv4 or IPv6 card: the mode, and the address and gateway of a static one
        function CrCwIpCard({ w, ver }) {
            const { t, f } = w;
            const [mode, ip, gw] = ver === 4 ? ['net_ip_type', 'net_ip', 'net_gw'] : ['net_ip6_type', 'net_ip6', 'net_gw6'];
            const modes = [{ v: 'static', label: t('crCwIpStatic') }, { v: 'dhcp', label: t('crCwIpDhcp') }];
            if (ver === 6) modes.push({ v: 'slaac', label: t('crCwIpSlaac') });
            return (
                <CrVcSection id={`ipv${ver}`} title={t(ver === 4 ? 'crCwSecIpv4' : 'crCwSecIpv6')}>
                    <CrCwF w={w} field={mode} label={t('crCwIpMode')} group>
                        <CrCwSeg field={mode} value={f[mode]} label={`${t(ver === 4 ? 'crCwSecIpv4' : 'crCwSecIpv6')}: ${t('crCwIpMode')}`}
                            onPick={(v) => w.set(mode, v)} options={modes} />
                    </CrCwF>
                    {f[mode] === 'static' && (
                        <div className="cr-vc-grid cr-vc-grid-2">
                            <CrCwF w={w} field={ip} label={t(ver === 4 ? 'crCwIpv4Cidr' : 'crCwIpv6Cidr')}
                                hint={crCwTrim(f[ip]) ? undefined : t(ver === 4 ? 'crCwIp4None' : 'crCwIp6None')}>
                                <input id={w.id(ip)} {...w.ctl(ip, 'cr-input cr-vc-input cr-mono')} value={f[ip]} spellCheck={false} autoComplete="off"
                                    placeholder={ver === 4 ? '192.0.2.10/24' : '2001:db8::10/64'} onChange={(e) => w.set(ip, e.target.value)} />
                            </CrCwF>
                            <CrCwF w={w} field={gw} label={t(ver === 4 ? 'crCwGw4' : 'crCwGw6')}>
                                <input id={w.id(gw)} {...w.ctl(gw, 'cr-input cr-vc-input cr-mono')} value={f[gw]} spellCheck={false} autoComplete="off"
                                    placeholder={ver === 4 ? '192.0.2.1' : '2001:db8::1'} onChange={(e) => w.set(gw, e.target.value)} />
                            </CrCwF>
                        </div>
                    )}
                </CrVcSection>
            );
        }

        function CrCwCtNetwork({ w }) {
            const { t, f } = w;
            const br = w.rd.bridges;
            const rows = crCwRows(br);
            const local = rows.filter(b => b.source !== 'sdn');
            const vnets = rows.filter(b => b.source === 'sdn');
            const advKeys = ['net_mtu', 'net_rate', 'net_host_managed'];
            const advCount = (f.net_disconnected ? 1 : 0) + (f.net_host_managed ? 1 : 0) + ['net_mtu', 'net_rate'].filter(k => crCwTrim(f[k]) !== '').length;
            return (
                <>
                    <CrVcSection id="nic" title={t('crCwSecNic')}>
                        {br && br.state === 'error' && <CrNcState id="bridges" kind="error" onRetry={() => w.reload('bridges')}>{t('crCwReadFailed')}</CrNcState>}
                        <div className="cr-vc-grid">
                            <CrCwF w={w} field="net_name" label={t('crCwNicName')} tip={t('crCwTipNicName')}>
                                <input id={w.id('net_name')} {...w.ctl('net_name', 'cr-input cr-vc-input cr-mono')} value={f.net_name} spellCheck={false}
                                    autoComplete="off" placeholder="eth0" onChange={(e) => w.set('net_name', e.target.value)} />
                            </CrCwF>
                            <CrCwF w={w} field="net_bridge" label={t('crVcNicBridge')} tip={t('crVcTipNicBridge')}>
                                <CrCwBridgePick w={w} br={br} local={local} vnets={vnets} />
                            </CrCwF>
                            <CrCwF w={w} field="net_tag" label={t('crVcNicVlan')} tip={t('crVcTipNicVlan')}>
                                <input id={w.id('net_tag')} {...w.ctl('net_tag', 'cr-input cr-vc-input')} type="number" min="1" max="4094" step="1" value={f.net_tag}
                                    placeholder={t('crCwNone')} onChange={(e) => w.set('net_tag', e.target.value)} />
                            </CrCwF>
                            <CrCwF w={w} field="net_macaddr" label={t('crVcNicMac')} tip={t('crVcTipNicMac')}>
                                <input id={w.id('net_macaddr')} {...w.ctl('net_macaddr', 'cr-input cr-vc-input cr-mono')} value={f.net_macaddr} placeholder={t('crCwAuto')}
                                    spellCheck={false} autoComplete="off" onChange={(e) => w.set('net_macaddr', e.target.value)} />
                            </CrCwF>
                            <div className="cr-vc-field">
                                <div className="cr-vc-label-row"><span className="cr-vc-label">{t('crVcNicFirewall')}</span></div>
                                <CrCwToggle field="net_firewall" checked={f.net_firewall} label={f.net_firewall ? t('crVcOn') : t('crVcOff')} tip={t('crCwTipCtFirewall')}
                                    onChange={(c) => w.set('net_firewall', c)} />
                            </div>
                        </div>
                        <CrCwFold id="network-adv" title={t('crVcAdvanced')} count={advCount} alert={advKeys.some(k => w.err(k))} {...w.fold('network-adv')}>
                            <div className="cr-cw-switches">
                                <CrCwToggle field="net_disconnected" checked={f.net_disconnected} label={t('crCwDisconnected')} tip={t('crCwTipCtLink')}
                                    onChange={(c) => w.set('net_disconnected', c)} />
                                <CrCwToggle field="net_host_managed" checked={f.net_host_managed} label={t('crCwHostManaged')} tip={t('crCwTipHostManaged')}
                                    onChange={(c) => w.set('net_host_managed', c)} />
                            </div>
                            {w.err('net_host_managed') && <p id={`${crCwFieldId('net_host_managed')}-err`} className="cr-vc-error" role="alert" data-cr-cw-error="net_host_managed">{w.err('net_host_managed')}</p>}
                            <div className="cr-vc-grid">
                                <CrCwF w={w} field="net_mtu" label={t('crCwMtu')} tip={t('crCwTipCtMtu')}>
                                    <input id={w.id('net_mtu')} {...w.ctl('net_mtu', 'cr-input cr-vc-input')} type="number" min="64" max="65535" step="1"
                                        value={f.net_mtu} placeholder={t('crCwSameAsBridge')} onChange={(e) => w.set('net_mtu', e.target.value)} />
                                </CrCwF>
                                <CrCwF w={w} field="net_rate" label={t('crVcNicRate')} tip={t('crVcTipNicRate')}>
                                    <input id={w.id('net_rate')} {...w.ctl('net_rate', 'cr-input cr-vc-input')} type="number" min="0" step="any" value={f.net_rate}
                                        placeholder={t('crVcUnlimited')} onChange={(e) => w.set('net_rate', e.target.value)} />
                                </CrCwF>
                            </div>
                        </CrCwFold>
                    </CrVcSection>
                    <div className="cr-vc-cols cr-cw-cols">
                        <CrCwIpCard w={w} ver={4} />
                        <CrCwIpCard w={w} ver={6} />
                    </div>
                </>
            );
        }

        function CrCwCtDns({ w }) {
            const { t, f } = w;
            return (
                <CrVcSection id="dns" title={t('dns')}>
                    <div className="cr-vc-grid cr-vc-grid-2">
                        <CrCwF w={w} field="dns_domain" label={t('crCwDnsDomain')} hint={t('crCwDnsDomainHint')}>
                            <input id={w.id('dns_domain')} {...w.ctl('dns_domain', 'cr-input cr-vc-input')} value={f.dns_domain} spellCheck={false}
                                autoComplete="off" placeholder={t('useHostSettings')} onChange={(e) => w.set('dns_domain', e.target.value)} />
                        </CrCwF>
                        <CrCwF w={w} field="dns_servers" label={t('crCwDnsServers')} hint={t('crCwDnsServersHint')}>
                            <input id={w.id('dns_servers')} {...w.ctl('dns_servers', 'cr-input cr-vc-input cr-mono')} value={f.dns_servers} spellCheck={false}
                                autoComplete="off" placeholder={t('useHostSettings')} onChange={(e) => w.set('dns_servers', e.target.value)} />
                        </CrCwF>
                    </div>
                </CrVcSection>
            );
        }

        // --- Confirm -------------------------------------------------------------------------------

        // which card of Confirm a PVE parameter goes to; the rest goes to Other, nothing is hidden
        function crCwKeyStep(kind, key) {
            if (kind === 'lxc') {
                if (['vmid', 'hostname', 'pool', 'tags', 'description', 'protection', 'onboot', 'startup', 'unprivileged', 'features',
                     'password', 'ssh-public-keys', 'ha-managed'].includes(key)) return 'general';
                if (key === 'ostemplate') return 'template';
                if (key === 'rootfs' || /^mp\d+$/.test(key)) return 'disks';
                if (['cores', 'cpulimit', 'cpuunits'].includes(key)) return 'cpu';
                if (['memory', 'swap'].includes(key)) return 'memory';
                if (key === 'net0') return 'network';
                if (['searchdomain', 'nameserver'].includes(key)) return 'dns';
                return 'other';
            }
            if (['vmid', 'name', 'pool', 'tags', 'description', 'onboot', 'startup', 'protection', 'ha-managed'].includes(key)) return 'general';
            if (['ostype', 'ide2', 'ide3'].includes(key)) return 'os';
            if (['bios', 'machine', 'efidisk0', 'tpmstate0', 'scsihw', 'agent', 'vga'].includes(key) || /^serial[0-3]$/.test(key)) return 'system';
            if (/^(scsi|virtio|sata|ide)\d+$/.test(key) || key === 'boot') return 'disks';
            if (['cpu', 'sockets', 'cores', 'vcpus', 'cpulimit', 'cpuunits', 'affinity', 'numa'].includes(key)) return 'cpu';
            if (['memory', 'balloon', 'shares', 'allow-ksm'].includes(key)) return 'memory';
            if (key === 'net0') return 'network';
            return 'other';
        }

        // the parameters as Proxmox VE gets them: key and value in mono, as the VM config shows a volume
        // or a NIC; a value the server hides is a word, not a parameter, and stays in the text font
        function CrCwKv({ rows }) {
            return (
                <dl className="cr-nc-kv cr-cw-kv">
                    {rows.map(([k, v, hid]) => (
                        <div key={k} className="cr-nc-kv-row" data-cr-cw-kv={k}>
                            <dt className="cr-mono">{k}</dt>
                            <dd className={hid ? 'cr-cw-kv-val cr-cw-kv-hidden' : 'cr-cw-kv-val cr-mono'}>{v}</dd>
                        </div>
                    ))}
                </dl>
            );
        }

        function CrCwConfirm({ w }) {
            const { t, f } = w;
            const pv = w.preview;
            const steps = CR_CW_STEPS[w.kind];
            const ans = pv.state === 'ok' ? pv.answer : null;
            const params = ans && ans.params && typeof ans.params === 'object' ? ans.params : {};
            const hidden = ans && Array.isArray(ans.hidden) ? ans.hidden : [];
            const groups = {};
            Object.keys(params).filter(k => k !== 'start').sort().forEach(k => {
                const s = crCwKeyStep(w.kind, k);
                (groups[s] = groups[s] || []).push(hidden.includes(k) ? [k, t('crCwHidden'), true] : [k, String(params[k])]);
            });
            const gib = w.diskGib;
            const ha = ans && ans.ha && ans.ha.how === 'post' ? ans.ha : null;
            const quota = ans && ans.quota;
            const notes = [...((ans && Array.isArray(ans.warnings)) ? ans.warnings : []),
                           ...(quota && quota.enforce === 'warn' && quota.ok === false && Array.isArray(quota.violations) ? [crCwT(t, 'crCwQuotaWarn', { v: quota.violations.join(', ') })] : [])];
            const ct = w.kind === 'lxc';
            const gibOf = (mb) => `${Math.round(Number(mb) / 1024 * 100) / 100} GiB`;
            const bridge = crCwTrim(f.net_tag) ? `${f.net_bridge} / VLAN ${crCwTrim(f.net_tag)}` : f.net_bridge;
            // short facts on one line each, as the VM config's state tiles: [id, label, value, how, title], how
            // 'num' for figures (tabular), 'wide' for the template's tile; the type of CPU is in the CPU card below
            const disks = ['disks', t('crCwStepDisks'), crCwT(t, f.disks.length === 1 ? 'crCwDiskSumOne' : 'crCwDisksSum', { n: f.disks.length, gib }), 'num'];
            const vcpus = crCwWhole(f.sockets, 1) && crCwWhole(f.cores, 1) ? Number(f.sockets) * Number(f.cores) : '-';
            const sum = ct ? [
                ['node', t('crVcNode'), f.node], ['vmid', t('crCwCtId'), crCwTrim(f.vmid), 'num'],
                ['name', t('hostname'), crCwTrim(f.hostname) || `ct-${crCwTrim(f.vmid)}`],
                ['template', t('template'), crCwTplName(f.template), 'wide', f.template],
                ['cpu', t('crCwStepCpu'), crCwCores(t, f.cores), 'num'], ['memory', t('crCwStepMemory'), gibOf(f.memory), 'num'],
                ['swap', t('swap'), gibOf(f.swap), 'num'], disks, ['network', t('crCwStepNetwork'), bridge],
            ] : [
                ['node', t('crVcNode'), f.node], ['vmid', t('crVcVmId'), crCwTrim(f.vmid), 'num'], ['name', t('name'), crCwTrim(f.name) || `vm-${crCwTrim(f.vmid)}`],
                ['cpu', t('crCwStepCpu'), vcpus === 1 ? t('crCwVcpusOne') : crCwT(t, 'crCwVcpus', { n: vcpus }), 'num'],
                ['memory', t('crCwStepMemory'), gibOf(f.memory), 'num'], disks,
                ['network', t('crCwStepNetwork'), f.net_none ? t('crCwNoNic') : bridge],
            ];
            return (
                <>
                    <CrVcSection id="summary" title={t('crCwSecSummary')}>
                        <div className={`cr-vc-state cr-cw-sum cr-cw-sum-${w.kind}`} data-cr-cw-summary="">
                            {sum.map(([id, k, v, how, full]) => (
                                <div key={id} className={how === 'wide' ? 'cr-vc-kv cr-cw-sum-wide' : 'cr-vc-kv'} data-cr-cw-tile={id}>
                                    <span>{k}</span>
                                    <strong className={how === 'num' ? 'cr-cw-num' : undefined} title={full || v}>{v}</strong>
                                </div>
                            ))}
                        </div>
                    </CrVcSection>
                    {pv.state === 'loading' && <CrNcState id="preview" kind="loading" data-cr-cw-preview="loading">{t('crCwPreviewReading')}</CrNcState>}
                    {ans && (
                        <div className="cr-cw-cards" data-cr-cw-preview="ok">
                            {[...steps.filter(s => s !== 'confirm'), 'other'].filter(s => groups[s]).map(s => (
                                <CrVcSection key={s} id={`kv-${s}`} title={s === 'other' ? t('crCwOther') : t(CR_CW_STEP_WORD[s])}
                                    aside={s === 'other' ? null : <CrButton variant="ghost" icon={<Icons.Edit />} onClick={() => w.go(steps.indexOf(s))} disabled={w.busy}
                                        data-cr-cw-edit={s} aria-label={`${t('crCwEdit')}: ${t(CR_CW_STEP_WORD[s])}`}>{t('crCwEdit')}</CrButton>}>
                                    <CrCwKv rows={groups[s]} />
                                </CrVcSection>
                            ))}
                            {ha && (
                                <CrVcSection id="after" title={t('crCwSecAfter')}>
                                    <p className="cr-cw-after" data-cr-cw-after="ha">
                                        {crCwT(t, 'crCwHaPost', { sid: `${ct ? 'ct' : 'vm'}:${params.vmid}`, state: t(f.start ? 'crCwHaAsStarted' : 'crCwHaAsStopped') })}
                                        {ha.group ? ` (${t('haGroup')}: ${ha.group})` : ''}
                                    </p>
                                </CrVcSection>
                            )}
                            {notes.map((n, i) => <CrUpdNote key={i} tone="warning" id={`warn-${i}`}>{String(n)}</CrUpdNote>)}
                        </div>
                    )}
                    {pv.state === 'error' && <div data-cr-cw-preview="error"></div>}
                    <div className="cr-cw-startrow">
                        <CrCwToggle field="start" checked={f.start && w.canStart} disabled={!w.canStart || w.busy} label={t('crCwStartAfter')} tip={t('crCwTipStartAfter')}
                            onChange={(c) => w.set('start', c)} />
                        {!w.canStart && <p className="cr-vc-hint">{t('crCwNoStartPerm')}</p>}
                        {w.canStart && f.ha_enabled && w.canHa && <p className="cr-vc-hint">{t('crCwHaStart')}</p>}
                    </div>
                </>
            );
        }

        // what the server answered a preview or a create it refused, at the top of the step
        function CrCwServerNote({ w, err, noteRef }) {
            const { t } = w;
            const step = crCwFieldStep(err.field);
            const steps = CR_CW_STEPS[w.kind];
            const quota = err.quota && Array.isArray(err.quota.violations) ? err.quota.violations : null;
            return (
                <div className="cr-callout cr-callout-error cr-cw-srv" role="alert" tabIndex={-1} ref={noteRef} data-cr-cw-server-error={err.code || ''}>
                    <Icons.AlertCircle className="w-4 h-4" />
                    <div className="cr-cw-srv-text">
                        <p><strong>{t('crCwRefused')}</strong> {err.error}</p>
                        {err.code === 'MISSING_PERMISSION' && err.required && <p>{crCwT(t, 'crCwNeedsPerm', { perm: err.required })}</p>}
                        {quota && quota.length > 0 && <ul>{quota.map(v => <li key={v}>{v}</li>)}</ul>}
                        {err.code === 'PVE_ROOT_REQUIRED' && <p>{pveRootReasonText(t, err.reason)}</p>}
                        <div className="cr-cw-srv-acts">
                            {step && steps.includes(step) && step !== steps[w.at] && (
                                <CrButton onClick={() => w.editIn(err)} data-cr-cw-edit-in={step}>{crCwT(t, 'crCwEditIn', { step: t(CR_CW_STEP_WORD[step]) })}</CrButton>
                            )}
                            {err.code === 'PVE_ROOT_REQUIRED' && w.onRootAccept && (
                                <CrButton onClick={w.onRootAccept} data-cr-cw-root-accept="">{t('crCwRootAccept')}</CrButton>
                            )}
                            {w.onRetry && <CrButton onClick={w.onRetry} data-cr-cw-retry="">{t('crCwRetry')}</CrButton>}
                        </div>
                    </div>
                </div>
            );
        }

        const CR_CW_STEP_VIEW = {
            qemu: { general: CrCwVmGeneral, os: CrCwVmOs, system: CrCwVmSystem, disks: CrCwVmDisks, cpu: CrCwVmCpu,
                    memory: CrCwVmMemory, network: CrCwVmNetwork, confirm: CrCwConfirm },
            lxc: { general: CrCwCtGeneral, template: CrCwCtTemplate, disks: CrCwCtDisks, cpu: CrCwCtCpu, memory: CrCwCtMemory,
                   network: CrCwCtNetwork, dns: CrCwCtDns, confirm: CrCwConfirm },
        };

        // --- the wizard ----------------------------------------------------------------------------

        // LW Dec 2026 (#542) - clusterType incus: the guest comes from an image, in the wizard of an Incus cluster
        function CrCreateGuest(props) {
            if (props.clusterType === 'incus') return <CrIncusCreateGuest {...props} />;
            return <CrPveCreateGuest {...props} />;
        }

        // authFetch: for a VM from a blueprint (its picker and deploy), onOpenGuest(cid, guest): the guest it made
        function CrPveCreateGuest({ vmType, clusterId, clusterName, nodes, initialNode, onCreate, onClose, onBlueprints, authFetch, onOpenGuest }) {
            const { t } = useTranslation();
            const { getAuthHeaders, user, isAdmin, haReadOnly } = useAuth();
            const kind = vmType === 'lxc' ? 'lxc' : 'qemu';
            const steps = CR_CW_STEPS[kind];
            const holds = (p) => !haReadOnly && (!!isAdmin || (Array.isArray(user && user.permissions) && user.permissions.includes(p)));
            const canHa = holds('ha.config');
            const canPool = holds('pool.assign');
            const canStart = holds('vm.start');
            const canImport = holds('storage.view');
            // LW Dec 2026 - a VM from a blueprint: the list is read when the picker opens first
            const canBp = kind === 'qemu' && typeof authFetch === 'function' && holds('vm.create');
            const [bpList, setBpList] = useState({ state: 'idle', rows: [], why: '' });
            const [bpOpen, setBpOpen] = useState(false);
            const [bpPicked, setBpPicked] = useState(null);
            const readBps = () => {
                setBpList({ state: 'loading', rows: [], why: '' });
                crDriftRead(authFetch, `${API_URL}/blueprints`).then(read => {
                    if (!alive.current) return;
                    setBpList(read.state === 'ok' ? { state: 'ok', rows: Array.isArray(read.body.blueprints) ? read.body.blueprints : [], why: '' }
                        : { state: 'error', rows: [], why: crDriftReadText(read, t) });
                });
            };

            const [f, setF] = useState(() => (kind === 'qemu' ? crCwVmStart('') : crCwCtStart('')));
            const check = kind === 'qemu' ? crCwCheckVm : crCwCheckCt;
            const diskField = kind === 'qemu' ? crCwDiskField : crCwCtField;
            const touched = useRef(new Set());
            const [at, setAt] = useState(0);
            const [reached, setReached] = useState(0);
            const [shown, setShown] = useState({});
            const [adv, setAdv] = useState(() => crRead(CR_CW_ADV_KEY) === '1');
            const [folds, setFolds] = useState({});
            const [preset, setPreset] = useState('');
            const [osNote, setOsNote] = useState('');
            const [srvErr, setSrvErr] = useState(null);
            const [srvField, setSrvField] = useState(null);
            const [rootRefused, setRootRefused] = useState(null);
            // a root@pam refusal stays on the Confirm step until it is edited or taken: the body
            // without the option can pass, and Create came back as if nothing was dropped
            const [rootAck, setRootAck] = useState(false);
            const rootErr = useRef(null);
            const [busy, setBusy] = useState(false);
            const [preview, setPreview] = useState({ state: 'idle', key: '', answer: null });
            const [idCheck, setIdCheck] = useState(null);
            const idRef = useRef(null);
            // the ID lookup on its way ({node, vmid, p}): a Next right after the blur waits for it
            const idFlight = useRef(null);
            const [range, setRange] = useState(null);
            const [focusReq, setFocusReq] = useState(0);
            const rootRef = useRef(null);
            const headRef = useRef(null);
            const noteRef = useRef(null);
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            // the draft and step of the moment, for what comes back after an await
            const fRef = useRef(f);
            fRef.current = f;
            const atRef = useRef(at);
            atRef.current = at;

            // cluster reads, once
            const [nodeRead, setNodeRead] = useState({ state: 'loading', rows: [] });
            const [hw, setHw] = useState(null);
            const [pools, setPools] = useState({ state: 'idle', rows: [] });
            const [clusterTags, setClusterTags] = useState([]);
            const [haGroups, setHaGroups] = useState(null);
            const cbase = `/clusters/${encodeURIComponent(clusterId)}`;
            useEffect(() => {
                crCwCall(getAuthHeaders, 'GET', `${cbase}/nodes-status`).then(r => {
                    if (!alive.current) return;
                    const rows = r.ok && Array.isArray(r.data) ? r.data.filter(n => n && typeof n.node === 'string') : null;
                    // without the status rows the node names of the dashboard stand in, taken as online
                    setNodeRead(rows ? { state: 'ok', rows: rows.slice().sort((a, b) => crCompare(a.node, b.node)) }
                        : { state: 'error', rows: (nodes || []).map(n => ({ node: n, status: 'online' })) });
                });
                crCwCall(getAuthHeaders, 'GET', `${cbase}/hardware-options`).then(r => { if (alive.current && r.ok && r.data) setHw(r.data); });
                crCwCall(getAuthHeaders, 'GET', `${cbase}/tags`).then(r => { if (alive.current && r.ok && Array.isArray(r.data)) setClusterTags(r.data); });
                if (canPool) readPools();
                if (canHa) {
                    crCwCall(getAuthHeaders, 'GET', `${cbase}/proxmox-ha/groups`).then(r => {
                        if (!alive.current) return;
                        let next = { mode: 'none', names: [] };
                        if (r.ok && Array.isArray(r.data)) {
                            if (r.data.some(g => g && g._pve_rule_id)) next = { mode: 'rules', names: [] };
                            else {
                                const names = r.data.map(g => g && g.group).filter(Boolean);
                                if (names.length) next = { mode: 'groups', names };
                            }
                        }
                        setHaGroups(next);
                    });
                }
            }, [clusterId]);
            const readPools = () => {
                setPools(p => ({ ...p, state: 'loading' }));
                crCwCall(getAuthHeaders, 'GET', `${cbase}/pools?members=0`).then(r => {
                    if (!alive.current) return;
                    const ok = r.ok && Array.isArray(r.data);
                    setPools({ state: ok ? 'ok' : 'error', rows: ok ? r.data.filter(p => p && typeof p.poolid === 'string') : [] });
                });
            };
            const nodeRows = nodeRead.rows;

            // the node: the one asked for when it is online, else the first online one
            useEffect(() => {
                if (f.node || nodeRead.state === 'loading') return;
                const online = nodeRows.filter(n => n.status === 'online');
                const pick = online.find(n => n.node === initialNode) || online[0];
                if (pick) setF(p => ({ ...p, node: pick.node }));
            }, [nodeRead]);

            const { rd, reload, images, templates } = useCrCwNode(getAuthHeaders, clusterId, f.node, kind);

            // the next free ID of the cluster (tenant range aware), once; a node change keeps the ID
            useEffect(() => {
                if (!f.node || crCwTrim(f.vmid)) return;
                crCwCall(getAuthHeaders, 'GET', `${crCwBase(clusterId, f.node)}/nextid`).then(r => {
                    if (!alive.current || !r.ok || !r.data) return;
                    if (Array.isArray(r.data.range)) setRange(r.data.range);
                    if (r.data.vmid !== undefined && r.data.vmid !== null) setF(p => (crCwTrim(p.vmid) ? p : { ...p, vmid: String(r.data.vmid) }));
                });
            }, [f.node]);

            // LW Dec 2026 - fresh: an explicit Next asks again, a guest that held the ID may be gone
            // since; a lookup of the same node and ID on its way answers it as well
            const checkVmid = async (fresh) => {
                const id = crCwTrim(f.vmid);
                const node = f.node;
                if (!crCwWhole(id, 100, 999999999) || !node) return null;
                const flight = idFlight.current;
                if (flight && flight.node === node && flight.vmid === id) return flight.p;
                if (!fresh && idRef.current && String(idRef.current.vmid) === id && idRef.current.node === node) return idRef.current;
                const p = (async () => {
                    const r = await crCwCall(getAuthHeaders, 'GET', `${crCwBase(clusterId, node)}/nextid?vmid=${encodeURIComponent(id)}`);
                    if (idFlight.current && idFlight.current.p === p) idFlight.current = null;
                    // no answer (a confined caller, an old server): the create asks again
                    const ans = r.ok && r.data ? { vmid: id, node, free: r.data.free, in_range: r.data.in_range, range: r.data.range }
                        : { vmid: id, node, free: null, in_range: null };
                    // of a node or ID left meanwhile: the field shows nothing of it
                    if (alive.current && fRef.current.node === node && crCwTrim(fRef.current.vmid) === id) {
                        idRef.current = ans;
                        setIdCheck(ans);
                    }
                    return ans;
                })();
                idFlight.current = { node, vmid: id, p };
                return p;
            };

            // a list of a node coming in: what the new node does not have is replaced, its format
            // goes back to the preselect
            const storageRows = crCwRows(rd.storages);
            useEffect(() => {
                // LW Dec 2026 - an unread list leaves the classic form's default, local-lvm, which the
                // field takes another one over: the create itself needs vm.create only
                if (rd.storages && rd.storages.state === 'error') {
                    setF(p => ({ ...p, disks: p.disks.map(d => (d.storage ? d : { ...d, storage: 'local-lvm' })) }));
                    return;
                }
                if (!rd.storages || rd.storages.state !== 'ok' || !storageRows.length) return;
                const names = storageRows.map(s => s.storage);
                const fallback = (storageRows.find(s => s.storage === 'local-lvm') || storageRows[0]).storage;
                setF(p => {
                    const keep = (n) => !n || names.includes(n);
                    const disks = p.disks.map((d, i) => (names.includes(d.storage) ? d
                        : { ...d, storage: i === 0 || !p.disks[0] || !names.includes(p.disks[0].storage) ? fallback : p.disks[0].storage,
                            ...(kind === 'qemu' ? { format: '' } : {}) }));
                    if (kind !== 'qemu') return { ...p, disks };
                    return { ...p, disks,
                             efi_storage: keep(p.efi_storage) ? p.efi_storage : '', efi_format: keep(p.efi_storage) ? p.efi_format : '',
                             tpm_storage: keep(p.tpm_storage) ? p.tpm_storage : '', tpm_format: keep(p.tpm_storage) ? p.tpm_format : '' };
                });
            }, [rd.storages]);
            // a container's template storage: the one picked while the node has it, else its first, as PVE's
            // wizard selects; its templates are read when it is picked, again on a node change
            useEffect(() => {
                if (!rd.tmplStorages || rd.tmplStorages.state !== 'ok') return;
                const names = rd.tmplStorages.rows.map(s => s.storage);
                setF(p => (names.includes(p.tmpl_storage) ? p : { ...p, tmpl_storage: names[0] || '', template: '' }));
            }, [rd.tmplStorages]);
            const tplKey = f.tmpl_storage ? `tpl:${f.tmpl_storage}` : '';
            useEffect(() => {
                if (kind === 'lxc' && f.node && tplKey && !rd[tplKey]) templates(f.tmpl_storage);
            }, [tplKey, rd]);
            useEffect(() => {
                const read = tplKey ? rd[tplKey] : null;
                if (!read || read.state !== 'ok') return;
                const vols = read.rows.map(r => r.volid);
                setF(p => (!p.template || vols.includes(p.template) ? p : { ...p, template: '' }));
            }, [tplKey && rd[tplKey]]);
            const isoRows = crCwRows(rd.isos);
            useEffect(() => {
                if (!rd.isos || rd.isos.state !== 'ok') return;
                const vols = isoRows.map(r => r.volid);
                const virtio = vols.find(v => /virtio/i.test(v)) || '';
                // Windows picked before the list came: it got the defaults without drivers, the
                // driver CD and its defaults come now as they would have with the list there
                const lateDrivers = (p) => !!virtio && CR_CW_WIN_DRIVERS.includes(p.ostype) && !p.virtio_cd
                    && !touched.current.has('virtio_cd');
                setF(p => {
                    const next = { ...p };
                    if (p.iso && !vols.includes(p.iso)) next.iso = '';
                    if (p.virtio_iso && !vols.includes(p.virtio_iso)) next.virtio_iso = '';
                    if (!next.virtio_iso) next.virtio_iso = virtio;
                    if (!touched.current.has('cd_mode')) next.cd_mode = vols.length ? 'iso' : 'none';
                    return lateDrivers(p) ? applyOs({ ...next, virtio_cd: true }, p.ostype, true).next : next;
                });
                if (lateDrivers(f)) {
                    const { said } = applyOs({ ...f, virtio_cd: true, virtio_iso: virtio }, f.ostype, true);
                    if (said.length) setOsNote(crCwT(t, 'crCwOsDefaultsApplied', { os: osLabel(f.ostype), list: said.join(', ') }));
                }
            }, [rd.isos]);
            useEffect(() => {
                // an unread list leaves the old form's default, the field takes another one typed in
                if (rd.bridges && rd.bridges.state === 'error') {
                    setF(p => (p.net_bridge ? p : { ...p, net_bridge: 'vmbr0' }));
                    return;
                }
                if (!rd.bridges || rd.bridges.state !== 'ok') return;
                const rows = rd.bridges.rows;
                setF(p => {
                    if (p.net_bridge && rows.some(b => b.iface === p.net_bridge)) return p;
                    const pick = rows.find(b => b.iface === 'vmbr0') || rows.find(b => b.type === 'bridge' || b.type === 'OVSBridge')
                        || rows.find(b => b.source === 'sdn') || rows[0];
                    return { ...p, net_bridge: pick ? pick.iface : '' };
                });
            }, [rd.bridges]);
            useEffect(() => {
                if (!rd.imports || rd.imports.state !== 'ok') return;
                const names = rd.imports.rows.map(s => s.storage);
                setF(p => ({ ...p, disks: p.disks.map(d => (d.kind !== 'import' || names.includes(d.import_storage) ? d
                    : { ...d, import_storage: names[0] || '', import_from: '' })) }));
            }, [rd.imports]);

            const drivers = CR_CW_WIN_DRIVERS.includes(f.ostype) && f.virtio_cd && !!f.virtio_iso;
            const ctx = { storages: storageRows, storagesOk: !!rd.storages && rd.storages.state === 'ok',
                          storagesFailed: !!rd.storages && rd.storages.state === 'error', bridges: crCwRows(rd.bridges),
                          bridgesOk: !!rd.bridges && rd.bridges.state === 'ok', idCheck, drivers, rootRefused };
            const errs = {};
            steps.forEach(s => { errs[s] = check(s, f, ctx); });
            const errMap = {};
            steps.forEach(s => {
                if (!shown[s]) return;
                errs[s].forEach(e => { if (!errMap[e.field]) errMap[e.field] = crCwT(t, e.msg, e.args); });
            });
            if (srvField && !errMap[srvField.field]) errMap[srvField.field] = srvField.msg;

            // a change by hand: the field is the user's now (OS defaults leave it), and a server refusal of it goes
            const set = (key, value) => {
                touched.current.add(key);
                if (srvField && srvField.field === key) setSrvField(null);
                if (key === 'node') { idRef.current = null; setIdCheck(null); }
                if (key === 'vmid') { idRef.current = null; setIdCheck(null); }
                setF(p => ({ ...p, [key]: value }));
            };
            const setMany = (patch) => {
                Object.keys(patch).forEach(k => touched.current.add(k));
                setF(p => ({ ...p, ...patch }));
            };
            // a change that builds on the value of the moment (a key file read in)
            const setWith = (key, fn) => {
                touched.current.add(key);
                if (srvField && srvField.field === key) setSrvField(null);
                setF(p => ({ ...p, [key]: fn(p[key]) }));
            };
            const setDisk = (i, patch, touchKey) => {
                if (touchKey) touched.current.add(touchKey);
                Object.keys(patch).forEach(k => { if (srvField && srvField.field === diskField(i, k)) setSrvField(null); });
                setF(p => ({ ...p, disks: p.disks.map((d, n) => (n === i ? { ...d, ...patch } : d)) }));
            };
            const addDisk = (kindOf) => {
                setF(p => {
                    const main = p.disks[0] || {};
                    if (kindOf === 'mp') return { ...p, disks: [...p.disks, crCwNewVol({ storage: main.storage || '', path: crCwFreePath(p.disks) })] };
                    const imps = crCwRows(rd.imports);
                    const d = crCwNewDisk(kindOf, { storage: main.storage || '', import_storage: kindOf === 'import' ? ((imps[0] || {}).storage || '') : '' });
                    return { ...p, disks: [...p.disks, d] };
                });
            };
            const removeDisk = (i) => setF(p => (p.disks.length <= 1 ? p : { ...p, disks: p.disks.filter((_, n) => n !== i) }));

            // the OS defaults of PVE for every field the user did not set by hand, with a note of what changed
            const applyOs = (p, os, withDrivers) => {
                const d = crCwOsDefaults(os, withDrivers);
                const next = { ...p, ostype: os };
                const said = [];
                const tc = touched.current;
                const disk0 = p.disks[0];
                if (disk0 && !tc.has('disk_type') && disk0.type !== d.disk_type) {
                    next.disks = p.disks.map((x, n) => (n === 0 ? { ...x, type: d.disk_type } : x));
                    said.push(`${t('crCwBus')} ${CR_CW_BUS_NAME[d.disk_type]}`);
                }
                if (!tc.has('net_model') && p.net_model !== d.net_model) {
                    next.net_model = d.net_model;
                    said.push(`${t('crVcNicModel')} ${d.net_model === 'virtio' ? 'VirtIO' : CR_CW_NIC_NAME[d.net_model] || d.net_model}`);
                }
                if (!tc.has('scsihw') && p.scsihw !== d.scsihw) {
                    next.scsihw = d.scsihw;
                    said.push(`${t('crCwScsihw')} ${CR_CW_SCSI_NAME[d.scsihw]}`);
                }
                if (!tc.has('bios') && p.bios !== d.bios) {
                    next.bios = d.bios;
                    said.push(`${t('crVcFirmwareLbl')} ${d.bios === 'ovmf' ? 'OVMF (UEFI)' : 'SeaBIOS'}`);
                }
                if (!tc.has('machine') && p.machine !== d.machine) {
                    next.machine = d.machine;
                    said.push(`${t('machine')} ${d.machine || t('crVcMachDefault')}`);
                }
                if (!tc.has('tpm') && p.tpm !== d.tpm) {
                    next.tpm = d.tpm;
                    said.push(`TPM ${d.tpm ? t('crVcOn') : t('crVcOff')}`);
                }
                if (!tc.has('memory') && Number(p.memory) !== d.memory) {
                    next.memory = d.memory;
                    said.push(`${t('crCwMemory')} ${d.memory / 1024} GiB`);
                }
                return { next, said };
            };
            const osLabel = (os) => t((CR_VC_OS.find(o => o[0] === os) || [os, os])[1]);
            const setOs = (os) => {
                touched.current.add('ostype');
                const hasVirtio = isoRows.some(r => /virtio/i.test(r.volid));
                const winNow = CR_CW_WIN_DRIVERS.includes(os);
                const cd = touched.current.has('virtio_cd') ? f.virtio_cd : (winNow && hasVirtio);
                const { next, said } = applyOs({ ...f, virtio_cd: cd }, os, winNow && cd && !!f.virtio_iso);
                setF(next);
                setOsNote(said.length ? crCwT(t, 'crCwOsDefaultsApplied', { os: osLabel(os), list: said.join(', ') }) : '');
            };
            const setDrivers = (on) => {
                touched.current.add('virtio_cd');
                const { next, said } = applyOs({ ...f, virtio_cd: on }, f.ostype, on && !!f.virtio_iso);
                setF(next);
                setOsNote(said.length ? crCwT(t, 'crCwOsDefaultsApplied', { os: osLabel(f.ostype), list: said.join(', ') }) : '');
            };
            const applyPreset = (p) => {
                const virtio = (isoRows.find(r => /virtio/i.test(r.volid)) || {}).volid || '';
                setF(prev => {
                    const next = { ...prev, ...p.set, cores: String(p.set.cores), sockets: String(p.set.sockets) };
                    const disk = { ...p.disk };
                    if (crCwIsWin(next.ostype)) {
                        const drv = prev.virtio_iso || virtio;
                        if (drv) Object.assign(next, { virtio_cd: true, virtio_iso: drv });
                        else { next.virtio_cd = false; disk.type = 'sata'; next.net_model = 'e1000'; }
                    } else {
                        next.virtio_cd = false;
                    }
                    next.tpm = !!p.tpm;
                    next.disks = prev.disks.map((d, n) => (n === 0 ? { ...d, ...disk } : d));
                    return next;
                });
                ['ostype', 'cores', 'sockets', 'memory', 'cpu', 'agent', 'bios', 'machine', 'scsihw', 'net_model', 'tpm', 'disk_type', 'virtio_cd']
                    .forEach(k => touched.current.add(k));
                setPreset(p.id);
                setOsNote('');
            };

            // the body and what the server said of it
            const body = useMemo(() => (kind === 'qemu' ? crCwVmBody : crCwCtBody)(f, { storages: storageRows, canHa, haGroups, rootRefused }),
                [f, storageRows, canHa, haGroups, rootRefused]);
            const bodyKey = JSON.stringify([f.node, body]);
            const onConfirm = steps[at] === 'confirm';
            const pvTok = useRef(0);
            const pvCtrl = useRef(null);
            // LW Dec 2026 - a preview of a body that is gone (Confirm left, the draft changed) is cancelled,
            // and what it answers, a refusal too, lands nowhere
            const dropPreview = () => {
                pvTok.current++;
                if (pvCtrl.current) { pvCtrl.current.abort(); pvCtrl.current = null; }
            };
            useEffect(() => () => dropPreview(), []);
            const runPreview = () => {
                dropPreview();
                const my = pvTok.current;
                const ctrl = new AbortController();
                pvCtrl.current = ctrl;
                const sent = body;
                const key = bodyKey;
                const node = f.node;
                setPreview(p => ({ ...p, state: 'loading', key }));
                setSrvErr(rootErr.current && !rootAck ? rootErr.current : null);
                crCwCall(getAuthHeaders, 'POST', `${crCwBase(clusterId, node)}/${kind}/preview`, sent, { ctrl, ms: CR_CW_PREVIEW_MS }).then(r => {
                    if (!alive.current || pvTok.current !== my) return;
                    pvCtrl.current = null;
                    if (r.ok && r.data && r.data.params) {
                        setPreview({ state: 'ok', key, answer: r.data });
                        return;
                    }
                    setPreview({ state: 'error', key, answer: null });
                    const err = crCwRefusal(t, r, kind);
                    if (r.code === 'PVE_ROOT_REQUIRED') {
                        rootErr.current = err;
                        setRootAck(false);
                        setRootRefused((r.data && r.data.reason) || 'not_root');
                    }
                    setSrvErr(err);
                });
            };
            const firstPreview = useRef(true);
            useEffect(() => {
                if (!onConfirm) { firstPreview.current = true; dropPreview(); return undefined; }
                if (firstPreview.current) {
                    firstPreview.current = false;
                    runPreview();
                    return undefined;
                }
                if (preview.key === bodyKey) return undefined;
                dropPreview();
                const timer = setTimeout(runPreview, 300);
                return () => clearTimeout(timer);
            }, [onConfirm, bodyKey]);
            // LW Dec 2026 - the preview of another body is none of this one from the change on, not once the
            // next one is asked: Create waited only for the debounce and sent the old body meanwhile
            const pv = preview.key === bodyKey ? preview : { ...preview, state: 'loading', answer: null };

            // a step change: the body back to the top, the step's heading takes the focus
            useEffect(() => {
                const box = rootRef.current && rootRef.current.closest('.cr-sb-dbody');
                if (box) box.scrollTop = 0;
                if (headRef.current) headRef.current.focus({ preventScroll: true });
                if (steps[at] !== 'confirm') setSrvErr(null);
                // the server's word on a field stays on its step
                setSrvField(sf => (sf && crCwFieldStep(sf.field) !== steps[at] ? null : sf));
            }, [at]);
            // after a refused Next: the first marked control takes the focus
            useEffect(() => {
                if (!focusReq || !rootRef.current) return;
                const el = rootRef.current.querySelector('[aria-invalid="true"]');
                if (el) {
                    el.focus({ preventScroll: true });
                    el.scrollIntoView({ block: 'center' });
                }
            }, [focusReq]);
            useEffect(() => {
                if (srvErr && noteRef.current && noteRef.current.scrollIntoView) noteRef.current.scrollIntoView({ block: 'nearest' });
            }, [srvErr]);

            const go = (n) => {
                // a create on its way took the draft as it is: no step opens to change it
                if (busy || n === at) return;
                if (steps[n] === 'confirm') { toConfirm(); return; }
                setAt(n);
            };
            // Confirm checks every step first: the first one with an error opens instead
            const toConfirm = (extra) => {
                const ctxNow = { ...ctx, ...(extra || {}) };
                const bad = steps.find(s => s !== 'confirm' && check(s, f, ctxNow).length > 0);
                if (bad) {
                    setShown(sh => ({ ...sh, [bad]: true }));
                    setAt(steps.indexOf(bad));
                    setFocusReq(n => n + 1);
                    return;
                }
                const n = steps.indexOf('confirm');
                setAt(n);
                setReached(r => Math.max(r, n));
            };
            const next = async () => {
                const sid = steps[at];
                const from = at;
                let extra = null;
                let fNow = f;
                if (sid === 'general') {
                    const node = f.node;
                    const id = crCwTrim(f.vmid);
                    extra = { idCheck: await checkVmid(true) };
                    if (!alive.current) return;
                    // LW Dec 2026 - the draft moved on during the lookup (another ID or node, another step):
                    // the answer is of the draft before, and the next Next checks the one now
                    if (atRef.current !== from || fRef.current.node !== node || crCwTrim(fRef.current.vmid) !== id) return;
                    fNow = fRef.current;
                }
                if (!alive.current) return;
                setShown(sh => ({ ...sh, [sid]: true }));
                if (check(sid, fNow, { ...ctx, ...(extra || {}) }).length) { setFocusReq(n => n + 1); return; }
                if (steps[at + 1] === 'confirm') { toConfirm(extra); return; }
                setAt(at + 1);
                setReached(r => Math.max(r, at + 1));
            };
            const back = () => { if (at > 0) setAt(at - 1); };

            const editIn = (err) => {
                const step = crCwFieldStep(err.field);
                if (!step) return;
                setSrvField({ field: err.field, msg: err.error });
                setAt(steps.indexOf(step));
                setFocusReq(n => n + 1);
            };
            const create = async () => {
                if (busy || pv.state !== 'ok' || (rootRefused && !rootAck)) return;
                setBusy(true);
                setSrvErr(null);
                // the cluster the wizard was opened on and previewed against, not the one selected now
                const res = await onCreate(kind, f.node, body, clusterId);
                if (!alive.current) return;
                setBusy(false);
                if (!res || res.ok !== false) return;
                const err = { error: res.error || t('creationFailed'), code: res.code || '', field: res.field || '', reason: res.reason || '',
                              required: res.required || '', quota: res.quota || null };
                if (err.code === 'PVE_ROOT_REQUIRED') {
                    err.field = kind === 'qemu' ? 'cpu_affinity' : 'features';
                    rootErr.current = err;
                    setRootAck(false);
                    setRootRefused(err.reason || 'not_root');
                }
                setPreview(p => ({ ...p, state: 'error' }));
                setSrvErr(err);
                setTimeout(() => { if (noteRef.current) noteRef.current.focus({ preventScroll: true }); }, 0);
            };

            const toggleAdv = (on) => {
                setAdv(on);
                setFolds({});
                crWrite(CR_CW_ADV_KEY, on ? '1' : null);
            };
            const fold = (id) => {
                const open = folds[id] === undefined ? adv : folds[id];
                return { open, onToggle: () => setFolds(m => ({ ...m, [id]: !open })), onOpen: () => setFolds(m => ({ ...m, [id]: true })) };
            };

            const sid = steps[at];
            const stepErrs = shown[sid] ? errs[sid] : [];
            const loading = f.node && (!rd.storages || rd.storages.state === 'loading');
            let why = '';
            if (stepErrs.length) why = crCwT(t, 'crCwWhyFields', { n: stepErrs.length });
            else if (onConfirm && pv.state === 'loading') why = t('crCwWhyPreview');
            else if (onConfirm && pv.state === 'error') why = t('crCwWhyPreviewFailed');
            else if (onConfirm && rootRefused && !rootAck) why = t('crCwWhyRootDropped');
            else if (loading) why = crCwT(t, 'crCwWhyLoading', { node: f.node });

            const diskGib = Math.round(f.disks.reduce((n, d) => {
                if (d.kind !== 'import') return n + (CR_CW_SIZE.test(crCwTrim(d.size)) ? Number(d.size) : 0);
                const img = crCwRows(rd[`img:${d.import_storage}`]).find(c => c.volid === d.import_from);
                return n + (img ? (Number(img.size) || 0) / CR_CW_GIB : 0);
            }, 0) * 10) / 10;

            const w = {
                t, kind, f, at, rd, reload, images, hw, nodeRows, pools, clusterTags, haGroups, range, preset, osNote,
                canHa, canPool, canStart, canImport, isAdmin: !!isAdmin, rootRefused, drivers, preview: pv, diskGib, onBlueprints, busy,
                bp: canBp ? { open: bpOpen, list: bpList, reload: readBps, pick: setBpPicked, manage: onBlueprints,
                              toggle: () => { setBpOpen(o => !o); if (bpList.state === 'idle') readBps(); } } : null,
                set, setMany, setWith, setDisk, addDisk, removeDisk, setOs, setDrivers, applyPreset, checkVmid, go, editIn, templates,
                onRetry: onConfirm && !busy ? runPreview : null,
                onRootAccept: onConfirm && rootRefused && !rootAck && !busy ? () => { rootErr.current = null; setRootAck(true); setSrvErr(null); } : null,
                id: crCwFieldId,
                err: (field) => errMap[field] || '',
                // the error under a field is read out with it when it gets the focus again
                ctl: (field, base) => ({ 'data-cr-cw-field': field, className: `${base}${errMap[field] ? ' cr-vc-invalid' : ''}`,
                                         'aria-invalid': errMap[field] ? 'true' : undefined,
                                         'aria-describedby': errMap[field] ? `${crCwFieldId(field)}-err` : undefined }),
                fold,
            };
            if (bpPicked) {
                return (
                    <CrCwBlueprint bp={bpPicked} clusterId={clusterId} clusterName={clusterName} authFetch={authFetch} onClose={onClose}
                        initial={{ node: f.node, vmid: crCwTrim(f.vmid), name: crCwTrim(f.name) }} onBack={() => setBpPicked(null)}
                        onOpenGuest={onOpenGuest} />
                );
            }
            const View = CR_CW_STEP_VIEW[kind][sid];
            const label = (s) => t(CR_CW_STEP_WORD[s]);
            const nodeNow = f.node || '-';
            const idNow = crCwTrim(f.vmid) || '-';

            const footer = (
                <>
                    <span className="cr-cw-why" data-cr-cw-why="" title={why}>{why}</span>
                    <CrButton onClick={onClose} disabled={busy} data-cr-cw-cancel="">{t('cancel')}</CrButton>
                    {at > 0 && <CrButton icon={<Icons.ArrowLeft />} onClick={back} disabled={busy} data-cr-cw-back="">{t('back')}</CrButton>}
                    {onConfirm ? (
                        <CrButton variant="primary" icon={<Icons.Plus />} onClick={create} disabled={busy || pv.state !== 'ok' || (!!rootRefused && !rootAck)} data-cr-cw-create="">
                            {busy ? t('crCwCreating') : t(kind === 'qemu' ? 'crCwCreateVm' : 'crCwCreateCt')}
                        </CrButton>
                    ) : (
                        <CrButton variant="primary" onClick={next} data-cr-cw-next="">{t('next')}</CrButton>
                    )}
                </>
            );

            return (
                <CrUpdDialog id={`create-${kind}`} title={crCwT(t, kind === 'qemu' ? 'crCwTitleVm' : 'crCwTitleCt', { cluster: clusterName || clusterId })}
                    sub={crCwT(t, kind === 'qemu' ? 'crCwSubVm' : 'crCwSubCt', { node: nodeNow, id: idNow })} busy={busy} onCancel={onClose} footer={footer} wide sticky>
                    <div className="cr-cw" data-cr-cw={kind} ref={rootRef}>
                        <div className="cr-cw-stepbar">
                            <CrSteps id="create" steps={steps.map(s => ({ id: s, label: label(s) }))} at={at} reached={reached} onPick={busy ? null : go} label={t('crCwSteps')} />
                            <span className="cr-cw-adv">
                                <CrCwToggle field="advanced" checked={adv} label={t('crCwAdvanced')} tip={t('crCwTipAdvanced')} onChange={toggleAdv} />
                            </span>
                        </div>
                        <div className="cr-cw-step" data-cr-cw-step={sid}>
                            <h3 tabIndex={-1} className="cr-sr-only" ref={headRef}>{label(sid)}</h3>
                            {srvErr && <CrCwServerNote w={w} err={srvErr} noteRef={noteRef} />}
                            <View w={w} />
                        </div>
                    </div>
                </CrUpdDialog>
            );
        }

        // a refused preview as the note shows it
        function crCwRefusal(t, r, kind) {
            const d = r.data && typeof r.data === 'object' ? r.data : {};
            const root = kind === 'lxc' ? 'features' : 'cpu_affinity';
            return {
                error: r.timedOut ? t('crCwPreviewTimedOut') : PegaProxApiErrors.coded(d, t, r.status ? t('creationFailed') : t('connectionError')),
                code: r.code || '', field: typeof d.field === 'string' ? d.field : (r.code === 'PVE_ROOT_REQUIRED' ? root : ''),
                reason: typeof d.reason === 'string' ? d.reason : '', required: typeof d.required === 'string' ? d.required : '',
                quota: d.quota && typeof d.quota === 'object' ? d.quota : null,
            };
        }

        // --- an Incus guest ----------------------------------------------------------------------------
        // LW Dec 2026 (#542) - the Incus wizard in the kit: the reads and the run are useIncusCreate's
        // (create_modals.js), the same data-incus-cw hooks as in Modern, so one test drives either layout

        function CrIncusUnread({ id, read, onRetry }) {
            const { t } = useTranslation();
            return (
                <div className="cr-callout cr-callout-warning" role="status" data-incus-cw-unread={id}>
                    <Icons.AlertTriangle className="w-4 h-4" />
                    <div><span className="cr-mono">-</span> {read.why || t('incusNotRead')}</div>
                    {onRetry && <button type="button" className="cr-btn cr-btn-xs" onClick={onRetry} data-incus-cw-retry={id}>{t('retry')}</button>}
                </div>
            );
        }

        function CrIncusPickRows({ rows, picked, onPick, hook }) {
            return (
                <div className="cr-cw-bp-rows" role="list" {...hook}>
                    {rows.map(r => (
                        <div key={r.key} className="cr-cw-bp-item" role="listitem">
                            <button type="button" className={`cr-cw-bp-row${picked(r) ? ' cr-cw-bp-picked' : ''}`} aria-pressed={picked(r)}
                                disabled={r.usable === false} title={r.why || undefined} onClick={() => onPick(r)} {...r.hook}>
                                <span className="cr-strong">{r.title}</span>
                                <span className="cr-cw-bp-meta">{r.meta}</span>
                            </button>
                        </div>
                    ))}
                </div>
            );
        }

        function CrIncusCreateGuest({ vmType, clusterId, clusterName, nodes, initialNode, onClose, onCreated }) {
            const w = useIncusCreate({ clusterId, vmType, nodes, initialNode, onCreated });
            const { t, f, run } = w;
            const [at, setAt] = useState(0);
            const [reached, setReached] = useState(0);
            const [shown, setShown] = useState({});
            const step = INCUS_CW_STEPS[at];
            const errs = shown[step] ? w.errsOf(step) : [];
            const errOf = (field) => {
                const e = errs.find(x => x.field === field);
                if (e) return t(e.key);
                return w.srvErr && w.srvErr.field === field ? w.srvErr.error : '';
            };
            const isVm = f.kind === 'qemu';
            const next = () => {
                setShown(s => ({ ...s, [step]: true }));
                if (w.errsOf(step).length) return;
                setAt(at + 1);
                setReached(r => Math.max(r, at + 1));
            };
            const backToDraft = () => {
                w.edit();
                const st = w.srvErr && INCUS_CW_FIELD_STEP[w.srvErr.field];
                if (st) setAt(INCUS_CW_STEPS.indexOf(st));
            };
            // LW Dec 2026 - each control has the id its field's label names (htmlFor)
            const ctl = (field, base) => ({ 'data-incus-cw-field': field, className: `${base}${errOf(field) ? ' cr-vc-invalid' : ''}`,
                                            'aria-invalid': errOf(field) ? 'true' : undefined, id: `incus-cw-${field}` });
            const Err = ({ field }) => (errOf(field) ? <p className="cr-vc-error" role="alert" data-incus-cw-error={field}>{errOf(field)}</p> : null);
            const loading = (id) => <p className="cr-vc-hint" data-incus-cw-loading={id}><span className="cr-spinner" aria-hidden="true" /> {t('loading')}</p>;
            const size = (n) => (n != null ? `${incusGib(n)} GiB` : '-');

            const sourceStep = () => {
                const imgs = w.rd.images || { state: 'loading', rows: [] };
                const cat = w.catalog;
                const ans = cat.answer || {};
                return (
                    <>
                        {/* LW Dec 2026 - phase 3b: the project of the guest (IncusCwProject, create_modals.js) */}
                        <IncusCwProject w={w} kit />
                        <CrVcSection id="incus-source" title={t('incusCwStepSource')}>
                            <div className="cr-cw-cols">
                                <div className="cr-seg cr-cw-seg" role="radiogroup" aria-label={t('type')}>
                                    {['lxc', 'qemu'].map(k => (
                                        <button key={k} type="button" role="radio" aria-checked={f.kind === k} className={f.kind === k ? 'active' : undefined}
                                            data-incus-cw-kind={k} onClick={() => w.setKind(k)}>{t(k === 'qemu' ? 'incusTypeVm' : 'incusTypeContainer')}</button>
                                    ))}
                                </div>
                                <div className="cr-seg cr-cw-seg" role="tablist" aria-label={t('incusCwImage')}>
                                    {w.srcs.map(s => (
                                        <button key={s} type="button" role="tab" aria-selected={f.src === s} className={f.src === s ? 'active' : undefined}
                                            data-incus-cw-src={s} onClick={() => w.setSrc(s)}>
                                            {t(s === 'local' ? 'incusCwSrcLocal' : s === 'catalog' ? 'incusCwSrcCatalog' : 'incusCwSrcIso')}
                                        </button>
                                    ))}
                                </div>
                            </div>
                        </CrVcSection>
                        {f.src === 'local' && (
                            imgs.state === 'unread' || imgs.state === 'error' ? <CrIncusUnread id="images" read={imgs} onRetry={w.readNodeLists} />
                            : imgs.state === 'loading' && !imgs.rows.length ? loading('images')
                            : !w.images.length ? <p className="cr-vc-hint" data-incus-cw-empty="images">{t(w.catalogOn ? 'incusCwNoLocalImagesCatalog' : 'incusCwNoLocalImages')}</p>
                            : <CrIncusPickRows hook={{ 'data-incus-cw-images': '' }} picked={r => !!f.pick && f.pick.fingerprint === r.fingerprint}
                                onPick={r => w.pickLocal(r)}
                                rows={w.images.map(img => ({ ...img, title: img.label, hook: { 'data-incus-cw-image': img.fingerprint },
                                                             meta: img.usable ? [img.desc, img.arch, img.size != null ? size(img.size) : ''].filter(Boolean).join(' · ') : img.why }))} />
                        )}
                        {f.src === 'catalog' && (
                            <>
                                {w.remotes.state === 'unread' || w.remotes.state === 'error' ? <CrIncusUnread id="remotes" read={w.remotes} onRetry={w.readRemotes} />
                                : w.remotes.state === 'ok' && !w.remotes.rows.length ? <p className="cr-vc-hint" data-incus-cw-empty="remotes">{t('incusCwNoRemotes')}</p>
                                : (
                                    <div className="cr-cw-cols">
                                        <CrVcField label={t('incusCwRemote')} htmlFor="incus-cw-remote">
                                            <select className="cr-select cr-vc-input" value={w.remote} onChange={e => w.set('remote', e.target.value)} data-incus-cw-remote=""
                                                id="incus-cw-remote">
                                                {w.remotes.rows.map(r => <option key={r.name} value={r.name}>{r.name}</option>)}
                                            </select>
                                        </CrVcField>
                                        <CrVcField label={t('search')} htmlFor="incus-cw-q">
                                            <input className="cr-input cr-vc-input cr-cw-search" value={f.q} onChange={e => w.set('q', e.target.value)}
                                                placeholder={t('incusCwSearch')} spellCheck={false} autoComplete="off" data-incus-cw-q="" id="incus-cw-q" />
                                        </CrVcField>
                                    </div>
                                )}
                                {cat.state === 'unread' || cat.state === 'error' ? <CrIncusUnread id="catalog" read={cat} onRetry={w.readCatalog} />
                                : cat.state === 'loading' && !cat.rows.length ? loading('catalog')
                                : cat.state === 'idle' ? null
                                : (
                                    <>
                                        {ans.stale && (
                                            <div className="cr-callout cr-callout-warning" role="status" data-incus-cw-stale="" data-age={ans.age} data-why={ans.stale_reason || ''}>
                                                <Icons.Clock className="w-4 h-4" />
                                                <div>{incusT(t, 'incusCwStale', { min: Math.max(1, Math.round((Number(ans.age) || 0) / 60)), why: ans.stale_reason || '-' })}</div>
                                            </div>
                                        )}
                                        {!cat.rows.length ? <p className="cr-vc-hint" data-incus-cw-empty="catalog">{t('incusCwNoMatch')}</p> : (
                                            <CrIncusPickRows hook={{ 'data-incus-cw-catalog': '' }}
                                                picked={r => !!f.pick && f.pick.src === 'catalog' && f.pick.alias === r.alias} onPick={r => w.pickCatalog(r)}
                                                rows={cat.rows.map(img => ({ ...img, title: img.alias, hook: { 'data-incus-cw-cat': img.alias },
                                                                             meta: [img.desc, img.arch, size(img.size), img.version].filter(Boolean).join(' · ') }))} />
                                        )}
                                        {ans.truncated && <p className="cr-vc-hint" data-incus-cw-truncated="">{incusT(t, 'incusCwTruncated', { n: cat.rows.length, total: ans.total })}</p>}
                                        <p className="cr-vc-hint">{t('incusCwPullHint')}</p>
                                    </>
                                )}
                            </>
                        )}
                        {f.src === 'iso' && (() => {
                            const rd = w.rd.isos || { state: 'loading', rows: [] };
                            if (rd.state === 'unread' || rd.state === 'error') return <CrIncusUnread id="isos" read={rd} onRetry={w.readNodeLists} />;
                            if (rd.state === 'ok' && !w.isos.length) return <p className="cr-vc-hint" data-incus-cw-empty="isos">{t('incusCwNoIsos')}</p>;
                            return (
                                <CrVcField label={t('incusCwSrcIso')} hint={t('incusCwIsoHint')} htmlFor="incus-cw-iso">
                                    <select className="cr-select cr-vc-input" value={(f.pick && f.pick.volid) || ''} onChange={e => w.pickIso(e.target.value)} data-incus-cw-iso=""
                                        id="incus-cw-iso">
                                        <option value="">{t('incusCwPickIso')}</option>
                                        {w.isos.map(s => <option key={s.volid} value={s.iso || s.volid}>{s.size ? `${s.iso || s.volid} (${size(s.size)})` : (s.iso || s.volid)}</option>)}
                                    </select>
                                </CrVcField>
                            );
                        })()}
                        <Err field="image" />
                        <Err field="iso" />
                        {/* LW Dec 2026 - a project to pick (or one the server refused): IncusCwProject draws only the picker */}
                        {w.projects.rows.length > 0 && <Err field="project" />}
                    </>
                );
            };

            const listSelect = (field, key, rd, rows, label) => {
                const st = rd || { state: 'loading', rows: [] };
                const unread = st.state === 'unread' || st.state === 'error';
                return (
                    <CrVcField label={label} htmlFor={unread ? undefined : `incus-cw-${field}`}>
                        {unread ? <CrIncusUnread id={key} read={st} onRetry={w.readNodeLists} /> : (
                            <select {...ctl(field, 'cr-select cr-vc-input')} value={f[field]} onChange={e => w.set(field, e.target.value)}>
                                <option value="">{t('incusCwFromProfile')}</option>
                                {rows}
                            </select>
                        )}
                        <Err field={field} />
                    </CrVcField>
                );
            };

            const resourcesStep = () => (
                <>
                    <CrVcSection id="incus-guest" title={t('incusCwStepResources')}>
                        <div className="cr-vc-grid">
                            <CrVcField label={t('name')} wide htmlFor="incus-cw-name">
                                <input {...ctl('name', 'cr-input cr-vc-input')} value={f.name} onChange={e => w.set('name', e.target.value)}
                                    spellCheck={false} autoComplete="off" placeholder="web-1" />
                                <Err field="name" />
                            </CrVcField>
                            <CrVcField label={t('incusCwPlacement')} wide htmlFor="incus-cw-placement">
                                <select {...ctl('placement', 'cr-select cr-vc-input')} value={f.placement} onChange={e => w.set('placement', e.target.value)}>
                                    <option value="auto">{t('incusCwPlacementAuto')}</option>
                                    {w.members.rows.map(m => (
                                        <option key={m.node} value={m.node} disabled={m.status !== 'online'}>
                                            {m.status === 'online' ? m.node : `${m.node} (${t('offline')})`}
                                        </option>
                                    ))}
                                </select>
                                <Err field="placement" />
                            </CrVcField>
                        </div>
                    </CrVcSection>
                    <CrVcSection id="incus-size" title={t('incusCwSize')}>
                        <div className="cr-cw-grid-3">
                            {[['cores', 'cores', t('cores')], ['memory', 'memory', t('incusCwMemoryMib')], ['disk', 'disk_size', t('incusCwRootSizeGib')]].map(([k, field, label]) => (
                                <CrVcField key={k} label={label} htmlFor={`incus-cw-${field}`}>
                                    <input {...ctl(field, 'cr-input cr-vc-input cr-cw-num')} value={f[k]} onChange={e => w.set(k, e.target.value)} inputMode="numeric" />
                                    <Err field={field} />
                                </CrVcField>
                            ))}
                        </div>
                    </CrVcSection>
                    <CrVcSection id="incus-where" title={t('incusCwWhere')}>
                        <div className="cr-vc-grid">
                            {listSelect('storage', 'storages', w.rd.storages, w.storages.map(s => (
                                <option key={s.storage} value={s.storage}>{s.avail != null ? `${s.storage} (${incusT(t, 'incusCwFree', { n: incusGib(s.avail) })})` : s.storage}</option>
                            )), t('incusCwPool'))}
                            {listSelect('network', 'networks', w.rd.networks, w.networks.map(n => {
                                const name = n.name || n.iface;
                                return <option key={name} value={name}>{n.cidr ? `${name} (${n.cidr})` : name}</option>;
                            }), t('network'))}
                        </div>
                    </CrVcSection>
                </>
            );

            const optionsStep = () => (
                <CrVcSection id="incus-cloudinit" title={t('incusCwCloudInit')}>
                    <p className="cr-vc-hint">{t('incusCwCloudInitHint')}</p>
                    <CrVcField label={t('incusCwUserData')} wide htmlFor="incus-cw-cloudinit_user_data">
                        <textarea {...ctl('cloudinit_user_data', 'cr-vc-textarea cr-mono')} rows={7} spellCheck={false} value={f.userData}
                            placeholder="#cloud-config" onChange={e => w.set('userData', e.target.value)} />
                        <Err field="cloudinit_user_data" />
                    </CrVcField>
                    <CrVcField label={t('incusCwNetConfig')} wide htmlFor="incus-cw-cloudinit_network_config">
                        <textarea {...ctl('cloudinit_network_config', 'cr-vc-textarea cr-mono')} rows={4} spellCheck={false} value={f.netConfig}
                            onChange={e => w.set('netConfig', e.target.value)} />
                        <Err field="cloudinit_network_config" />
                    </CrVcField>
                    {w.canStart && (
                        <div className="cr-vc-toggle">
                            <label className="cr-vc-switch">
                                <input type="checkbox" role="switch" checked={!!f.start} onChange={e => w.set('start', e.target.checked)} data-incus-cw-field="start" />
                                <span className="cr-vc-switch-track" aria-hidden="true"><span className="cr-vc-switch-thumb"></span></span>
                                <span className="cr-vc-switch-label">{t('incusCwStartAfter')}</span>
                            </label>
                        </div>
                    )}
                </CrVcSection>
            );

            const raw = incusCwFacts(f);
            const confirmStep = () => (
                <CrVcSection id="incus-confirm" title={t('incusCwStepConfirm')}>
                    <dl className="cr-nc-kv cr-cw-kv" data-incus-cw-summary="">
                        {incusCwSummary(w).map(([k, label, value]) => (
                            <div key={k} className="cr-nc-kv-row">
                                <dt>{label}</dt>
                                <dd className="cr-cw-kv-val" data-incus-cw-sum={k} data-value={raw[k]}>{value}</dd>
                            </div>
                        ))}
                    </dl>
                    {f.pick && f.pick.src === 'catalog' && <p className="cr-vc-hint">{t('incusCwPullFirst')}</p>}
                </CrVcSection>
            );

            const runView = () => (
                <CrVcSection id="incus-run" title={t('incusCwRun')}>
                    <div className="cr-vc-list" data-incus-cw-run={run.state}>
                        {incusCwRunRows(w).map(r => (
                            <div key={r.id} className="cr-vc-row" data-incus-cw-task={r.id} data-state={r.state}>
                                <span className="cr-vc-row-main">
                                    {r.state === 'running' ? <span className="cr-spinner" aria-hidden="true" />
                                        : <CrBadge tone={r.state === 'ok' ? 'success' : r.state === 'failed' ? 'error' : 'neutral'}>
                                            {t(r.state === 'ok' ? 'incusCwStateOk' : r.state === 'failed' ? 'incusCwStateFailed' : r.state === 'unknown' ? 'incusCwStateUnknown' : 'incusCwStateWaiting')}
                                          </CrBadge>}
                                    <span className="cr-vc-row-label">{r.label}</span>
                                </span>
                                {r.joined && <span className="cr-vc-hint" data-incus-cw-joined="">{t('incusCwPullJoined')}</span>}
                                {r.progress && <span className="cr-vc-row-val cr-mono" data-incus-cw-progress={r.id}>{r.progress}</span>}
                            </div>
                        ))}
                    </div>
                    {run.warnings && run.warnings.length > 0 && (
                        <div className="cr-callout cr-callout-warning" role="status" data-incus-cw-warnings="">
                            <Icons.AlertTriangle className="w-4 h-4" /><div>{run.warnings.map((x, i) => <p key={i}>{x}</p>)}</div>
                        </div>
                    )}
                    {run.state === 'failed' && (
                        <div className="cr-callout cr-callout-error" role="alert" data-incus-cw-failed=""><Icons.AlertCircle className="w-4 h-4" /><div>{run.error}</div></div>
                    )}
                    {run.state === 'done' && (
                        <div className="cr-callout cr-callout-success" role="status" data-incus-cw-done="">
                            <Icons.CheckCircle className="w-4 h-4" /><div>{incusT(t, f.start ? 'incusCwDoneStarted' : 'incusCwDone', { name: String(f.name || '').trim() })}</div>
                        </div>
                    )}
                    {run.state === 'running' && <p className="cr-vc-hint" data-incus-cw-run-hint={incusCwRunHint(run)}>{t(incusCwRunHint(run))}</p>}
                </CrVcSection>
            );

            const body = run ? runView() : step === 'source' ? sourceStep() : step === 'resources' ? resourcesStep()
                : step === 'options' ? optionsStep() : confirmStep();
            const blocked = INCUS_CW_STEPS.some(s => w.errsOf(s).length);
            const footer = (
                <>
                    <CrButton onClick={onClose} data-incus-cw-close="">{run && run.state !== 'failed' ? t('close') : t('cancel')}</CrButton>
                    {run && run.state === 'failed' && <CrButton onClick={backToDraft} data-incus-cw-edit="">{t('incusCwEdit')}</CrButton>}
                    {!run && at > 0 && <CrButton icon={<Icons.ArrowLeft />} onClick={() => setAt(at - 1)} data-incus-cw-back="">{t('back')}</CrButton>}
                    {!run && step !== 'confirm' && <CrButton variant="primary" onClick={next} data-incus-cw-next="">{t('next')}</CrButton>}
                    {!run && step === 'confirm' && (
                        <CrButton variant="primary" icon={<Icons.Plus />} onClick={w.go} disabled={blocked} data-incus-cw-create="">
                            {t(isVm ? 'incusCwCreateVm' : 'incusCwCreateCt')}
                        </CrButton>
                    )}
                </>
            );
            return (
                <CrUpdDialog id="create-incus" title={incusT(t, isVm ? 'incusCwTitleVmOn' : 'incusCwTitleCtOn', { cluster: clusterName || clusterId })}
                    sub={t('incusCwSub')} busy={false} onCancel={onClose} footer={footer} wide sticky>
                    <div className="cr-cw" data-incus-cw={f.kind}>
                        {!run && (
                            <div className="cr-cw-stepbar">
                                <CrSteps id="create-incus" steps={INCUS_CW_STEPS.map(s => ({ id: s, label: t(INCUS_CW_STEP_WORD[s]) }))} at={at} reached={reached}
                                    onPick={(n) => { if (n < at || !INCUS_CW_STEPS.slice(at, n).some(s => w.errsOf(s).length)) setAt(n); }} label={t('incusCwSteps')} />
                            </div>
                        )}
                        <div className="cr-cw-step" data-incus-cw-body={run ? 'run' : step}>
                            {w.srvErr && !run && (
                                <div className="cr-callout cr-callout-error" role="alert" data-incus-cw-srv-error=""><Icons.AlertCircle className="w-4 h-4" /><div>{w.srvErr.error}</div></div>
                            )}
                            {body}
                        </div>
                    </div>
                </CrUpdDialog>
            );
        }
