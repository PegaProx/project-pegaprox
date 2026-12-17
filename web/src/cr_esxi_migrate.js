        // ═══════════════════════════════════════════════════════════
        // Corporate Redesigned: one ESXi guest to Proxmox VE - LW Dec 2026
        // The migration wizard of the ESXi page, in the frame of the create wizard (cr_create.js): Target,
        // Transfer, Hardware, Windows (for a Windows guest only) and Review. The form and the requests are
        // the ones Modern's wizard uses (esxi_migrate.js); the choices and the passwords live in this dialog
        // and go with it. Review is a dry run of exactly the request Start sends and lists what is still
        // missing for the start; a migration that started opens in its panel on the Migrations tab.
        // ═══════════════════════════════════════════════════════════

        const CR_EW_STEP_WORD = { target: 'crEsxiWizStepTarget', transfer: 'crEsxiWizStepTransfer', hardware: 'crEsxiWizStepHardware',
                                  windows: 'crEsxiWizStepWindows', review: 'crEsxiWizStepReview' };
        // the modes as tiles, the recommended one first: a line of what each does, the long word in its tip
        const CR_EW_MODES = [['vmkfstools_clone', 'Clone'], ['sshfs_boot', 'Mirror'], ['snapshot_zero', 'Snapshot'], ['auto', 'Auto'], ['offline', 'Offline']];
        const CR_EW_ADV_KEY = 'pegaprox.crEsxiMigrate.advanced';
        const CR_EW_SCSI = ['virtio-scsi-single', 'virtio-scsi-pci', 'lsi', 'pvscsi', 'megasas'];
        const CR_EW_BUSES = ['scsi', 'sata', 'ide', 'virtio'];
        const CR_EW_NICS = ['virtio', 'e1000', 'e1000e', 'vmxnet3'];
        const CR_EW_CACHE = [['none', 'crCwCacheNone'], ['writethrough', 'crCwCacheWritethrough'], ['writeback', 'crCwCacheWriteback'],
                             ['directsync', 'crCwCacheDirectsync'], ['unsafe', 'crCwCacheUnsafe']];
        // the server's rules (pegaprox/api/vmware.py, pegaprox/utils/sanitization.py), so a field says it before the review does
        const CR_EW_SSH_USER = /^[A-Za-z0-9_][A-Za-z0-9._-]*$/;
        const CR_EW_ISO = /^\/[^\0\n]*\.iso$/i;
        // where a refusal of the server points, by the field it names
        const CR_EW_FIELD_STEP = [
            ['target', /\b(target_cluster|target_node|target_storage|target_vmid|nic_map|disk_map|network_bridge|net_vlan_tag)\b/],
            ['transfer', /\b(esxi_user|transfer_mode|verify|remove_source|allow_package_install|wait_for_confirmation)\b/],
            ['hardware', /\b(ostype|scsihw|disk_bus|vga|net_driver|sockets|cores_per_socket|memory|cpu_type|aio_mode|disk_cache|balloon|bios)\b/],
            ['windows', /\b(two_stage_boot|install_virtio_drivers|virtio_iso_path|guest_prep|guest_user)\b/],
        ];
        const crEwId = (field) => `cr-ew-${String(field).replace(/[^A-Za-z0-9_-]/g, '-')}`;
        const crEwTrim = (v) => (v === undefined || v === null ? '' : String(v).trim());
        const crEwWhole = (v, lo, hi) => /^\d+$/.test(crEwTrim(v)) && Number(v) >= lo && Number(v) <= hi;
        // a typed number goes into the form as a number, anything else as typed (the step says why)
        const crEwNum = (v) => (/^\d+$/.test(crEwTrim(v)) ? Number(crEwTrim(v)) : crEwTrim(v));
        const crEwGib = (b) => (b === null || b === undefined || !Number.isFinite(Number(b)) ? null : Math.round(Number(b) / 1073741824 * 10) / 10);
        const crEwNicName = (t, m) => (m === 'virtio' ? t('crCwNicVirtio') : m === 'vmxnet3' ? t('crCwNicVmxnet3') : CR_CW_NIC_NAME[m] || m);
        const crEwNicShort = (m) => (m === 'virtio' ? 'VirtIO' : CR_CW_NIC_NAME[m] || m);

        // what is wrong with the fields of a step: [{field, msg, args}]
        function crEwCheck(step, f, rows) {
            const out = [];
            const bad = (field, msg, args) => out.push({ field, msg, args });
            if (step === 'target') {
                if (!f.target_cluster) bad('target_cluster', 'crCwPick');
                if (f.target_cluster && !f.target_node) bad('target_node', 'crCwPick');
                if (f.target_node && !f.target_storage) bad('target_storage', 'crCwPick');
                if (crEwTrim(f.target_vmid) && !crEwWhole(f.target_vmid, 100, 999999999)) bad('target_vmid', 'crCwVmidRange');
                if (crEwTrim(f.net_vlan_tag) && !crEwWhole(f.net_vlan_tag, 1, 4094)) bad('net_vlan_tag', 'crCwWholeRange', { min: 1, max: 4094 });
                rows.nics.forEach((r, i) => {
                    if (!r.skip && crEwTrim(r.vlan) && !crEwWhole(r.vlan, 1, 4094)) bad(`nic_vlan_${i}`, 'crCwWholeRange', { min: 1, max: 4094 });
                });
            }
            if (step === 'transfer' && crEwTrim(f.esxi_user) && !CR_EW_SSH_USER.test(crEwTrim(f.esxi_user))) bad('esxi_user', 'crEsxiWizUserBad');
            if (step === 'hardware') {
                [['sockets', 1, 4096], ['cores_per_socket', 1, 4096], ['memory', 16, 16 * 1024 * 1024]].forEach(([k, lo, hi]) => {
                    if (f[k] !== 0 && crEwTrim(f[k]) !== '' && !crEwWhole(f[k], lo, hi)) bad(k, 'crCwWholeRange', { min: lo, max: hi });
                });
                if (crEwTrim(f.balloon) !== '' && !crEwWhole(f.balloon, 0, 16 * 1024 * 1024)) bad('balloon', 'crCwWholeRange', { min: 0, max: 16 * 1024 * 1024 });
                if (f.aio_mode === 'native' && !['none', 'directsync'].includes(f.disk_cache)) bad('aio_mode', 'crEsxiWizAioNative');
            }
            if (step === 'windows' && v2pIsoOn(f) && crEwTrim(f.virtio_iso_path) && !CR_EW_ISO.test(crEwTrim(f.virtio_iso_path))) bad('virtio_iso_path', 'crEsxiWizIsoBad');
            return out;
        }

        // what Automatic becomes for the controller and the NICs of a Windows guest: VirtIO where the two-stage
        // boot or the preparation in the guest brings the drivers, the source's otherwise (as the dry run says it)
        function crEwVirtioHw(f, win) {
            if (!win) return false;
            if (f.guest_prep) return true;
            const drivers = f.install_virtio_drivers !== false && f.transfer_mode !== 'sshfs_boot';
            return f.two_stage_boot !== false && !v2pTwoStageBlock(f, drivers);
        }

        // a switch of the kit with its hint under it
        function CrEwSwitch({ field, checked, onChange, label, hint, disabled, hook, tip }) {
            return (
                <div className="cr-esxi-wiz-switch" data-cr-ew-switch={field}>
                    <CrCwToggle field={field} checked={checked} disabled={disabled} label={label} tip={tip} hook={hook} onChange={onChange} />
                    {hint && <p className="cr-vc-hint">{hint}</p>}
                </div>
            );
        }

        // a select of the kit for a field of the form
        function CrEwSelect({ w, field, value, onPick, children, disabled, hook }) {
            return (
                <select id={w.id(field)} {...w.ctl(field, 'cr-select cr-vc-input')} value={value} disabled={disabled}
                    onChange={(e) => onPick(e.target.value)} {...(hook || {})}>
                    {children}
                </select>
            );
        }

        // --- Target ----------------------------------------------------------------------------------

        function CrEwTarget({ w }) {
            const { t, f, plan, src } = w;
            const targets = (plan.targets || []);
            const tg = v2pTarget(plan, f.target_cluster);
            const stores = v2pNodeStorages(plan, f.target_cluster, f.target_node);
            const inv = w.inv && w.inv.state === 'ok' ? w.inv.available : null;
            const free = (name) => { const s = inv && (inv.storages || []).find(x => x.storage === name); return s ? crEwGib(s.avail_bytes) : null; };
            const storeLabel = (name) => (free(name) != null ? `${name} (${crFill(t('crCwFree'), { n: crEsxiNum(free(name)) })})` : name);
            const bridges = inv && Array.isArray(inv.bridges) ? inv.bridges : null;
            const nics = src.nics || [];
            const diskOpts = (inv && (inv.storages || []).map(s => s.storage)) || stores;
            const bridgeName = (b) => (b.kind === 'bridge' ? b.name : `${b.name} (${b.kind})`);
            const defBridge = crEwTrim(f.network_bridge) || 'vmbr0';
            return (
                <>
                    <CrVcSection id="target" title={t('crEsxiWizSecTarget')}>
                        {!targets.length && <CrNcState id="esxi-wiz-targets" kind="warning" data-v2p-no-targets="">{t('crEsxiWizNoTargets')}</CrNcState>}
                        <div className="cr-vc-grid">
                            <CrCwF w={w} field="target_cluster" label={t('cluster')}>
                                <CrEwSelect w={w} field="target_cluster" value={f.target_cluster} hook={{ 'data-v2p-target-cluster': '' }}
                                    onPick={(v) => w.setMany({ target_cluster: v, target_node: '', target_storage: '' })}>
                                    {!tg && <option value="">{t('crCwPick')}</option>}
                                    {targets.map(x => <option key={x.cluster_id} value={x.cluster_id}>{x.cluster_name || x.cluster_id}</option>)}
                                </CrEwSelect>
                            </CrCwF>
                            <CrCwF w={w} field="target_node" label={t('node')}>
                                <CrEwSelect w={w} field="target_node" value={f.target_node} disabled={!tg} hook={{ 'data-v2p-target-node': '' }}
                                    onPick={(v) => w.setMany({ target_node: v, target_storage: '' })}>
                                    {!f.target_node && <option value="">{t('crCwPick')}</option>}
                                    {((tg && tg.nodes) || []).map(n => <option key={n} value={n}>{n}</option>)}
                                </CrEwSelect>
                            </CrCwF>
                            <CrCwF w={w} field="target_storage" label={t('crCwStorage')}
                                hint={f.target_node && !stores.length ? crFill(t('crCwNoDiskStorage'), { node: f.target_node }) : undefined}>
                                <CrEwSelect w={w} field="target_storage" value={f.target_storage} disabled={!f.target_node} hook={{ 'data-v2p-target-storage': '' }}
                                    onPick={(v) => w.set('target_storage', v)}>
                                    {!f.target_storage && <option value="">{t('crCwPick')}</option>}
                                    {stores.map(s => <option key={s} value={s}>{storeLabel(s)}</option>)}
                                </CrEwSelect>
                            </CrCwF>
                            <CrCwF w={w} field="target_vmid" label={t('v2pTargetVmid')} tip={t('v2pTargetVmidHint')}>
                                <input id={w.id('target_vmid')} {...w.ctl('target_vmid', 'cr-input cr-vc-input cr-mono')} inputMode="numeric"
                                    value={f.target_vmid || ''} placeholder={t('v2pTargetVmidAuto')} autoComplete="off" data-v2p-target-vmid=""
                                    onChange={(e) => w.set('target_vmid', e.target.value.trim())} />
                            </CrCwF>
                        </div>
                    </CrVcSection>
                    <CrVcSection id="network" title={t('crCwStepNetwork')}>
                        <div className="cr-vc-grid">
                            <CrCwF w={w} field="network_bridge" label={t('crEsxiWizBridge')}
                                hint={w.inv && w.inv.state === 'error' ? crFill(t('crEsxiWizBridgeTyped'), { node: f.target_node }) : undefined}>
                                {bridges ? (
                                    <CrEwSelect w={w} field="network_bridge" value={f.network_bridge} hook={{ 'data-v2p-bridge': '' }} onPick={(v) => w.set('network_bridge', v)}>
                                        {!bridges.some(b => b.name === f.network_bridge) && <option value={f.network_bridge}>{f.network_bridge || t('crCwPick')}</option>}
                                        {bridges.map(b => <option key={b.name} value={b.name}>{bridgeName(b)}</option>)}
                                    </CrEwSelect>
                                ) : (
                                    <input id={w.id('network_bridge')} {...w.ctl('network_bridge', 'cr-input cr-vc-input cr-mono')} value={f.network_bridge}
                                        spellCheck={false} autoComplete="off" data-v2p-bridge="" onChange={(e) => w.set('network_bridge', e.target.value.trim())} />
                                )}
                            </CrCwF>
                            <CrCwF w={w} field="net_vlan_tag" label={t('crEsxiWizVlan')}>
                                <input id={w.id('net_vlan_tag')} {...w.ctl('net_vlan_tag', 'cr-input cr-vc-input cr-mono')} inputMode="numeric" value={f.net_vlan_tag}
                                    placeholder={t('crCwNone')} autoComplete="off" data-v2p-vlan="" onChange={(e) => w.set('net_vlan_tag', e.target.value.trim())} />
                            </CrCwF>
                        </div>
                        {nics.length > 0 ? (
                            <>
                                <table className="cr-table cr-esxi-wiz-map" data-v2p-nics="">
                                    <thead>
                                        <tr>
                                            <th>{t('crEsxiWizAdapter')}</th><th>{t('crEsxiWizOnEsxi')}</th><th>{t('crEsxiWizMac')}</th>
                                            <th>{t('crEsxiWizBridgeCol')}</th><th>{t('crEsxiWizVlan')}</th><th className="cr-right">{t('v2pSkip')}</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {w.nics.map((row, i) => {
                                            const nic = nics[row.index] || {};
                                            const set = (patch) => w.setNic(i, patch);
                                            const vf = `nic_vlan_${i}`;
                                            return (
                                                <tr key={row.index} className={row.skip ? 'cr-esxi-wiz-off' : undefined} data-v2p-nic={row.index}>
                                                    <td><span className="cr-mono">net{row.index}</span> <span className="cr-muted">{nic.label || ''}</span></td>
                                                    <td title={nic.network || ''}>{nic.network || <CrNcMissing />}</td>
                                                    <td className="cr-mono">{nic.mac_address || ''}</td>
                                                    <td>
                                                        {bridges ? (
                                                            <select className="cr-select" value={row.bridge} disabled={row.skip} aria-label={`net${row.index}: ${t('crEsxiWizBridgeCol')}`}
                                                                onChange={(e) => set({ bridge: e.target.value })} data-v2p-nic-bridge={row.index}>
                                                                <option value="">{`${t('v2pJobBridge')} (${defBridge})`}</option>
                                                                {bridges.map(b => <option key={b.name} value={b.name}>{bridgeName(b)}</option>)}
                                                            </select>
                                                        ) : (
                                                            <input className="cr-input cr-mono" value={row.bridge} disabled={row.skip} placeholder={defBridge} spellCheck={false}
                                                                aria-label={`net${row.index}: ${t('crEsxiWizBridgeCol')}`} onChange={(e) => set({ bridge: e.target.value.trim() })}
                                                                data-v2p-nic-bridge={row.index} />
                                                        )}
                                                    </td>
                                                    <td>
                                                        <input id={w.id(vf)} {...w.ctl(vf, 'cr-input cr-mono cr-esxi-wiz-vlan')} inputMode="numeric" value={row.vlan} disabled={row.skip}
                                                            placeholder={crEwTrim(f.net_vlan_tag) || t('crCwNone')} aria-label={`net${row.index}: VLAN`}
                                                            onChange={(e) => set({ vlan: e.target.value.trim() })} data-v2p-nic-vlan={row.index} />
                                                        {w.err(vf) && <p id={`${w.id(vf)}-err`} className="cr-vc-error" role="alert">{w.err(vf)}</p>}
                                                    </td>
                                                    <td className="cr-right">
                                                        <input type="checkbox" checked={row.skip} aria-label={`net${row.index}: ${t('v2pSkip')}`}
                                                            onChange={(e) => set({ skip: e.target.checked })} data-v2p-nic-skip={row.index} />
                                                    </td>
                                                </tr>
                                            );
                                        })}
                                    </tbody>
                                </table>
                                <p className="cr-vc-hint">{t('v2pNetworkPerNicHint')}</p>
                            </>
                        ) : <p className="cr-vc-hint" data-v2p-no-nics="">{t('v2pNoNicsOnSource')}</p>}
                    </CrVcSection>
                    {w.disks.length > 0 && (
                        <CrVcSection id="disks" title={t('crCwStepDisks')}>
                            <table className="cr-table cr-esxi-wiz-map" data-v2p-disks="">
                                <thead>
                                    <tr>
                                        <th>{t('crEsxiWizDisk')}</th><th className="cr-right">{t('size')}</th>
                                        <th>{t('crCwStorage')}</th><th className="cr-right">{t('v2pSkip')}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {w.disks.map((row, i) => {
                                        const d = (src.disks || [])[row.index] || {};
                                        const boot = row.index === 0;
                                        const asTarget = f.target_storage ? `${t('v2pJobBridge')} (${f.target_storage})` : t('v2pJobBridge');
                                        return (
                                            <tr key={row.index} className={row.skip ? 'cr-esxi-wiz-off' : undefined} data-v2p-disk={row.index}>
                                                <td title={d.vmdk_file || ''}>
                                                    {d.label || `${t('crEsxiWizDisk')} ${row.index + 1}`}
                                                    {boot && <span className="cr-esxi-wiz-tag">{t('v2pBootDisk')}</span>}
                                                </td>
                                                <td className="cr-right cr-esxi-wiz-num">{d.capacity_gb != null ? `${crEsxiNum(d.capacity_gb)} GiB` : <CrNcMissing />}</td>
                                                <td>
                                                    <select className="cr-select" value={row.storage} disabled={row.skip} aria-label={`${d.label || row.index}: ${t('crCwStorage')}`}
                                                        onChange={(e) => w.setDisk(i, { storage: e.target.value })} data-v2p-disk-storage={row.index}>
                                                        <option value="">{asTarget}</option>
                                                        {diskOpts.filter(n => n !== f.target_storage).map(n => <option key={n} value={n}>{storeLabel(n)}</option>)}
                                                    </select>
                                                </td>
                                                <td className="cr-right">
                                                    {!boot && (
                                                        <input type="checkbox" checked={row.skip} aria-label={`${d.label || row.index}: ${t('v2pSkip')}`}
                                                            onChange={(e) => w.setDisk(i, { skip: e.target.checked })} data-v2p-disk-skip={row.index} />
                                                    )}
                                                </td>
                                            </tr>
                                        );
                                    })}
                                </tbody>
                            </table>
                            <p className="cr-vc-hint">{t('v2pStoragePerDiskHint')}</p>
                        </CrVcSection>
                    )}
                </>
            );
        }

        // --- Transfer --------------------------------------------------------------------------------

        function CrEwTransfer({ w }) {
            const { t, f, plan } = w;
            const mode = f.transfer_mode;
            const verify = v2pVerifyFor(f, plan);
            const mirror = mode === 'sshfs_boot';
            const reqs = Array.isArray(plan.requirements) ? plan.requirements : [];
            const tile = CR_EW_MODES.find(m => m[0] === mode) || CR_EW_MODES[0];
            return (
                <>
                    <CrVcSection id="mode" title={t('crEsxiFactMode')}
                        aside={<CrCwTip label={crFill(t('crEsxiWizModeTip'), { mode: crEsxiMode(t, mode) })} text={t(`crEsxiWizMode${tile[1]}Tip`)} />}>
                        <CrCwChoice field="transfer_mode" value={mode} label={t('crEsxiFactMode')}
                            options={CR_EW_MODES.map(([v, k]) => ({ v, label: crEsxiMode(t, v), desc: t(`crEsxiWizMode${k}Desc`) }))}
                            onPick={w.setMode} />
                        {w.modeNote && <CrUpdNote id="esxi-wiz-mode-auto">{t('crEsxiWizModeAutoPicked')}</CrUpdNote>}
                    </CrVcSection>
                    <CrVcSection id="ssh" title={t('crEsxiWizSecSsh')}
                        aside={reqs.length ? <CrCwTip label={t('crEsxiWizNeeds')} text={<span className="cr-esxi-wiz-reqs">{reqs.map((r, i) => <span key={i}>{r}</span>)}</span>} /> : null}>
                        <div className="cr-vc-grid">
                            <CrCwF w={w} field="esxi_user" label={t('crEsxiWizUser')}>
                                <input id={w.id('esxi_user')} {...w.ctl('esxi_user', 'cr-input cr-vc-input')} value={f.esxi_user} placeholder="root"
                                    spellCheck={false} autoComplete="off" data-v2p-esxi-user="" onChange={(e) => w.set('esxi_user', e.target.value)} />
                            </CrCwF>
                            <CrCwF w={w} field="esxi_password" label={t('password')} hint={t('crEsxiWizPasswordHint')}>
                                <input id={w.id('esxi_password')} {...w.ctl('esxi_password', 'cr-input cr-vc-input')} type="password" autoComplete="new-password"
                                    value={f.esxi_password} placeholder={t('crEsxiWizPasswordPh')} data-v2p-esxi-password=""
                                    onChange={(e) => w.set('esxi_password', e.target.value)} />
                            </CrCwF>
                            <CrCwF w={w} field="verify" label={t('v2pVerify')} group tip={t('v2pVerifyFullDesc')}
                                hint={mirror ? t('crEsxiWizVerifyNoFull') : t('crEsxiWizVerifyHint')}>
                                <CrCwSeg field="verify" value={verify} label={t('v2pVerify')} onPick={(v) => w.set('verify', v)} options={[
                                    { v: 'full', label: t('crEsxiWizVerifyFull'), disabled: mirror },
                                    { v: 'sample', label: t('crEsxiWizVerifySample') },
                                    { v: 'off', label: t('v2pVerifyOff') },
                                ]} />
                            </CrCwF>
                        </div>
                    </CrVcSection>
                    <CrVcSection id="after" title={t('crEsxiWizSecAfter')}>
                        <div className="cr-esxi-wiz-switches">
                            <CrEwSwitch field="wait_for_confirmation" checked={f.wait_for_confirmation} label={t('crEsxiWizWait')} hint={t('crEsxiWizWaitHint')}
                                hook={{ 'data-v2p-wait': '' }} onChange={(c) => w.set('wait_for_confirmation', c)} />
                            <CrEwSwitch field="start_after" checked={f.start_after} label={t('crEsxiWizStartAfter')}
                                hook={{ 'data-v2p-start-after': '' }} onChange={(c) => w.set('start_after', c)} />
                            <CrEwSwitch field="preserve_mac" checked={f.preserve_mac} label={t('esxiBulkPreserveMac')}
                                hook={{ 'data-v2p-preserve-mac': '' }} onChange={(c) => w.set('preserve_mac', c)} />
                            <CrEwSwitch field="allow_package_install" checked={f.allow_package_install !== false} label={t('v2pAllowPackageInstall')}
                                hint={t('crEsxiWizPackagesHint')} tip={t('v2pAllowPackageInstallDesc')} hook={{ 'data-v2p-allow-packages': '' }}
                                onChange={(c) => w.set('allow_package_install', c)} />
                            {/* deleting the source takes the manage permission on the guest, the server asks the same */}
                            <CrEwSwitch field="remove_source" checked={f.remove_source && w.mayManage} disabled={!w.mayManage} label={t('crEsxiWizRemove')}
                                hint={w.mayManage ? t('crEsxiWizRemoveHint') : crFill(t('crCwNeedsPerm'), { perm: 'vmware.vm.manage' })}
                                hook={{ 'data-v2p-remove-source': '' }} onChange={(c) => w.set('remove_source', c)} />
                        </div>
                    </CrVcSection>
                </>
            );
        }

        // --- Hardware --------------------------------------------------------------------------------

        function CrEwHardware({ w }) {
            const { t, f, src } = w;
            const hw = src.hardware || {};
            const win = v2pIsWindows(f, src, w.winSrv);
            const autoWin = win && f.install_virtio_drivers !== false && f.transfer_mode !== 'sshfs_boot';
            const auto = (v) => (v ? crFill(t('crEsxiWizAutoIs'), { v }) : t('crEsxiWizAuto'));
            const fw = hw.firmware === 'efi' ? 'OVMF (UEFI)' : hw.firmware ? 'SeaBIOS' : '';
            const os = src.guest_OS || src.guest_os || '';
            // the option Automatic names what it becomes with Automatic picked
            const scsiNow = crEwVirtioHw({ ...f, scsihw: 'auto' }, win) ? 'virtio-scsi-single' : hw.scsi_controller_pve;
            const nicNow = crEwVirtioHw(f, win) ? 'virtio' : hw.nic_type_pve;
            const cpu = src.cpu || {};
            const memNow = (src.memory && src.memory.size_MiB) || src.memory_mb || null;
            const fromSrc = (v) => (v ? crFill(t('crEsxiWizFromSource'), { v }) : t('crEsxiWizAuto'));
            const numField = (field, label, now) => (
                <CrCwF w={w} field={field} label={label}>
                    <input id={w.id(field)} {...w.ctl(field, 'cr-input cr-vc-input cr-mono')} inputMode="numeric" autoComplete="off"
                        value={f[field] ? String(f[field]) : ''} placeholder={fromSrc(now)} data-v2p-hw={field}
                        onChange={(e) => w.set(field, e.target.value.trim() === '' ? 0 : crEwNum(e.target.value))} />
                </CrCwF>
            );
            const secureNow = !!hw.secure_boot;
            const tpmNow = !!hw.has_tpm;
            return (
                <>
                    <CrVcSection id="hardware" title={t('crEsxiWizSecHw')}>
                        <p className="cr-vc-hint">{t('crEsxiWizHwIntro')}</p>
                        {/* who may migrate the guest but not view it gets no hardware with the plan; Automatic still reads
                            it from ESXi when the migration starts */}
                        {src.details === false && <CrUpdNote tone="warning" id="esxi-wiz-hidden"><span data-v2p-details-hidden="">{t('v2pSourceDetailsHidden')}</span></CrUpdNote>}
                        {autoWin && <CrUpdNote id="esxi-wiz-win-hw"><span data-v2p-win-hw-hint="">{t('v2pWinHardwareHint')}</span></CrUpdNote>}
                        <div className="cr-vc-grid">
                            <CrCwF w={w} field="bios" label={t('crVcFirmwareLbl')}>
                                <CrEwSelect w={w} field="bios" value={f.bios} hook={{ 'data-v2p-hw': 'bios' }} onPick={(v) => w.set('bios', v)}>
                                    <option value="auto">{auto(fw)}</option>
                                    <option value="seabios">SeaBIOS</option>
                                    <option value="ovmf">OVMF (UEFI)</option>
                                </CrEwSelect>
                            </CrCwF>
                            <CrCwF w={w} field="ostype" label={t('crCwGuestOs')}>
                                <CrEwSelect w={w} field="ostype" value={f.ostype} hook={{ 'data-v2p-hw': 'ostype' }} onPick={(v) => w.set('ostype', v)}>
                                    <option value="auto">{auto(os)}</option>
                                    {CR_VC_OS.map(([v, k]) => <option key={v} value={v}>{t(k)}</option>)}
                                </CrEwSelect>
                            </CrCwF>
                            <CrCwF w={w} field="vga" label={t('crCwVga')}>
                                <CrEwSelect w={w} field="vga" value={f.vga} hook={{ 'data-v2p-hw': 'vga' }} onPick={(v) => w.set('vga', v)}>
                                    {CR_VC_VGA.map(([v, k]) => <option key={v} value={v}>{t(k)}</option>)}
                                </CrEwSelect>
                            </CrCwF>
                            <CrCwF w={w} field="scsihw" label={t('crCwScsihw')}>
                                <CrEwSelect w={w} field="scsihw" value={f.scsihw} hook={{ 'data-v2p-hw': 'scsihw' }} onPick={(v) => w.set('scsihw', v)}>
                                    <option value="auto">{auto(CR_CW_SCSI_NAME[scsiNow] || scsiNow)}</option>
                                    {CR_EW_SCSI.map(v => <option key={v} value={v}>{CR_CW_SCSI_NAME[v] || v}</option>)}
                                </CrEwSelect>
                            </CrCwF>
                            <CrCwF w={w} field="disk_bus" label={t('crEsxiWizDiskBus')}>
                                <CrEwSelect w={w} field="disk_bus" value={f.disk_bus} hook={{ 'data-v2p-hw': 'disk_bus' }}
                                    onPick={(v) => w.setMany({ disk_bus: v, ...(v === 'virtio' ? { disk_ssd: false } : {}) })}>
                                    <option value="auto">{auto(CR_CW_BUS_NAME[hw.disk_bus] || hw.disk_bus)}</option>
                                    {CR_EW_BUSES.map(v => <option key={v} value={v}>{CR_CW_BUS_NAME[v]}</option>)}
                                </CrEwSelect>
                            </CrCwF>
                            <CrCwF w={w} field="net_driver" label={t('crEsxiWizNicModel')}>
                                <CrEwSelect w={w} field="net_driver" value={f.net_driver} hook={{ 'data-v2p-hw': 'net_driver' }} onPick={(v) => w.set('net_driver', v)}>
                                    <option value="auto">{auto(nicNow ? crEwNicName(t, nicNow) : '')}</option>
                                    {CR_EW_NICS.map(v => <option key={v} value={v}>{crEwNicName(t, v)}</option>)}
                                </CrEwSelect>
                            </CrCwF>
                        </div>
                        {/* (#1248) right under the controller and the bus that make it: no block, the choice stays the user's */}
                        {v2pVioscsiFirstBoot(f, src) && (
                            <div className="cr-callout cr-callout-warning" role="status" data-v2p-vioscsi-first-boot="">
                                <Icons.AlertTriangle className="w-4 h-4" />
                                <div>
                                    <p className="cr-strong">{t('v2pVioscsiBootWarnTitle')}</p>
                                    <p>{f.guest_prep ? t('v2pVioscsiBootWarnPrep') : t('v2pVioscsiBootWarnBody')}</p>
                                </div>
                            </div>
                        )}
                        <div className="cr-cw-grid-4">
                            {numField('sockets', t('sockets'), cpu.sockets)}
                            {numField('cores_per_socket', t('crVcCoresPerSocket'), cpu.cores_per_socket)}
                            {numField('memory', t('crEsxiWizMemory'), memNow)}
                            <CrCwF w={w} field="cpu_type" label={t('crEsxiWizCpuType')}>
                                <CrEwSelect w={w} field="cpu_type" value={f.cpu_type} hook={{ 'data-v2p-hw': 'cpu_type' }} onPick={(v) => w.set('cpu_type', v)}>
                                    {CR_CW_CPU_FALLBACK.map(v => <option key={v} value={v}>{v}</option>)}
                                </CrEwSelect>
                            </CrCwF>
                        </div>
                        <CrCwFold id="disks" title={t('crCwStepDisks')} alert={!!w.err('aio_mode')} {...w.fold('disks')}>
                            <div className="cr-cw-grid-4">
                                <CrCwF w={w} field="disk_format" label={t('crCwFormat')}>
                                    <CrEwSelect w={w} field="disk_format" value={f.disk_format} onPick={(v) => w.set('disk_format', v)}>
                                        <option value="raw">Raw</option>
                                        <option value="qcow2">QCOW2</option>
                                    </CrEwSelect>
                                </CrCwF>
                                <CrCwF w={w} field="disk_cache" label={t('crVcDiskCache')}>
                                    <CrEwSelect w={w} field="disk_cache" value={f.disk_cache} onPick={(v) => w.set('disk_cache', v)}>
                                        {CR_EW_CACHE.map(([v, k]) => <option key={v} value={v}>{t(k)}</option>)}
                                    </CrEwSelect>
                                </CrCwF>
                                <CrCwF w={w} field="aio_mode" label={t('crVcDiskAio')}>
                                    <CrEwSelect w={w} field="aio_mode" value={f.aio_mode} onPick={(v) => w.set('aio_mode', v)}>
                                        <option value="">{t('crCwAioDefault')}</option>
                                        <option value="io_uring">io_uring</option>
                                        <option value="native">native</option>
                                        <option value="threads">threads</option>
                                    </CrEwSelect>
                                </CrCwF>
                                <CrCwF w={w} field="disk_discard" label={t('crVcDiskDiscard')}>
                                    <CrEwSelect w={w} field="disk_discard" value={f.disk_discard} onPick={(v) => w.set('disk_discard', v)}>
                                        <option value="on">{t('crVcOn')}</option>
                                        <option value="ignore">{t('crEsxiWizIgnore')}</option>
                                    </CrEwSelect>
                                </CrCwF>
                            </div>
                            <div className="cr-cw-switches">
                                <CrCwToggle field="disk_iothread" checked={f.disk_iothread} label={t('crVcDiskIothread')} onChange={(c) => w.set('disk_iothread', c)} />
                                {/* VirtIO Block has no SSD emulation, the disks attach without it */}
                                {f.disk_bus !== 'virtio' && <CrCwToggle field="disk_ssd" checked={f.disk_ssd} label={t('crVcDiskSsd')} onChange={(c) => w.set('disk_ssd', c)} />}
                            </div>
                        </CrCwFold>
                        <CrCwFold id="security" title={t('crEsxiWizFoldSecurity')} {...w.fold('security')}>
                            <div className="cr-esxi-wiz-switches">
                                <CrEwSwitch field="secure_boot" checked={f.secure_boot ?? secureNow} label={t('crVcSecureBoot')}
                                    hint={secureNow ? t('crEsxiWizDetected') : undefined} onChange={(c) => w.set('secure_boot', c)} />
                                <CrEwSwitch field="tpm_enabled" checked={f.tpm_enabled ?? tpmNow} label={t('crCwSecTpm')}
                                    hint={tpmNow ? t('crEsxiWizDetected') : undefined} onChange={(c) => w.set('tpm_enabled', c)} />
                                <CrEwSwitch field="protection" checked={f.protection} label={t('crCwProtection')} hint={t('crCwTipProtection')}
                                    onChange={(c) => w.set('protection', c)} />
                            </div>
                        </CrCwFold>
                        <CrCwFold id="runtime" title={t('crEsxiWizFoldRuntime')} alert={!!w.err('balloon')} {...w.fold('runtime')}>
                            <div className="cr-cw-switches">
                                <CrCwToggle field="numa" checked={f.numa} label={t('crCwNuma')} onChange={(c) => w.set('numa', c)} />
                                <CrCwToggle field="agent" checked={f.agent} label={t('crCwAgent')} tip={t('crCwTipAgent')} onChange={(c) => w.set('agent', c)} />
                                <CrCwToggle field="onboot" checked={f.onboot} label={t('crCwOnboot')} tip={t('crCwTipOnboot')} onChange={(c) => w.set('onboot', c)} />
                            </div>
                            <div className="cr-vc-grid">
                                <CrCwF w={w} field="balloon" label={t('crEsxiWizBalloon')} hint={t('crEsxiWizBalloonHint')}>
                                    <input id={w.id('balloon')} {...w.ctl('balloon', 'cr-input cr-vc-input cr-mono')} inputMode="numeric" autoComplete="off"
                                        value={String(f.balloon ?? '')} onChange={(e) => w.set('balloon', e.target.value.trim() === '' ? 0 : crEwNum(e.target.value))} />
                                </CrCwF>
                            </div>
                        </CrCwFold>
                        <CrCwFold id="notes" title={t('crEsxiWizFoldNotes')} {...w.fold('notes')}>
                            <CrCwF w={w} field="tags" label={t('tags')} hint={t('crEsxiWizTagsHint')} wide>
                                <input id={w.id('tags')} {...w.ctl('tags', 'cr-input cr-vc-input')} value={f.tags} spellCheck={false} autoComplete="off"
                                    onChange={(e) => w.set('tags', e.target.value)} />
                            </CrCwF>
                            {/* empty: the server takes the notes of the guest on ESXi */}
                            <CrCwF w={w} field="description" label={t('crCwNotes')} hint={src.notes ? t('crEsxiWizNotesHint') : undefined} wide>
                                <textarea id={w.id('description')} {...w.ctl('description', 'cr-vc-textarea cr-cw-notes')} rows={3}
                                    value={f.description} placeholder={src.notes || ''} onChange={(e) => w.set('description', e.target.value)} />
                            </CrCwF>
                        </CrCwFold>
                    </CrVcSection>
                </>
            );
        }

        // --- Windows ---------------------------------------------------------------------------------
        // A Windows guest is prepared without a login: drivers, guest agent and its static IPv4 staged on the
        // copied disk, the rest at the first boot under Proxmox VE (core/v2p_winprep.py), then the two-stage
        // boot that lets Windows bind vioscsi before the boot disk moves to VirtIO SCSI. The preparation in
        // the running guest is the optional extra, folded away with its login and the script for a run by hand.

        function CrEwWindows({ w }) {
            const { t, f, src } = w;
            const mirror = f.transfer_mode === 'sshfs_boot';
            const auto = f.install_virtio_drivers !== false;
            const block = v2pTwoStageBlock(f, (auto && !mirror) || f.guest_prep);
            const running = (src.power_state || 'POWERED_ON') === 'POWERED_ON';
            const lg = w.login;
            return (
                <CrVcSection id="windows" title={t('v2pWinTitle')}>
                    <div className="cr-esxi-wiz-win" data-v2p-win="">
                        <CrEwSwitch field="install_virtio_drivers" checked={auto} label={t('v2pWinAuto')} hint={auto ? t('v2pWinAutoDesc') : t('v2pWinAutoOff')}
                            hook={{ 'data-v2p-win-auto': '' }} onChange={(c) => w.set('install_virtio_drivers', c ? null : false)} />
                        {mirror && (auto || f.guest_prep) && (
                            <CrUpdNote tone="warning" id="esxi-wiz-win-mirror"><span data-v2p-win-mirror="">{t('v2pWinLiveMirror')}</span></CrUpdNote>
                        )}
                        {((auto && !mirror) || f.guest_prep) && (
                            <div className="cr-esxi-wiz-sub">
                                <CrCwF w={w} field="virtio_iso_path" label={t('crEsxiWizIso')} hint={t('v2pWinIso')}>
                                    <input id={w.id('virtio_iso_path')} {...w.ctl('virtio_iso_path', 'cr-input cr-vc-input cr-mono')} value={f.virtio_iso_path}
                                        placeholder={t('v2pWinIsoPath')} spellCheck={false} autoComplete="off" data-v2p-virtio-iso=""
                                        onChange={(e) => w.set('virtio_iso_path', e.target.value)} />
                                </CrCwF>
                            </div>
                        )}
                        <CrEwSwitch field="two_stage_boot" checked={!block && f.two_stage_boot !== false} disabled={!!block} label={t('v2pTwoStage')}
                            hint={block ? t(block === 'v2pTwoStageNeedsAgent' ? 'crEsxiWizNeedsAgent' : block) : t('v2pTwoStageDesc')} hook={{ 'data-v2p-two-stage': '' }}
                            onChange={(c) => w.set('two_stage_boot', c ? null : false)} />
                        <div data-v2p-guest-prep-section="" data-open={w.prepOpen ? '1' : '0'}>
                            <CrCwFold id="guest-prep" title={t('v2pGuestPrepSection')} count={f.guest_prep ? 1 : 0}
                                open={w.prepOpen} onToggle={() => w.setPrepOpen(!w.prepOpen)} onOpen={() => w.setPrepOpen(true)} alert={!!w.err('virtio_iso_path') && f.guest_prep}>
                                <CrEwSwitch field="guest_prep" checked={!!f.guest_prep} disabled={!running && !f.guest_prep} label={t('v2pGuestPrep')}
                                    hint={running ? t('v2pGuestPrepDesc') : t('v2pGuestPrepOff')} hook={{ 'data-v2p-guest-prep': '' }} onChange={w.setGuestPrep} />
                                {w.modeNote && <CrUpdNote id="esxi-wiz-mode-switched"><span data-v2p-mode-switched="">{t('crEsxiWizModeAutoPicked')}</span></CrUpdNote>}
                                {f.guest_prep && (
                                    <>
                                        <div className="cr-vc-grid">
                                            <CrCwF w={w} field="guest_user" label={t('v2pGuestUser')} tip={t('v2pGuestUserHint')}>
                                                <input id={w.id('guest_user')} {...w.ctl('guest_user', 'cr-input cr-vc-input')} type="text" autoComplete="off" spellCheck={false}
                                                    value={f.guest_user} data-v2p-guest-user="" onChange={(e) => { w.dropLogin(); w.set('guest_user', e.target.value); }} />
                                            </CrCwF>
                                            <CrCwF w={w} field="guest_password" label={t('v2pGuestPassword')}>
                                                <input id={w.id('guest_password')} {...w.ctl('guest_password', 'cr-input cr-vc-input')} type="password" autoComplete="off"
                                                    value={f.guest_password} data-v2p-guest-password="" onChange={(e) => { w.dropLogin(); w.set('guest_password', e.target.value); }} />
                                            </CrCwF>
                                        </div>
                                        <p className="cr-vc-hint">{t('v2pGuestLoginNotStored')}</p>
                                        <div className="cr-esxi-wiz-row">
                                            <CrButton icon={<Icons.Key />} onClick={w.checkLogin} disabled={!f.guest_user || !f.guest_password || !!(lg && lg.busy)}
                                                data-v2p-guest-login-check="">
                                                {lg && lg.busy ? t('v2pGuestLoginChecking') : t('v2pGuestLoginCheck')}
                                            </CrButton>
                                            {lg && !lg.busy && (
                                                <span className={lg.ok ? 'cr-esxi-wiz-good' : 'cr-esxi-wiz-bad'} role="status" data-v2p-guest-login-result="">
                                                    {lg.ok ? t('v2pGuestLoginOk') : `${t('v2pGuestLoginFailed')}${lg.error ? `: ${lg.error}` : ''}`}
                                                </span>
                                            )}
                                        </div>
                                    </>
                                )}
                                <div className="cr-esxi-wiz-row">
                                    <CrButton icon={<Icons.Download />} onClick={w.downloadScript} data-v2p-guest-prep-script="">{t('v2pGuestPrepScript')}</CrButton>
                                    <span className="cr-vc-hint">{t('v2pGuestPrepScriptDesc')}</span>
                                </div>
                            </CrCwFold>
                        </div>
                    </div>
                </CrVcSection>
            );
        }

        // --- Review ----------------------------------------------------------------------------------

        // a line of the checklist: done, to do, wrong or still asked; go opens the step that fixes it
        const CR_EW_CHECK = { ok: [Icons.CheckCircle, 'cr-esxi-wiz-check-ok'], todo: [Icons.AlertTriangle, 'cr-esxi-wiz-check-todo'],
                              error: [Icons.XCircle, 'cr-esxi-wiz-check-error'], busy: [Icons.RotateCw, 'cr-esxi-wiz-check-busy'] };
        const CR_EW_METER = { success: 'cr-meter cr-tone-success', warning: 'cr-meter cr-tone-warning', error: 'cr-meter cr-tone-error' };
        function CrEwCheckLine({ k, state, children, go, goLabel, hook }) {
            const [Icon, tone] = CR_EW_CHECK[state] || CR_EW_CHECK.todo;
            return (
                <li className={`cr-esxi-wiz-check ${tone}`} data-v2p-check={k} data-v2p-check-state={state} {...(hook || {})}>
                    <Icon className={`w-4 h-4${state === 'busy' ? ' animate-spin' : ''}`} />
                    <div className="cr-esxi-wiz-check-text">
                        {children}
                        {go && <button type="button" className="cr-esxi-wiz-link" onClick={go} data-v2p-check-go={k}>{goLabel}</button>}
                    </div>
                </li>
            );
        }

        // the packages of the target node a migration with these options needs, as the review read them
        function crEwPkgState(t, np, p) {
            if (p.installed === true) return [t('v2pPkgInstalled'), ''];
            if (p.installed !== false) return [t('v2pPkgNotChecked'), 'cr-muted'];
            if (np.allow_install) return [t('v2pPkgWillInstall'), 'cr-esxi-wiz-warn'];
            return [t('v2pPkgMissing'), p.needed ? 'cr-esxi-wiz-bad' : 'cr-esxi-wiz-warn'];
        }

        function CrEwReview({ w }) {
            const { t, f, src } = w;
            const rv = w.review;
            const data = rv.state === 'ok' ? rv.data : null;
            const current = w.current;
            const cluster = w.clusterName(f.target_cluster);
            const where = { node: f.target_node || '-', cluster: cluster || '-' };
            const np = data && data.node_packages && Array.isArray(data.node_packages.items) && data.node_packages.items.length ? data.node_packages : null;
            const stepNo = (id) => w.steps.indexOf(id) + 1;
            const go = (id) => () => w.goTo(id);
            const toStep = (id) => crFill(t('crEsxiWizToStep'), { n: stepNo(id) });
            const warns = data && Array.isArray(data.warnings) ? data.warnings : [];
            const errs = data && !data.ok && Array.isArray(data.errors) ? data.errors : [];
            // a refusal that names a field: the steps it is about
            const errSteps = CR_EW_FIELD_STEP.filter(([s, re]) => w.steps.includes(s) && errs.some(e => re.test(String(e)))).map(([s]) => s);
            const pkgLine = () => {
                if (!np.checked) return [`${t('v2pPkgCouldNotCheck')}${np.error ? `: ${np.error}` : ''}`, 'todo'];
                const missing = np.items.filter(p => p.installed === false).map(p => p.package);
                if (!missing.length) return [crFill(t('crEsxiWizPkgAll'), { node: np.node || where.node }), 'ok'];
                if (np.allow_install) return [crFill(t('crEsxiWizPkgInstall'), { node: np.node || where.node, list: missing.join(', ') }), 'ok'];
                return [crFill(t('crEsxiWizPkgMissing'), { node: np.node || where.node, list: missing.join(', ') }), 'todo'];
            };
            const gib = (b) => (crEwGib(b) == null ? t('v2pReviewUnknown') : `${crEsxiNum(crEwGib(b))} GiB`);
            const verify = (data && data.verify) || v2pVerifyFor(f, w.plan);
            const verifyWord = verify === 'full' ? t('crEsxiWizVerifyFull') : verify === 'off' ? t('v2pVerifyOff') : t('crEsxiWizVerifySample');
            const wp = data && data.windows_prep && data.windows_prep.windows ? data.windows_prep : null;
            // a refusal plans nothing: what happens is then what was chosen, without the server's rows
            const planned = !!(data && data.dry_run);
            const what = [];
            if (data) {
                what.push(['target', t('crEsxiWizStepTarget'), <span className="cr-mono">{[cluster, f.target_node, f.target_storage].filter(Boolean).join(' / ')}</span>, 'target']);
                const vmid = planned && data.target_vmid !== undefined
                    ? (data.target_vmid || (data.vmid_range ? `${t('v2pTargetVmidAuto')} (${data.vmid_range[0]}-${data.vmid_range[1]})` : t('v2pTargetVmidAuto')))
                    : (crEwTrim(f.target_vmid) || t('v2pTargetVmidAuto'));
                what.push(['vmid', t('v2pTargetVmid'), <span className="cr-mono" data-v2p-review-vmid="">{vmid}</span>, 'target']);
                what.push(['mode', t('crEsxiFactMode'), `${crEsxiMode(t, f.transfer_mode)}, ${crFill(t('crEsxiWizVerifyIs'), { v: verifyWord })}`, 'transfer']);
                what.push(['switch', t('crEsxiFactSwitch'), [f.wait_for_confirmation ? t('crEsxiFactOnConfirm') : t('crEsxiFactAuto'),
                    f.start_after ? t('crEsxiFactStarts') : t('crEsxiFactStaysOff'), f.remove_source ? t('crEsxiFactRemoves') : ''].filter(Boolean).join(', '), 'transfer']);
                const nics = Array.isArray(data.nics) ? data.nics : [];
                if (planned) what.push(['network', t('crCwStepNetwork'), nics.length ? (
                    <span className="cr-esxi-wiz-lines">
                        {nics.map(n => (
                            <span key={n.index} className={n.skip ? 'cr-muted' : undefined} data-v2p-review-nic={n.index}>
                                <span className="cr-mono">{n.net}</span>{n.source_network ? ` (${n.source_network})` : ''}
                                {' → '}{n.skip ? t('v2pSkipped') : <span className="cr-mono">{`${n.bridge}${n.vlan ? `, VLAN ${n.vlan}` : ''}`}</span>}
                            </span>
                        ))}
                    </span>
                ) : crFill(t('crEsxiWizNicNone'), { bridge: crEwTrim(f.network_bridge) || 'vmbr0' }), 'target']);
                const disks = Array.isArray(data.disks) ? data.disks : [];
                if (disks.length) {
                    what.push(['disks', t('crCwStepDisks'), (
                        <span className="cr-esxi-wiz-lines">
                            {disks.map(d => (
                                <span key={d.index} className={d.skip ? 'cr-muted' : undefined} data-v2p-review-disk={d.index}>
                                    {d.label}, {gib(d.size_bytes)}{d.boot ? `, ${t('v2pBootDisk')}` : ''}{' → '}
                                    {d.skip ? t('v2pSkipped') : <span className="cr-mono">{d.storage}</span>}
                                </span>
                            ))}
                        </span>
                    ), 'target']);
                }
                const stores = Array.isArray(data.storages) ? data.storages : [];
                if (stores.length) {
                    what.push(['space', t('v2pReviewStorages'), (
                        <span className="cr-esxi-wiz-lines">
                            {stores.map(st => {
                                const need = Number(st.needed_bytes) || 0, avail = Number(st.avail_bytes);
                                const pct = Number.isFinite(avail) && avail > 0 ? Math.min(100, need / avail * 100) : null;
                                return (
                                    <span key={st.storage} className="cr-esxi-wiz-space" data-v2p-review-storage={st.storage}>
                                        <span className="cr-mono cr-esxi-wiz-space-name">{st.storage}</span>
                                        <span className={CR_EW_METER[st.ok === false ? 'error' : pct != null && pct > 85 ? 'warning' : 'success']}>
                                            <span className="cr-meter-track" aria-hidden="true"><span className="cr-meter-fill" style={{ width: `${pct || 0}%` }} /></span>
                                            <span className="cr-meter-val">{crFill(t('crEsxiWizNeededOf'), { need: gib(need), free: gib(st.avail_bytes) })}</span>
                                        </span>
                                    </span>
                                );
                            })}
                        </span>
                    ), 'target']);
                }
                what.push(['hardware', t('crEsxiWizStepHardware'), w.hwSum, 'hardware']);
                if (planned && wp && w.steps.includes('windows')) {
                    const ts = data.two_stage || {};
                    const gp = data.guest_prep;
                    // the guest agent privileges of the target's API user (#1445), as Modern's review says them
                    const ap = data.agent_privileges;
                    const apMissing = ap && ap.checked ? (ap.missing || []) : [];
                    const apNames = [...new Set(apMissing.map(m => (m.privs || []).find(p => p !== 'VM.Monitor') || (m.privs || [])[0]).filter(Boolean))];
                    const apPaths = [...new Set(apMissing.map(m => m.path || '/'))];
                    const apState = !ap ? null : !ap.checked ? 'unread' : apMissing.length ? 'missing' : 'ok';
                    const iso = wp.iso === 'present' ? t('v2pReviewIsoPresent')
                        : wp.iso === 'missing' ? ((data.node_packages || {}).allow_install ? t('v2pReviewIsoDownload') : t('v2pReviewIsoMissing')) : '';
                    what.push(['windows', t('crEsxiWizStepWindows'), (
                        <span className="cr-esxi-wiz-lines" data-v2p-review-winprep="">
                            <span>{t('v2pReviewWinPrep')}: {wp.guest_prep ? t('v2pReviewWinGuest') : wp.on ? t('v2pReviewWinAuto') : t('v2pReviewWinOff')}</span>
                            {wp.on && <span>{t('v2pReviewWinHw').replace('{scsihw}', wp.scsihw || '-').replace('{net}', wp.net_driver || '-')}</span>}
                            {wp.on && iso && <span data-v2p-review-iso="">virtio-win.iso: <span className={wp.iso === 'present' ? undefined : 'cr-esxi-wiz-warn'}>{iso}</span></span>}
                            <span data-v2p-review-twostage="">{t('v2pReviewTwoStage')}: {ts.on
                                ? `${t('v2pReviewTwoStageOn').replace('{first}', `${ts.first_bus || 'sata'}0`).replace('{final}', `${ts.final_bus || 'scsi'}0`)}${ts.temp_disk ? `, ${t('v2pReviewTwoStageTemp')}` : ''}`
                                : <span className="cr-esxi-wiz-warn">{t('v2pReviewWinOff')}{ts.why ? ` (${ts.why})` : ''}</span>}</span>
                            {apState && (
                                <span data-v2p-review-agent-privs={apState}>{t('v2pReviewAgentPrivs')}: {apState === 'ok'
                                    ? t('v2pReviewAgentPrivsOk')
                                    : <span className="cr-esxi-wiz-warn">{apState === 'unread'
                                        ? `${t('v2pReviewAgentPrivsUnread')}${ap.error ? ` (${ap.error})` : ''}`
                                        : t('v2pReviewAgentPrivsMissing').replace('{privs}', apNames.join(', ')).replace('{path}', apPaths.join(', '))}</span>}</span>
                            )}
                            {gp && gp.on && (
                                <span data-v2p-review-guestprep="">{t('v2pReviewGuestPrep')}: {gp.os || '-'}{' - '}
                                    <span className={gp.tools_running ? undefined : 'cr-esxi-wiz-warn'}>{gp.tools_running ? t('v2pReviewGuestToolsOn') : t('v2pReviewGuestToolsOff')}</span>
                                </span>
                            )}
                        </span>
                    ), 'windows']);
                }
                if (planned && np) {
                    what.push(['packages', t('crEsxiWizRowPackages'), (
                        <span className="cr-esxi-wiz-lines" data-v2p-packages="">
                            {np.items.map(p => {
                                const [word, cls] = crEwPkgState(t, np, p);
                                return (
                                    <span key={p.package} data-v2p-package={p.package}>
                                        <span className="cr-mono">{p.package}</span>
                                        <span className="cr-muted">{` (${V2P_PKG_FOR[p.feature] ? t(V2P_PKG_FOR[p.feature]) : p.feature}, ${p.needed ? t('v2pPkgNeeded') : t('v2pPkgOptional')}): `}</span>
                                        <span className={cls || undefined}>{word}</span>
                                    </span>
                                );
                            })}
                            {np.apt_command && <span>{t('v2pPkgManual')} <code className="cr-mono">{np.apt_command}</code></span>}
                        </span>
                    ), 'transfer']);
                }
            }
            return (
                <>
                    {rv.state === 'loading' && <CrNcState id="esxi-wiz-check" kind="loading">{t('v2pReviewChecking')}</CrNcState>}
                    {data && current && rv.at && (
                        <p className="cr-vc-hint" data-v2p-review-at="">{crFill(t('crEsxiWizCheckedAt'), { node: where.node, time: crFmtTime(rv.at) })}</p>
                    )}
                    {w.startErr && (
                        <div className="cr-callout cr-callout-error" role="alert" data-v2p-start-error="">
                            <Icons.AlertCircle className="w-4 h-4" />
                            <div><p className="cr-strong">{t('crEsxiWizStartFailed')}</p><p>{w.startErr}</p></div>
                        </div>
                    )}
                    <CrVcSection id="checklist" title={t('crEsxiWizChecklist')}>
                        <ul className="cr-esxi-wiz-checks" data-v2p-checklist="">
                            {rv.state === 'loading' && <CrEwCheckLine k="check" state="busy">{t('v2pReviewChecking')}</CrEwCheckLine>}
                            {data && !current && (
                                <CrEwCheckLine k="check" state="todo" go={w.runCheck} goLabel={t('v2pReviewCheckAgain')}>{t('v2pReviewStale')} </CrEwCheckLine>
                            )}
                            {data && current && data.ok && <CrEwCheckLine k="check" state="ok">{crFill(t('crEsxiWizFits'), where)}</CrEwCheckLine>}
                            {data && current && !data.ok && (
                                <CrEwCheckLine k="check" state="error">
                                    <span>{crFill(t('crEsxiWizNotFits'), where)}</span>
                                    <ul className="cr-esxi-wiz-errs" data-v2p-review-errors="">{errs.map((e, i) => <li key={i}>{e}</li>)}</ul>
                                    {errSteps.length > 0 && (
                                        <span className="cr-esxi-wiz-row">
                                            {errSteps.map(s => (
                                                <CrButton key={s} className="cr-btn-xs" onClick={go(s)} data-v2p-edit-in={s}>{crFill(t('crCwEditIn'), { step: t(CR_EW_STEP_WORD[s]) })}</CrButton>
                                            ))}
                                        </span>
                                    )}
                                </CrEwCheckLine>
                            )}
                            {data && current && np && (() => { const [text, state] = pkgLine(); return <CrEwCheckLine k="packages" state={state}>{text}</CrEwCheckLine>; })()}
                            {w.points.map(p => (
                                <CrEwCheckLine key={p.k} k={p.k} state="todo" hook={p.hook} go={p.step ? go(p.step) : null} goLabel={p.step ? toStep(p.step) : ''}>
                                    {p.text}{' '}
                                </CrEwCheckLine>
                            ))}
                        </ul>
                    </CrVcSection>
                    {current && warns.length > 0 && (
                        <div className="cr-callout cr-callout-warning" role="status" data-v2p-review-warnings="">
                            <Icons.AlertTriangle className="w-4 h-4" />
                            <div>
                                <p className="cr-strong">{warns.length === 1 ? t('crEsxiWizWarnOne') : crFill(t('crEsxiWizWarnN'), { n: warns.length })}</p>
                                {warns.map((x, i) => <p key={i}>{x}</p>)}
                            </div>
                        </div>
                    )}
                    {what.length > 0 && (
                        <CrVcSection id="what" title={t('crEsxiWizWhat')}>
                            <dl className={`cr-esxi-wiz-what${current ? '' : ' cr-esxi-wiz-stale'}`} data-v2p-what="">
                                {what.map(([k, label, value, step]) => (
                                    <div key={k} className="cr-esxi-wiz-what-row" data-v2p-what-row={k}>
                                        <dt>{label}</dt>
                                        <dd>{value}</dd>
                                        <dd className="cr-esxi-wiz-what-edit">
                                            <button type="button" className="cr-esxi-wiz-link" onClick={go(step)}
                                                aria-label={`${t('crEsxiWizChange')}: ${label}`} data-v2p-what-edit={k}>{t('crEsxiWizChange')}</button>
                                        </dd>
                                    </div>
                                ))}
                            </dl>
                        </CrVcSection>
                    )}
                    {/* NS Apr 2026 - the note of the support; only the start waits for it, as before */}
                    <div className="cr-esxi-wiz-support" data-v2p-support="">
                        <span>
                            {t('v2pSupportNote')}{' '}
                            <a href="https://opencollective.com/pegaprox" target="_blank" rel="noopener noreferrer" className="cr-esxi-wiz-link">{t('crEsxiWizOpenCollective')}</a>
                        </span>
                        <label className="cr-esxi-wiz-ack">
                            <input type="checkbox" checked={!!f.oc_acknowledge} onChange={(e) => w.set('oc_acknowledge', e.target.checked)} data-v2p-support-ack="" />
                            {t('crEsxiWizSupportRead')}
                        </label>
                    </div>
                </>
            );
        }

        const CR_EW_VIEW = { target: CrEwTarget, transfer: CrEwTransfer, hardware: CrEwHardware, windows: CrEwWindows, review: CrEwReview };

        // --- the wizard ------------------------------------------------------------------------------

        function CrEsxiMigrate({ esxi, vmId }) {
            const { t } = useTranslation();
            const { haReadOnly } = useAuth();
            const x = esxi;
            const srv = x.server;
            const sid = srv.id;
            const listed = (x.vms || []).find(v => crEsxiId(v) === vmId) || {};
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);

            const [planRead, setPlanRead] = useState({ state: 'loading' });
            const [f, setF] = useState(v2pFormStart);
            const [nics, setNics] = useState([]);
            const [disks, setDisks] = useState([]);
            const touched = useRef(false);
            const readPlan = () => {
                setPlanRead({ state: 'loading' });
                v2pReadPlan(x.authFetch, sid, vmId).then(r => {
                    if (!alive.current) return;
                    if (!r.ok) {
                        setPlanRead({ state: 'error', error: r.error || (r.status ? `HTTP ${r.status}` : t('connectionFailed')) });
                        return;
                    }
                    const plan = r.data || {};
                    const rows = v2pPlanRows(plan);
                    setNics(rows.nics);
                    setDisks(rows.disks);
                    // a single cluster, and its single node, are the target already; the storage is a choice
                    const targets = Array.isArray(plan.targets) ? plan.targets : [];
                    const one = targets.length === 1 ? targets[0] : null;
                    const node = one && (one.nodes || []).length === 1 ? one.nodes[0] : '';
                    setF(p => (p.target_cluster || !one ? p : { ...p, target_cluster: one.cluster_id, target_node: node }));
                    setPlanRead({ state: 'ok', plan });
                });
            };
            useEffect(readPlan, []);
            const plan = planRead.state === 'ok' ? planRead.plan : null;
            const src = (plan && plan.source) || {};
            const name = src.name || listed.name || vmId;

            // the node's bridges and storages once a target is picked, and what the server says of the guest
            // what was read belongs to its node (at): another node's bridges never stand in for the one picked
            const [inv, setInv] = useState(null);
            const [winSrv, setWinSrv] = useState(null);
            const invAt = `${f.target_cluster}/${f.target_node}`;
            useEffect(() => {
                if (!plan || !f.target_cluster || !f.target_node || !f.target_storage) { setInv(null); return undefined; }
                let gone = false;
                const at = invAt;
                setInv(p => (p && p.state === 'ok' && p.at === at ? p : { state: 'loading', at }));
                v2pReadInventory(x.authFetch, sid, vmId, f).then(data => {
                    if (gone) return;
                    setInv(data && data.available ? { state: 'ok', available: data.available, at } : { state: 'error', at });
                    if (data && data.windows_prep) setWinSrv(data.windows_prep);
                });
                return () => { gone = true; };
            }, [!!plan, f.target_cluster, f.target_node, f.target_storage]);
            const invNow = inv && inv.at === invAt ? inv : null;

            const win = !!plan && v2pIsWindows(f, src, winSrv);
            const steps = ['target', 'transfer', 'hardware', ...(win ? ['windows'] : []), 'review'];
            const [atId, setAtId] = useState('target');
            const [seen, setSeen] = useState(['target']);
            const stepId = steps.includes(atId) ? atId : 'hardware';
            const at = steps.indexOf(stepId);
            const reached = Math.max(0, ...seen.map(s => steps.indexOf(s)));
            const [shown, setShown] = useState({});
            const [adv, setAdv] = useState(() => crRead(CR_EW_ADV_KEY) === '1');
            const [folds, setFolds] = useState({});
            const [prepOpen, setPrepOpen] = useState(false);
            const [modeNote, setModeNote] = useState(false);
            const headRef = useRef(null);
            const rootRef = useRef(null);
            const [focusReq, setFocusReq] = useState(0);

            const set = (key, value) => { touched.current = true; setF(p => ({ ...p, [key]: value })); };
            const setMany = (patch) => { touched.current = true; setF(p => ({ ...p, ...patch })); };
            const setNic = (i, patch) => { touched.current = true; setNics(rows => rows.map((r, j) => (j === i ? { ...r, ...patch } : r))); };
            const setDisk = (i, patch) => { touched.current = true; setDisks(rows => rows.map((r, j) => (j === i ? { ...r, ...patch } : r))); };
            // Live Mirror has no full verify: a full picked before goes back to the mode's default
            const setMode = (v) => { setModeNote(false); setMany({ transfer_mode: v, ...(v === 'sshfs_boot' && f.verify === 'full' ? { verify: '' } : {}) }); };

            // the login check of the preparation in the guest: an answer about a login or a guest that
            // changed meanwhile shows nothing
            const [login, setLogin] = useState(null);
            const loginSeq = useRef(0);
            const dropLogin = () => { loginSeq.current++; setLogin(null); };
            const setGuestPrep = (on) => {
                dropLogin();
                const patch = v2pGuestPrepPatch(f, on);
                setModeNote(!!patch.transfer_mode);
                setMany(patch);
            };
            const checkLogin = async () => {
                const my = ++loginSeq.current;
                setLogin({ busy: true });
                try {
                    const resp = await x.authFetch(v2pGuestUrl(sid, vmId, 'guest-login'), {
                        method: 'POST', headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ guest_user: f.guest_user, guest_password: f.guest_password }),
                    });
                    const data = resp ? await resp.json().catch(() => ({})) : {};
                    if (!alive.current || my !== loginSeq.current) return;
                    setLogin(resp && resp.ok ? data : { ok: false, error: (data && data.error) || '' });
                } catch (e) {
                    if (alive.current && my === loginSeq.current) setLogin({ ok: false, error: e.message });
                }
            };
            const [scriptErr, setScriptErr] = useState(false);
            const downloadScript = async () => { setScriptErr(false); if (!(await v2pDownloadPrepScript(x.authFetch)) && alive.current) setScriptErr(true); };

            // an OS type that is no Windows (Hardware) takes the Windows step away: what was chosen there stays
            // in the form for the way back, the request and the start go without it
            const fSent = win ? f : { ...f, ...v2pGuestPrepPatch(f, false), virtio_iso_path: '' };
            // the review: a dry run of the request; what it answers for a request that changed meanwhile lands nowhere
            const key = plan ? JSON.stringify(v2pMigrateBody(fSent, plan, nics, disks, true)) : '';
            const [review, setReview] = useState({ state: 'idle' });
            const checkTok = useRef(0);
            const runCheck = () => {
                if (!plan) return;
                const my = ++checkTok.current;
                const sent = key;
                const at = invAt;
                setReview({ state: 'loading', key: sent });
                v2pCheck(x.authFetch, sid, vmId, sent, t).then(data => {
                    if (!alive.current || checkTok.current !== my) return;
                    setReview({ state: 'ok', key: sent, data, at: new Date() });
                    // the node of the review, unless another one was picked meanwhile
                    if (data.available) setInv(p => (p && p.at === at ? { state: 'ok', available: data.available, at } : p));
                    if (data.windows_prep) setWinSrv(data.windows_prep);
                });
            };
            const current = review.state === 'ok' && review.key === key;
            const onReview = stepId === 'review';
            useEffect(() => {
                if (onReview && !current && !(review.state === 'loading' && review.key === key)) runCheck();
            }, [onReview]);

            // what the start still waits for, besides the review
            const points = [];
            if (plan && !f.target_storage) points.push({ k: 'target', step: 'target', text: t('crEsxiWizNoTarget'), short: t('crEsxiWizOpenTarget') });
            if (plan && !f.esxi_password) points.push({ k: 'password', step: 'transfer', text: t('crEsxiWizNoPassword'), short: t('crEsxiWizOpenPassword') });
            if (plan && v2pLoginMissing(fSent)) {
                points.push({ k: 'login', step: steps.includes('windows') ? 'windows' : null, text: t('crEsxiWizNoLogin'), short: t('crEsxiWizOpenLogin'),
                              hook: { 'data-v2p-guest-prep-needs-login': '' } });
            }
            if (plan && !f.oc_acknowledge) points.push({ k: 'ack', text: t('crEsxiWizNoAck'), short: t('crEsxiWizOpenAck') });

            const ctx = { nics, disks };
            const errs = {};
            steps.forEach(s => { errs[s] = crEwCheck(s, f, ctx); });
            const errMap = {};
            steps.forEach(s => {
                if (!shown[s]) return;
                errs[s].forEach(e => { if (!errMap[e.field]) errMap[e.field] = crFill(t(e.msg), e.args || {}); });
            });

            // a step change: the body back to the top, the step's heading takes the focus
            useEffect(() => {
                const box = rootRef.current && rootRef.current.closest('.cr-sb-dbody');
                if (box) box.scrollTop = 0;
                if (headRef.current) headRef.current.focus({ preventScroll: true });
            }, [stepId]);
            // after a refused Next: the first marked control takes the focus
            useEffect(() => {
                if (!focusReq || !rootRef.current) return;
                const el = rootRef.current.querySelector('[aria-invalid="true"]');
                if (el) { el.focus({ preventScroll: true }); el.scrollIntoView({ block: 'center' }); }
            }, [focusReq]);

            const [busy, setBusy] = useState(false);
            const [startErr, setStartErr] = useState('');
            const open = (id) => {
                setAtId(id);
                setSeen(s => (s.includes(id) ? s : [...s, id]));
            };
            // Review checks every step first: the first one with a marked field opens instead
            const goTo = (id) => {
                if (busy || id === stepId) return;
                if (id === 'review') {
                    const bad = steps.find(s => s !== 'review' && errs[s].length > 0);
                    if (bad) { setShown(sh => ({ ...sh, [bad]: true })); open(bad); setFocusReq(n => n + 1); return; }
                }
                open(id);
            };
            const next = () => {
                setShown(sh => ({ ...sh, [stepId]: true }));
                if (errs[stepId].length) { setFocusReq(n => n + 1); return; }
                goTo(steps[at + 1]);
            };
            const back = () => { if (at > 0) open(steps[at - 1]); };

            const may = !haReadOnly && x.may.migrate;
            const canStart = may && !!plan && current && review.data.ok && !points.length && !busy;
            const start = async () => {
                if (!canStart) return;
                setBusy(true);
                setStartErr('');
                const r = await v2pStart(x.authFetch, sid, vmId, v2pMigrateBody(fSent, plan, nics, disks, false));
                if (!alive.current) return;
                setBusy(false);
                if (r.ok) { x.started(r.data && r.data.migration_id, name); return; }
                setStartErr(r.error || (r.status ? `HTTP ${r.status}` : t('connectionFailed')));
                if (headRef.current) headRef.current.focus({ preventScroll: true });
            };

            // Escape and Cancel ask before choices or a typed password go
            const [leave, setLeave] = useState(false);
            const cancel = () => {
                if (busy) return;
                if (touched.current) setLeave(true);
                else x.closeMigrate();
            };

            const toggleAdv = (on) => { setAdv(on); setFolds({}); crWrite(CR_EW_ADV_KEY, on ? '1' : null); };
            const fold = (id) => {
                const isOpen = folds[id] === undefined ? adv : folds[id];
                return { open: isOpen, onToggle: () => setFolds(m => ({ ...m, [id]: !isOpen })), onOpen: () => setFolds(m => ({ ...m, [id]: true })) };
            };

            // the hardware of the review in Proxmox VE's words, the automatic values as they will be
            const hw = src.hardware || {};
            const virtioHw = crEwVirtioHw(f, win);
            const scsi = f.scsihw === 'auto' ? (virtioHw ? 'virtio-scsi-single' : hw.scsi_controller_pve) : f.scsihw;
            const nicModel = f.net_driver === 'auto' ? (virtioHw ? 'virtio' : hw.nic_type_pve) : f.net_driver;
            const bios = f.bios === 'auto' ? (hw.firmware === 'efi' ? 'ovmf' : hw.firmware ? 'seabios' : '') : f.bios;
            const memMib = Number(f.memory) || (src.memory && src.memory.size_MiB) || src.memory_mb || 0;
            const hwSum = [
                bios ? `${bios === 'ovmf' ? 'OVMF (UEFI)' : 'SeaBIOS'}${(f.secure_boot ?? hw.secure_boot) && bios === 'ovmf' ? ` ${t('crEsxiWizWithSecureBoot')}` : ''}` : '',
                scsi ? (CR_CW_SCSI_NAME[scsi] || scsi) : '',
                nicModel ? `${t('crEsxiWizNicModel')} ${crEwNicShort(nicModel)}` : '',
                `${t('crEsxiWizCpuType')} ${f.cpu_type}`,
                memMib ? crEsxiMem(memMib) : '',
            ].filter(Boolean).join(', ');

            const stepErrs = shown[stepId] ? errs[stepId] : [];
            let why = '';
            if (stepErrs.length) why = crFill(t('crCwWhyFields'), { n: stepErrs.length });
            else if (onReview && review.state === 'loading') why = t('v2pReviewChecking');
            else if (onReview) {
                const open1 = [...(current && !review.data.ok ? [{ text: t('crEsxiReviewNotOk') }] : []), ...(!current && review.state === 'ok' ? [{ text: t('v2pReviewStale') }] : []), ...points];
                why = open1.length === 1 ? open1[0].text : open1.length ? crFill(t('crEsxiWizOpenN'), { n: open1.length }) : '';
            } else {
                const later = points.filter(p => p.k !== 'ack' && p.k !== 'target');
                if (later.length) why = crFill(t('crEsxiWizStillOpen'), { list: later.map(p => p.short).join(', ') });
            }
            if (onReview && !may && !why) why = t('crUpdWhyStandby');

            const sub = [crFill(t('crEsxiWizFrom'), { host: srv.name || srv.host }), src.guest_OS || src.guest_os || listed.guest_OS || listed.guest_os,
                (src.disks || []).length ? crFill(t((src.disks || []).length === 1 ? 'crEsxiWizDiskOne' : 'crEsxiWizDisksSum'),
                    { n: src.disks.length, gib: crEsxiNum(src.total_disk_gb != null ? src.total_disk_gb : src.disks.reduce((n, d) => n + (Number(d.capacity_gb) || 0), 0)) }) : '']
                .filter(Boolean).join(' · ');

            const w = {
                t, f, plan, src, steps, inv: invNow, winSrv, nics, disks, review, current, points, hwSum, startErr, modeNote, login, prepOpen,
                mayManage: !!x.may.manage, clusterName: x.clusterName || ((c) => c),
                set, setMany, setNic, setDisk, setMode, setGuestPrep, dropLogin, checkLogin, setPrepOpen, runCheck, goTo,
                downloadScript, fold,
                id: crEwId,
                err: (field) => errMap[field] || '',
                ctl: (field, base) => ({ 'data-cr-cw-field': field, className: `${base}${errMap[field] ? ' cr-vc-invalid' : ''}`,
                                         'aria-invalid': errMap[field] ? 'true' : undefined,
                                         'aria-describedby': errMap[field] ? `${crEwId(field)}-err` : undefined }),
            };
            const View = CR_EW_VIEW[stepId];
            const footer = (
                <>
                    <span className="cr-cw-why" title={why} {...(onReview && why ? { 'data-v2p-start-why': '' } : {})} data-cr-cw-why="">{why}</span>
                    <CrButton onClick={cancel} disabled={busy} data-v2p-cancel="">{t('cancel')}</CrButton>
                    {at > 0 && <CrButton icon={<Icons.ArrowLeft />} onClick={back} disabled={busy} data-v2p-back="">{t('back')}</CrButton>}
                    {onReview ? (
                        <CrButton variant="primary" icon={<Icons.PlayCircle />} onClick={start} disabled={!canStart}
                            title={!canStart && why ? why : undefined} data-v2p-start="">
                            {busy ? t('starting') : t('crEsxiWizStart')}
                        </CrButton>
                    ) : (
                        <CrButton variant="primary" onClick={next} disabled={!plan} data-v2p-next="">{t('next')}</CrButton>
                    )}
                </>
            );
            return (
                <>
                    <CrUpdDialog id="esxi-migrate" title={crFill(t('crEsxiWizTitle'), { name })} sub={sub || undefined} busy={busy} onCancel={cancel}
                        footer={footer} wide sticky>
                        <div className="cr-cw cr-esxi-wiz" ref={rootRef} data-v2p-wizard={vmId}>
                            {plan && <div className="cr-cw-stepbar">
                                <CrSteps id="esxi-migrate" steps={steps.map(s => ({ id: s, label: t(CR_EW_STEP_WORD[s]) }))} at={at} reached={reached}
                                    onPick={busy || !plan ? null : (n) => goTo(steps[n])} label={t('crCwSteps')} />
                                <span className="cr-cw-adv">
                                    {onReview ? (
                                        <CrButton variant="ghost" icon={<Icons.RotateCw className={review.state === 'loading' ? 'animate-spin' : undefined} />}
                                            onClick={runCheck} disabled={busy} data-v2p-check-again="">{t('v2pReviewCheckAgain')}</CrButton>
                                    ) : stepId === 'hardware' ? (
                                        <CrCwToggle field="advanced" checked={adv} label={t('crCwAdvanced')} tip={t('crCwTipAdvanced')} onChange={toggleAdv} />
                                    ) : null}
                                </span>
                            </div>}
                            <div className="cr-cw-step" data-v2p-wiz-step={stepId}>
                                <h3 tabIndex={-1} className="cr-sr-only" ref={headRef}>{t(CR_EW_STEP_WORD[stepId])}</h3>
                                {planRead.state === 'loading' && <CrNcState id="esxi-wiz-plan" kind="loading" data-v2p-plan="loading">{t('crEsxiWizReadingPlan')}</CrNcState>}
                                {planRead.state === 'error' && (
                                    <CrNcState id="esxi-wiz-plan" kind="error" onRetry={readPlan} data-v2p-plan="error">
                                        {crFill(t('crEsxiWizPlanFailed'), { why: planRead.error })}
                                    </CrNcState>
                                )}
                                {scriptErr && <CrUpdNote tone="error" id="esxi-wiz-script">{t('v2pGuestPrepScriptFailed')}</CrUpdNote>}
                                {plan && <View w={w} />}
                            </div>
                        </div>
                    </CrUpdDialog>
                    {leave && (
                        <CrNcConfirm id="esxi-wiz-leave" title={t('crEsxiWizLeaveTitle')} goLabel={t('crEsxiWizLeaveGo')}
                            onCancel={() => setLeave(false)} onConfirm={() => { setLeave(false); x.closeMigrate(); }}>
                            <p>{t('crEsxiWizLeaveText')}</p>
                        </CrNcConfirm>
                    )}
                </>
            );
        }
