        // ═══════════════════════════════════════════════════════════
        // Corporate Redesigned: several ESXi guests to Proxmox VE in one run - LW Dec 2026
        // The bulk migration of the ESXi page, in the frame of the migration wizard (cr_esxi_migrate.js):
        // Target and transfer (what every guest shares), Windows (only when a Windows guest is among them),
        // Guests (a guest's own VMID, adapters, disks and Windows login) and Review. Hardware and the
        // advanced options are taken as detected; a guest that needs its own goes on its own. Review is a
        // dry run of exactly what Start sends; the ESXi password and the Windows logins live in this dialog
        // and only ever go with the start. A run that started is its group row on the Migrations tab.
        // ═══════════════════════════════════════════════════════════

        const CR_EB_STEP_WORD = { target: 'crEsxiBulkStepTarget', windows: 'crEsxiWizStepWindows', guests: 'esxiBulkStepGuests',
                                  review: 'crEsxiWizStepReview' };
        // what every guest of the run shares, as the route takes it; anything else it refuses
        const CR_EB_SHARED = ['target_cluster', 'target_node', 'target_storage', 'network_bridge', 'net_vlan_tag', 'transfer_mode', 'verify',
                              'start_after', 'remove_source', 'wait_for_confirmation', 'preserve_mac', 'esxi_user', 'allow_package_install'];
        const CR_EB_WIN = ['install_virtio_drivers', 'two_stage_boot', 'guest_prep', 'virtio_iso_path'];
        // where a refusal of the server points, by the field it names
        const CR_EB_FIELD_STEP = [
            ['target', /\b(target_cluster|target_node|target_storage|network_bridge|net_vlan_tag|esxi_user|transfer_mode|verify|width|remove_source|allow_package_install|wait_for_confirmation)\b/],
            ['windows', /\b(two_stage_boot|install_virtio_drivers|virtio_iso_path|guest_prep|guest_user)\b/],
            ['guests', /\b(nic_map|disk_map|target_vmid)\b/],
        ];
        const crEbWin = (os) => /windows|^win/i.test(String(os || ''));

        function crEbFormStart() {
            return {
                target_cluster: '', target_node: '', target_storage: '', network_bridge: 'vmbr0', net_vlan_tag: '',
                transfer_mode: 'vmkfstools_clone', verify: 'sample', start_after: true, remove_source: false,
                wait_for_confirmation: false, preserve_mac: true, esxi_user: 'root', width: 2, allow_package_install: true,
                // the Windows guests of the run: null = the server's preset, false = off
                install_virtio_drivers: null, two_stage_boot: null, guest_prep: false, virtio_iso_path: '',
                // one ESXi password and one Windows login for the run, gone with the dialog
                esxi_password: '', guest_user: '', guest_password: '',
            };
        }

        // a guest's own adapters and disks go along only where something differs from the run
        function crEbMaps(row) {
            const out = {};
            if (row && row.nics.some(n => n.bridge || crEwTrim(n.vlan) !== '' || n.skip)) {
                out.nic_map = row.nics.map(n => {
                    const r = { index: n.index, skip: !!n.skip };
                    // a skipped adapter goes without what was typed for it before (the server checks its VLAN)
                    if (r.skip) return r;
                    if (n.bridge) r.bridge = n.bridge;
                    if (crEwTrim(n.vlan) !== '') r.vlan = crEwTrim(n.vlan);
                    return r;
                });
            }
            if (row && row.disks.some(d => d.storage || d.skip)) {
                out.disk_map = row.disks.map(d => {
                    const r = { index: d.index, skip: d.index === 0 ? false : !!d.skip };
                    if (d.storage) r.storage = d.storage;
                    return r;
                });
            }
            return out;
        }
        const crEbVmid = (v) => { const s = crEwTrim(v); return s === '' ? {} : { target_vmid: /^[0-9]+$/.test(s) ? Number(s) : s }; };
        const crEbLogin = (o) => (o && o.user && o.password ? { guest_user: o.user, guest_password: o.password } : null);

        // The request of the run. The check (dryRun) carries no password and no Windows login, the start
        // the ESXi password, the run's login and a guest's own one. The Windows choices go along only while
        // a Windows guest is in the run, the preset of a flag is no key at all
        function crEbBody(f, guests, rows, vmids, logins, opt, dryRun) {
            const body = {};
            CR_EB_SHARED.forEach(k => { body[k] = f[k]; });
            if (opt.win) CR_EB_WIN.forEach(k => { body[k] = f[k]; });
            body.width = Number(f.width) || 1;
            // deleting the source takes the manage permission on each guest
            if (!opt.manage) body.remove_source = false;
            body.vms = guests.map(g => {
                const m = { ...crEbMaps(rows[g.id]), ...crEbVmid(vmids[g.id]) };
                if (!dryRun && opt.win && f.guest_prep) Object.assign(m, crEbLogin(logins[g.id]) || {});
                return Object.keys(m).length ? { vm_id: g.id, ...m } : g.id;
            });
            if (crEwTrim(body.net_vlan_tag) === '') delete body.net_vlan_tag;
            else body.net_vlan_tag = crEwTrim(body.net_vlan_tag);
            if (crEwTrim(body.esxi_user)) body.esxi_user = crEwTrim(body.esxi_user);
            else delete body.esxi_user;
            if (body.install_virtio_drivers === null) delete body.install_virtio_drivers;
            if (body.two_stage_boot === null) delete body.two_stage_boot;
            if (!body.guest_prep) delete body.guest_prep;
            // the ISO only while its field shows (a preparation mounts it)
            if (crEwTrim(body.virtio_iso_path) && v2pIsoOn(f)) body.virtio_iso_path = crEwTrim(body.virtio_iso_path);
            else delete body.virtio_iso_path;
            if (dryRun) {
                body.dry_run = true;
                return body;
            }
            body.esxi_password = f.esxi_password;
            if (opt.win && f.guest_prep && f.guest_user && f.guest_password) {
                body.guest_user = f.guest_user;
                body.guest_password = f.guest_password;
            }
            return body;
        }

        // the route of the run: the check (a dry run) and the start, with the server's words when it refuses
        const crEbUrl = (sid) => `${API_URL}/vmware/${encodeURIComponent(sid)}/bulk-migrate`;
        async function crEbPost(authFetch, sid, text) {
            try {
                const resp = await authFetch(crEbUrl(sid), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: text });
                const data = (resp ? await resp.json().catch(() => ({})) : null) || {};
                return { status: resp ? resp.status : 0, ok: !!(resp && resp.ok), data };
            } catch (e) {
                return { status: 0, ok: false, data: {}, why: e.message };
            }
        }
        // a check that was refused, or did not come back, is one that does not fit, with the reason
        async function crEbCheck(authFetch, sid, key, t) {
            const r = await crEbPost(authFetch, sid, key);
            if (r.ok) return { ...r.data, items: Array.isArray(r.data.items) ? r.data.items : [] };
            const why = r.data.error || r.why || (r.status ? `HTTP ${r.status}` : t('connectionFailed'));
            return { ok: false, refused: true, errors: [why], warnings: [], items: Array.isArray(r.data.items) ? r.data.items : [], storages: [] };
        }

        // --- Target and transfer ---------------------------------------------------------------------

        function CrEbTarget({ w }) {
            const { t, f } = w;
            const targets = w.targets;
            const tg = targets.find(x => x.cluster_id === f.target_cluster) || null;
            const stores = (tg && tg.storages && tg.storages[f.target_node]) || [];
            const free = (name) => { const s = (w.stores || []).find(x => x.storage === name); return s ? crEwGib(s.avail_bytes) : null; };
            const storeLabel = (name) => (free(name) != null ? `${name} (${crFill(t('crCwFree'), { n: crEsxiNum(free(name)) })})` : name);
            const bridges = w.bridges;
            const bridgeName = (b) => (b.kind === 'bridge' ? b.name : `${b.name} (${b.kind})`);
            const mirror = f.transfer_mode === 'sshfs_boot';
            const tile = CR_EW_MODES.find(m => m[0] === f.transfer_mode) || CR_EW_MODES[0];
            return (
                <>
                    <CrVcSection id="target" title={t('crEsxiWizSecTarget')}>
                        {!targets.length && <CrNcState id="esxi-bulk-targets" kind="warning" data-esxi-bulk-no-targets="">{t('crEsxiWizNoTargets')}</CrNcState>}
                        <div className="cr-vc-grid">
                            <CrCwF w={w} field="target_cluster" label={t('cluster')}>
                                <CrEwSelect w={w} field="target_cluster" value={f.target_cluster} hook={{ 'data-esxi-bulk-target-cluster': '' }}
                                    onPick={(v) => w.setMany({ target_cluster: v, target_node: '', target_storage: '' })}>
                                    {!tg && <option value="">{t('crCwPick')}</option>}
                                    {targets.map(x => <option key={x.cluster_id} value={x.cluster_id}>{x.cluster_name || x.cluster_id}</option>)}
                                </CrEwSelect>
                            </CrCwF>
                            <CrCwF w={w} field="target_node" label={t('node')}>
                                <CrEwSelect w={w} field="target_node" value={f.target_node} disabled={!tg} hook={{ 'data-esxi-bulk-target-node': '' }}
                                    onPick={(v) => w.setMany({ target_node: v, target_storage: '' })}>
                                    {!f.target_node && <option value="">{t('crCwPick')}</option>}
                                    {((tg && tg.nodes) || []).map(n => <option key={n} value={n}>{n}</option>)}
                                </CrEwSelect>
                            </CrCwF>
                            <CrCwF w={w} field="target_storage" label={t('crCwStorage')}
                                hint={f.target_node && !stores.length ? crFill(t('crCwNoDiskStorage'), { node: f.target_node }) : undefined}>
                                <CrEwSelect w={w} field="target_storage" value={f.target_storage} disabled={!f.target_node} hook={{ 'data-esxi-bulk-target-storage': '' }}
                                    onPick={(v) => w.set('target_storage', v)}>
                                    {!f.target_storage && <option value="">{t('crCwPick')}</option>}
                                    {stores.map(s => <option key={s} value={s}>{storeLabel(s)}</option>)}
                                </CrEwSelect>
                            </CrCwF>
                            <CrCwF w={w} field="width" label={t('esxiBulkWidth')} group tip={t('esxiBulkWidthHint')}>
                                <span data-esxi-bulk-width={f.width}>
                                    <CrCwSeg field="width" value={String(f.width)} label={t('esxiBulkWidth')} onPick={(v) => w.set('width', Number(v))}
                                        options={[1, 2, 3, 4, 5].map(n => ({ v: String(n), label: String(n) }))} />
                                </span>
                            </CrCwF>
                        </div>
                        {mirror && Number(f.width) > 2 && (
                            <CrUpdNote tone="warning" id="esxi-bulk-mirror-wide"><span data-esxi-bulk-mirror-wide="">{t('crEsxiBulkMirrorWide')}</span></CrUpdNote>
                        )}
                    </CrVcSection>
                    <CrVcSection id="network" title={t('crCwStepNetwork')}>
                        <div className="cr-vc-grid">
                            <CrCwF w={w} field="network_bridge" label={t('crEsxiWizBridge')}
                                hint={w.inv && w.inv.state === 'error' ? crFill(t('crEsxiWizBridgeTyped'), { node: f.target_node }) : undefined}>
                                {bridges ? (
                                    <CrEwSelect w={w} field="network_bridge" value={f.network_bridge} hook={{ 'data-esxi-bulk-bridge': '' }} onPick={(v) => w.set('network_bridge', v)}>
                                        {!bridges.some(b => b.name === f.network_bridge) && <option value={f.network_bridge}>{f.network_bridge || t('crCwPick')}</option>}
                                        {bridges.map(b => <option key={b.name} value={b.name}>{bridgeName(b)}</option>)}
                                    </CrEwSelect>
                                ) : (
                                    <input id={w.id('network_bridge')} {...w.ctl('network_bridge', 'cr-input cr-vc-input cr-mono')} value={f.network_bridge}
                                        spellCheck={false} autoComplete="off" data-esxi-bulk-bridge="" onChange={(e) => w.set('network_bridge', e.target.value.trim())} />
                                )}
                            </CrCwF>
                            <CrCwF w={w} field="net_vlan_tag" label={t('crEsxiWizVlan')}>
                                <input id={w.id('net_vlan_tag')} {...w.ctl('net_vlan_tag', 'cr-input cr-vc-input cr-mono')} inputMode="numeric" value={f.net_vlan_tag}
                                    placeholder={t('crCwNone')} autoComplete="off" data-esxi-bulk-vlan="" onChange={(e) => w.set('net_vlan_tag', e.target.value.trim())} />
                            </CrCwF>
                        </div>
                        <p className="cr-vc-hint">{t('crEsxiBulkNetHint')}</p>
                    </CrVcSection>
                    <CrVcSection id="mode" title={t('crEsxiFactMode')}
                        aside={<CrCwTip label={crFill(t('crEsxiWizModeTip'), { mode: crEsxiMode(t, f.transfer_mode) })} text={t(`crEsxiWizMode${tile[1]}Tip`)} />}>
                        <CrCwChoice field="transfer_mode" value={f.transfer_mode} label={t('crEsxiFactMode')}
                            options={CR_EW_MODES.map(([v, k]) => ({ v, label: crEsxiMode(t, v), desc: t(`crEsxiWizMode${k}Desc`) }))}
                            onPick={w.setMode} />
                        {w.modeNote && <CrUpdNote id="esxi-bulk-mode-auto">{t('crEsxiWizModeAutoPicked')}</CrUpdNote>}
                        <CrUpdNote id="esxi-bulk-hw"><span data-esxi-bulk-hw-note="">{t('crEsxiBulkHwNote')}</span></CrUpdNote>
                    </CrVcSection>
                    <CrVcSection id="ssh" title={t('crEsxiWizSecSsh')}>
                        <div className="cr-vc-grid">
                            <CrCwF w={w} field="esxi_user" label={t('crEsxiWizUser')}>
                                <input id={w.id('esxi_user')} {...w.ctl('esxi_user', 'cr-input cr-vc-input')} value={f.esxi_user} placeholder="root"
                                    spellCheck={false} autoComplete="off" data-esxi-bulk-user="" onChange={(e) => w.set('esxi_user', e.target.value)} />
                            </CrCwF>
                            <CrCwF w={w} field="esxi_password" label={t('password')} hint={t('crEsxiBulkPasswordHint')} tip={t('esxiBulkPasswordHint')}>
                                <input id={w.id('esxi_password')} {...w.ctl('esxi_password', 'cr-input cr-vc-input')} type="password" autoComplete="new-password"
                                    value={f.esxi_password} placeholder={t('crEsxiWizPasswordPh')} data-esxi-bulk-password=""
                                    onChange={(e) => w.set('esxi_password', e.target.value)} />
                            </CrCwF>
                            <CrCwF w={w} field="verify" label={t('v2pVerify')} group tip={t('v2pVerifyFullDesc')}
                                hint={mirror ? t('crEsxiWizVerifyNoFull') : t('crEsxiWizVerifyHint')}>
                                <CrCwSeg field="verify" value={f.verify} label={t('v2pVerify')} onPick={(v) => w.set('verify', v)} options={[
                                    { v: 'full', label: t('crEsxiWizVerifyFull'), disabled: mirror },
                                    { v: 'sample', label: t('crEsxiWizVerifySample') },
                                    { v: 'off', label: t('v2pVerifyOff') },
                                ]} />
                            </CrCwF>
                        </div>
                    </CrVcSection>
                    <CrVcSection id="after" title={t('crEsxiWizSecAfter')}>
                        <div className="cr-esxi-wiz-switches">
                            <CrEwSwitch field="wait_for_confirmation" checked={f.wait_for_confirmation} label={t('crEsxiWizWait')} hint={t('esxiBulkWaitHint')}
                                hook={{ 'data-esxi-bulk-wait': '' }} onChange={(c) => w.set('wait_for_confirmation', c)} />
                            <CrEwSwitch field="start_after" checked={f.start_after} label={t('crEsxiBulkStartAfter')}
                                hook={{ 'data-esxi-bulk-start-after': '' }} onChange={(c) => w.set('start_after', c)} />
                            <CrEwSwitch field="preserve_mac" checked={f.preserve_mac} label={t('esxiBulkPreserveMac')}
                                hook={{ 'data-esxi-bulk-preserve-mac': '' }} onChange={(c) => w.set('preserve_mac', c)} />
                            <CrEwSwitch field="allow_package_install" checked={f.allow_package_install !== false} label={t('v2pAllowPackageInstall')}
                                hint={t('crEsxiWizPackagesHint')} tip={t('v2pAllowPackageInstallDesc')} hook={{ 'data-esxi-bulk-allow-packages': '' }}
                                onChange={(c) => w.set('allow_package_install', c)} />
                            <CrEwSwitch field="remove_source" checked={f.remove_source && w.mayManage} disabled={!w.mayManage} label={t('crEsxiBulkRemove')}
                                hint={w.mayManage ? t('crEsxiWizRemoveHint') : crFill(t('crCwNeedsPerm'), { perm: 'vmware.vm.manage' })}
                                hook={{ 'data-esxi-bulk-remove-source': '' }} onChange={(c) => w.set('remove_source', c)} />
                        </div>
                    </CrVcSection>
                </>
            );
        }

        // --- Windows ---------------------------------------------------------------------------------
        // The Windows guests of the run are prepared as the wizard of one guest does it; the others go as they
        // are. The preparation in the running guest needs a Windows login: one for the run here, a guest's
        // own on the Guests step

        function CrEbWindows({ w }) {
            const { t, f } = w;
            const mirror = f.transfer_mode === 'sshfs_boot';
            const auto = f.install_virtio_drivers !== false;
            const block = v2pTwoStageBlock({ transfer_mode: f.transfer_mode }, (auto && !mirror) || f.guest_prep);
            return (
                <CrVcSection id="windows" title={t('v2pWinTitle')}
                    aside={<span className="cr-esxi-bulk-count" data-esxi-bulk-win-count={w.winIds.length}>{crFill(t('crEsxiBulkWinGuests'), { n: w.winIds.length })}</span>}>
                    <div className="cr-esxi-wiz-win" data-esxi-bulk-win="">
                        <p className="cr-vc-hint">{t('esxiBulkWinHint')}</p>
                        <CrEwSwitch field="install_virtio_drivers" checked={auto} label={t('v2pWinAuto')} hint={auto ? t('v2pWinAutoDesc') : t('v2pWinAutoOff')}
                            hook={{ 'data-esxi-bulk-win-auto': '' }} onChange={(c) => w.set('install_virtio_drivers', c ? null : false)} />
                        {mirror && (auto || f.guest_prep) && (
                            <CrUpdNote tone="warning" id="esxi-bulk-win-mirror"><span data-esxi-bulk-win-mirror="">{t('v2pWinLiveMirror')}</span></CrUpdNote>
                        )}
                        {((auto && !mirror) || f.guest_prep) && (
                            <div className="cr-esxi-wiz-sub">
                                <CrCwF w={w} field="virtio_iso_path" label={t('crEsxiWizIso')} hint={t('v2pWinIso')}>
                                    <input id={w.id('virtio_iso_path')} {...w.ctl('virtio_iso_path', 'cr-input cr-vc-input cr-mono')} value={f.virtio_iso_path}
                                        placeholder={t('v2pWinIsoPath')} spellCheck={false} autoComplete="off" data-esxi-bulk-virtio-iso=""
                                        onChange={(e) => w.set('virtio_iso_path', e.target.value)} />
                                </CrCwF>
                            </div>
                        )}
                        <CrEwSwitch field="two_stage_boot" checked={!block && f.two_stage_boot !== false} disabled={!!block} label={t('v2pTwoStage')}
                            hint={block ? t(block) : t('v2pTwoStageDesc')} hook={{ 'data-esxi-bulk-two-stage': '' }}
                            onChange={(c) => w.set('two_stage_boot', c ? null : false)} />
                        <div data-esxi-bulk-guest-prep-section="" data-open={w.prepOpen ? '1' : '0'}>
                            <CrCwFold id="bulk-guest-prep" title={t('v2pGuestPrepSection')} count={f.guest_prep ? 1 : 0}
                                open={w.prepOpen} onToggle={() => w.setPrepOpen(!w.prepOpen)} onOpen={() => w.setPrepOpen(true)}
                                alert={!!w.err('virtio_iso_path') && f.guest_prep}>
                                <CrEwSwitch field="guest_prep" checked={!!f.guest_prep} label={t('v2pGuestPrep')} hint={t('v2pGuestPrepDesc')}
                                    hook={{ 'data-esxi-bulk-guest-prep': '' }} onChange={w.setGuestPrep} />
                                {w.modeNote && <CrUpdNote id="esxi-bulk-mode-switched"><span data-esxi-bulk-mode-switched="">{t('crEsxiWizModeAutoPicked')}</span></CrUpdNote>}
                                {f.guest_prep && (
                                    <>
                                        <div className="cr-vc-grid">
                                            <CrCwF w={w} field="guest_user" label={t('v2pGuestUser')} tip={t('v2pGuestUserHint')}>
                                                <input id={w.id('guest_user')} {...w.ctl('guest_user', 'cr-input cr-vc-input')} type="text" autoComplete="off" spellCheck={false}
                                                    value={f.guest_user} data-esxi-bulk-guest-user="" onChange={(e) => w.set('guest_user', e.target.value)} />
                                            </CrCwF>
                                            <CrCwF w={w} field="guest_password" label={t('v2pGuestPassword')}>
                                                <input id={w.id('guest_password')} {...w.ctl('guest_password', 'cr-input cr-vc-input')} type="password" autoComplete="off"
                                                    value={f.guest_password} data-esxi-bulk-guest-password="" onChange={(e) => w.set('guest_password', e.target.value)} />
                                            </CrCwF>
                                        </div>
                                        <p className="cr-vc-hint">{t('esxiBulkGuestLoginHint')} {t('v2pGuestLoginNotStored')}</p>
                                    </>
                                )}
                                <div className="cr-esxi-wiz-row">
                                    <CrButton icon={<Icons.Download />} onClick={w.downloadScript} data-esxi-bulk-guest-prep-script="">{t('v2pGuestPrepScript')}</CrButton>
                                    <span className="cr-vc-hint">{t('v2pGuestPrepScriptDesc')}</span>
                                </div>
                            </CrCwFold>
                        </div>
                    </div>
                </CrVcSection>
            );
        }

        // --- Guests ----------------------------------------------------------------------------------

        // what the check said of a guest, as a badge; a guest it has not seen has none
        function CrEbGuestBadge({ it, stale }) {
            const { t } = useTranslation();
            if (!it) return <span className="cr-muted" data-esxi-bulk-guest-check="none">-</span>;
            const errs = (it.errors || []).length;
            return (
                <span className={`cr-esxi-badge${stale ? ' cr-esxi-bulk-stale' : ''}`} data-esxi-bulk-guest-check={errs ? 'problems' : 'ok'}>
                    <CrBadge tone={errs ? 'error' : 'success'}>{errs ? crFill(t('esxiBulkGuestProblems'), { n: errs }) : crEsxiCap(t('esxiBulkGuestOk'))}</CrBadge>
                </span>
            );
        }

        // the guest's own choices, under its row: what the check found wrong, a bridge, VLAN and skip per adapter,
        // a storage and skip per disk, and its own Windows login
        function CrEbGuestDetail({ w, g, it }) {
            const { t, f } = w;
            const row = w.rows[g.id];
            const defBridge = crEwTrim(f.network_bridge) || 'vmbr0';
            const bridgeName = (b) => (b.kind === 'bridge' ? b.name : `${b.name} (${b.kind})`);
            const storeNames = (w.stores || []).map(s => s.storage).filter(n => n !== f.target_storage);
            const own = w.logins[g.id] || {};
            const errs = (it && it.errors) || [];
            const warns = (it && it.warnings) || [];
            const stop = { onClick: (e) => e.stopPropagation(), onKeyDown: (e) => e.stopPropagation() };
            return (
                <div className="cr-esxi-bulk-detail" data-esxi-bulk-guest-detail={g.id} {...stop}>
                    {errs.length > 0 && (
                        <div className="cr-callout cr-callout-error" role="alert">
                            <Icons.AlertCircle className="w-4 h-4" />
                            <div>{errs.map((e, i) => <p key={i}>{e}</p>)}</div>
                        </div>
                    )}
                    {warns.length > 0 && (
                        <div className="cr-callout cr-callout-warning" role="status">
                            <Icons.AlertTriangle className="w-4 h-4" />
                            <div>{warns.map((e, i) => <p key={i}>{e}</p>)}</div>
                        </div>
                    )}
                    {!it || !row ? <p className="cr-vc-hint" data-esxi-bulk-unchecked="">{t('crEsxiBulkNotChecked')}</p> : (
                        <div className="cr-esxi-bulk-maps">
                            <div className="cr-esxi-bulk-map">
                                <div className="cr-vc-label">{t('v2pNetworkPerNic')}</div>
                                {row.nics.length ? (
                                    <table className="cr-table cr-esxi-wiz-map">
                                        <thead>
                                            <tr><th>{t('crEsxiWizAdapter')}</th><th>{t('crEsxiWizOnEsxi')}</th><th>{t('crEsxiWizBridgeCol')}</th><th>{t('crEsxiWizVlan')}</th><th className="cr-right">{t('v2pSkip')}</th></tr>
                                        </thead>
                                        <tbody>
                                            {row.nics.map((n, i) => {
                                                const src = (it.nics || [])[i] || {};
                                                const set = (patch) => w.setNic(g.id, i, patch);
                                                return (
                                                    <tr key={n.index} className={n.skip ? 'cr-esxi-wiz-off' : undefined}>
                                                        <td><span className="cr-mono">net{n.index}</span> <span className="cr-muted">{src.label || ''}</span></td>
                                                        <td title={src.source_network || ''}>{src.source_network || <CrNcMissing />}</td>
                                                        <td>
                                                            {w.bridges ? (
                                                                <select className="cr-select" value={n.bridge} disabled={n.skip} aria-label={`${g.name} net${n.index}: ${t('crEsxiWizBridgeCol')}`}
                                                                    onChange={(e) => set({ bridge: e.target.value })} data-esxi-bulk-nic-bridge={n.index}>
                                                                    <option value="">{`${t('v2pJobBridge')} (${defBridge})`}</option>
                                                                    {w.bridges.map(b => <option key={b.name} value={b.name}>{bridgeName(b)}</option>)}
                                                                </select>
                                                            ) : (
                                                                <input className="cr-input cr-mono" value={n.bridge} disabled={n.skip} placeholder={defBridge} spellCheck={false}
                                                                    aria-label={`${g.name} net${n.index}: ${t('crEsxiWizBridgeCol')}`} onChange={(e) => set({ bridge: e.target.value.trim() })}
                                                                    data-esxi-bulk-nic-bridge={n.index} />
                                                            )}
                                                        </td>
                                                        <td>
                                                            <input className={`cr-input cr-mono cr-esxi-wiz-vlan${w.vlanBad(n) ? ' cr-vc-invalid' : ''}`} inputMode="numeric" value={n.vlan} disabled={n.skip}
                                                                placeholder={crEwTrim(f.net_vlan_tag) || t('crCwNone')} aria-label={`${g.name} net${n.index}: VLAN`}
                                                                aria-invalid={w.vlanBad(n) ? 'true' : undefined} onChange={(e) => set({ vlan: e.target.value.trim() })} data-esxi-bulk-nic-vlan={n.index} />
                                                            {w.vlanBad(n) && <p className="cr-vc-error" role="alert">{crFill(t('crCwWholeRange'), { min: 1, max: 4094 })}</p>}
                                                        </td>
                                                        <td className="cr-right">
                                                            <input type="checkbox" checked={n.skip} aria-label={`${g.name} net${n.index}: ${t('v2pSkip')}`}
                                                                onChange={(e) => set({ skip: e.target.checked })} data-esxi-bulk-nic-skip={n.index} />
                                                        </td>
                                                    </tr>
                                                );
                                            })}
                                        </tbody>
                                    </table>
                                ) : <p className="cr-vc-hint">{t('v2pNoNicsOnSource')}</p>}
                            </div>
                            {row.disks.length > 0 && (
                                <div className="cr-esxi-bulk-map">
                                    <div className="cr-vc-label">{t('v2pStoragePerDisk')}</div>
                                    <table className="cr-table cr-esxi-wiz-map">
                                        <thead>
                                            <tr><th>{t('crEsxiWizDisk')}</th><th className="cr-right">{t('size')}</th><th>{t('crCwStorage')}</th><th className="cr-right">{t('v2pSkip')}</th></tr>
                                        </thead>
                                        <tbody>
                                            {row.disks.map((d, i) => {
                                                const src = (it.disks || [])[i] || {};
                                                const boot = d.index === 0;
                                                return (
                                                    <tr key={d.index} className={d.skip ? 'cr-esxi-wiz-off' : undefined}>
                                                        <td>{src.label || `${t('crEsxiWizDisk')} ${d.index + 1}`}{boot && <span className="cr-esxi-wiz-tag">{t('v2pBootDisk')}</span>}</td>
                                                        <td className="cr-right cr-esxi-wiz-num">{crEwGib(src.size_bytes) != null ? `${crEsxiNum(crEwGib(src.size_bytes))} GiB` : <CrNcMissing />}</td>
                                                        <td>
                                                            <select className="cr-select" value={d.storage} disabled={d.skip} aria-label={`${g.name} ${src.label || d.index}: ${t('crCwStorage')}`}
                                                                onChange={(e) => w.setDisk(g.id, i, { storage: e.target.value })} data-esxi-bulk-disk-storage={d.index}>
                                                                <option value="">{`${t('v2pJobBridge')} (${f.target_storage})`}</option>
                                                                {storeNames.map(n => <option key={n} value={n}>{n}</option>)}
                                                            </select>
                                                        </td>
                                                        <td className="cr-right">
                                                            {!boot && (
                                                                <input type="checkbox" checked={d.skip} aria-label={`${g.name} ${src.label || d.index}: ${t('v2pSkip')}`}
                                                                    onChange={(e) => w.setDisk(g.id, i, { skip: e.target.checked })} data-esxi-bulk-disk-skip={d.index} />
                                                            )}
                                                        </td>
                                                    </tr>
                                                );
                                            })}
                                        </tbody>
                                    </table>
                                </div>
                            )}
                        </div>
                    )}
                    {w.win && f.guest_prep && (
                        <div className="cr-esxi-bulk-own" data-esxi-bulk-guest-login={g.id}>
                            <span className="cr-vc-label">{t('esxiBulkGuestLoginOwn')}</span>
                            <input className="cr-input" type="text" autoComplete="off" spellCheck={false} value={own.user || ''} placeholder={t('v2pGuestUser')}
                                aria-label={`${g.name}: ${t('v2pGuestUser')}`} onChange={(e) => w.setLogin(g.id, { user: e.target.value })} data-esxi-bulk-own-user="" />
                            <input className="cr-input" type="password" autoComplete="off" value={own.password || ''} placeholder={t('v2pGuestPassword')}
                                aria-label={`${g.name}: ${t('v2pGuestPassword')}`} onChange={(e) => w.setLogin(g.id, { password: e.target.value })} data-esxi-bulk-own-password="" />
                        </div>
                    )}
                </div>
            );
        }

        function CrEbGuests({ w }) {
            const { t, f } = w;
            const rv = w.review;
            const data = rv.data || null;
            const items = w.itemsById;
            const sum = (it) => {
                const disks = (it && it.disks) || [];
                if (!it || !disks.length) return null;
                const gib = disks.reduce((n, d) => n + (crEwGib(d.size_bytes) || 0), 0);
                return crFill(t(disks.length === 1 ? 'crEsxiWizDiskOne' : 'crEsxiWizDisksSum'), { n: disks.length, gib: crEsxiNum(Math.round(gib * 10) / 10) });
            };
            const own = (g) => Object.keys(crEbMaps(w.rows[g.id])).length > 0;
            const stop = { onClick: (e) => e.stopPropagation(), onKeyDown: (e) => e.stopPropagation() };
            const cols = [
                { key: 'name', label: t('name'), flex: true, min: 180, sortValue: g => g.name || g.id, text: g => g.name || g.id,
                  render: g => (
                      <span className="cr-esxi-cell" title={g.name || g.id}>
                          <span className="cr-esxi-chev" aria-hidden="true">{w.open[g.id] ? <Icons.ChevronDown /> : <Icons.ChevronRight />}</span>
                          <span className="cr-strong cr-esxi-cut">{g.name || g.id}</span>
                          {own(g) && <span className="cr-esxi-wiz-tag" data-esxi-bulk-own="">{t('esxiBulkOwnChoices')}</span>}
                      </span>
                  ) },
                { key: 'os', label: t('esxiGuestOs'), width: 250, sortValue: g => w.osOf(g.id), text: g => w.osOf(g.id),
                  render: g => <span className="cr-esxi-cut" title={w.osOf(g.id)}>{w.osOf(g.id) || <CrNcMissing />}</span> },
                { key: 'disks', label: t('crCwStepDisks'), width: 130, sortValue: g => (items[g.id] ? (items[g.id].disks || []).length : null),
                  render: g => <span className="cr-esxi-wiz-num">{sum(items[g.id]) || <span className="cr-muted">-</span>}</span> },
                { key: 'nics', label: t('crEsxiBulkColNics'), width: 104, align: 'right', sortValue: g => (items[g.id] ? (items[g.id].nics || []).length : null),
                  render: g => (items[g.id] ? (items[g.id].nics || []).length : <span className="cr-muted">-</span>) },
                { key: 'vmid', label: t('v2pTargetVmid'), width: 156, sortValue: g => crEwTrim(w.vmids[g.id]) || null, sortable: false,
                  render: g => (
                      <span {...stop}>
                          <input className={`cr-input cr-mono cr-esxi-bulk-vmid${w.vmidBad(g.id) ? ' cr-vc-invalid' : ''}`} inputMode="numeric" autoComplete="off"
                              value={w.vmids[g.id] ?? ''} placeholder={t('v2pTargetVmidAuto')} aria-label={`${g.name || g.id}: ${t('v2pTargetVmid')}`}
                              aria-invalid={w.vmidBad(g.id) ? 'true' : undefined} title={w.vmidBad(g.id) ? t('crCwVmidRange') : undefined}
                              onChange={(e) => w.setVmid(g.id, e.target.value.trim())} data-esxi-bulk-vmid={g.id} />
                      </span>
                  ) },
                { key: 'check', label: t('crEsxiBulkColCheck'), width: 128, sortValue: g => (items[g.id] ? (items[g.id].errors || []).length : null),
                  render: g => <CrEbGuestBadge it={items[g.id]} stale={!w.current} /> },
            ];
            const failed = data && data.refused && !(data.items || []).length;
            return (
                <>
                    <p className="cr-vc-hint cr-esxi-bulk-intro">{t('esxiBulkGuestsIntro')}</p>
                    {rv.state === 'loading' && <CrNcState id="esxi-bulk-check" kind="loading" data-esxi-bulk-checking="">{t('esxiBulkChecking')}</CrNcState>}
                    {rv.state !== 'loading' && failed && (
                        <CrNcState id="esxi-bulk-check" kind="error" onRetry={w.runCheck} data-esxi-bulk-check-failed="">
                            {crFill(t('crEsxiBulkCheckFailed'), { why: (data.errors || [])[0] || '' })}
                        </CrNcState>
                    )}
                    <div className="cr-esxi-bulk-guests">
                        <CrTable id="esxi-bulk-guests" columns={cols} rows={w.guests} rowKey={g => g.id} ariaLabel={t('esxiBulkStepGuests')}
                            rowHeight={34} columnMenu={false} expanded={w.open} renderExpanded={(g) => <CrEbGuestDetail w={w} g={g} it={items[g.id]} />}
                            onRowClick={g => w.toggle(g.id)} emptyText={t('crEsxiNoGuests')}
                            rowAttrs={g => ({ 'data-esxi-bulk-guest': g.id, 'aria-expanded': String(!!w.open[g.id]),
                                               'data-esxi-bulk-guest-state': !items[g.id] ? 'unchecked' : (items[g.id].errors || []).length ? 'problems' : 'ok' })}
                            toolbar={(
                                <span className="cr-esxi-bulk-number">
                                    <label htmlFor="cr-eb-vmid-from">{t('esxiBulkVmidFrom')}</label>
                                    <input id="cr-eb-vmid-from" className="cr-input cr-mono" inputMode="numeric" autoComplete="off" value={w.vmidFrom} placeholder="100"
                                        onChange={(e) => w.setVmidFrom(e.target.value.trim())} data-esxi-bulk-vmid-from="" />
                                    <CrButton className="cr-btn-xs" onClick={w.fillVmids} disabled={!crEwWhole(w.vmidFrom, 100, 999999999)} data-esxi-bulk-vmid-fill="">
                                        {t('esxiBulkVmidFill')}
                                    </CrButton>
                                </span>
                            )} />
                    </div>
                </>
            );
        }

        // --- Review ----------------------------------------------------------------------------------

        // a guest of the check: its badge, VMID, adapters and disks as they will go, its Windows tags; what the
        // check found wrong under it, and Leave out for one that does not fit
        function CrEbReviewGuest({ w, it, data }) {
            const { t } = w;
            const errs = it.errors || [];
            const warns = it.warnings || [];
            const g = w.guests.find(x => x.id === it.vm_id);
            const name = it.name || (g && g.name) || it.vm_id;
            const gib = (b) => (crEwGib(b) == null ? t('v2pReviewUnknown') : `${crEsxiNum(crEwGib(b))} GiB`);
            // the VMID the check says, else the one asked for, else the next free one (in the tenant's range)
            const auto = data.vmid_range ? `${t('v2pTargetVmidAuto')} (${data.vmid_range[0]}-${data.vmid_range[1]})` : t('v2pTargetVmidAuto');
            const vmid = it.target_vmid != null ? it.target_vmid : (crEwTrim(w.vmids[it.vm_id]) || auto);
            const wp = it.windows_prep || {};
            return (
                <tbody data-esxi-bulk-review={it.vm_id} data-esxi-bulk-review-state={errs.length ? 'problems' : 'ok'}>
                    <tr>
                        <td><span className="cr-strong">{name}</span></td>
                        <td><CrEbGuestBadge it={it} /></td>
                        <td className="cr-mono">{vmid}</td>
                        <td>
                            <span className="cr-esxi-wiz-lines">
                                {(it.nics || []).map(n => (
                                    <span key={n.index} className={n.skip ? 'cr-muted' : undefined}>
                                        <span className="cr-mono">{n.net}</span>{' → '}{n.skip ? t('v2pSkipped') : <span className="cr-mono">{`${n.bridge}${n.vlan ? `, VLAN ${n.vlan}` : ''}`}</span>}
                                    </span>
                                ))}
                            </span>
                        </td>
                        <td>
                            <span className="cr-esxi-wiz-lines">
                                {(it.disks || []).map(d => (
                                    <span key={d.index} className={d.skip ? 'cr-muted' : undefined}>
                                        {d.label}, {gib(d.size_bytes)}{' → '}{d.skip ? t('v2pSkipped') : <span className="cr-mono">{d.storage}</span>}
                                    </span>
                                ))}
                            </span>
                        </td>
                        <td>
                            <span className="cr-esxi-bulk-tags">
                                {wp.windows && <span className={wp.on ? 'cr-badge cr-badge-plain cr-badge-info' : 'cr-badge cr-badge-plain cr-badge-warning'} data-esxi-bulk-win-tag={it.vm_id}>{wp.on ? t('esxiBulkTagWinAuto') : t('esxiBulkTagWinOff')}</span>}
                                {(it.two_stage || {}).on && <span className="cr-badge cr-badge-plain cr-badge-info" data-esxi-bulk-twostage-tag={it.vm_id}>{t('v2pReviewTwoStage')}</span>}
                                {(it.guest_prep || {}).on && it.guest_prep.tools_running === false && <span className="cr-badge cr-badge-plain cr-badge-warning" data-esxi-bulk-tools-tag={it.vm_id}>{t('esxiBulkTagToolsOff')}</span>}
                            </span>
                        </td>
                        <td className="cr-right">
                            {errs.length > 0 && w.guests.length > 1 && (
                                <CrButton className="cr-btn-xs" icon={<Icons.X />} onClick={() => w.leaveOut(it.vm_id)} data-esxi-bulk-leave-out={it.vm_id}>{t('esxiBulkLeaveOut')}</CrButton>
                            )}
                        </td>
                    </tr>
                    {(errs.length > 0 || warns.length > 0) && (
                        <tr className="cr-esxi-bulk-issues">
                            <td colSpan={7}>
                                {errs.map((e, i) => <p key={`e${i}`} className="cr-esxi-wiz-bad">{e}</p>)}
                                {warns.map((e, i) => <p key={`w${i}`} className="cr-esxi-wiz-warn">{e}</p>)}
                            </td>
                        </tr>
                    )}
                </tbody>
            );
        }

        function CrEbReview({ w }) {
            const { t, f } = w;
            const rv = w.review;
            const busy = rv.state === 'loading';
            // the answer before stays on screen while the next one is out
            const data = rv.data || null;
            const current = w.current;
            const cluster = w.clusterName(f.target_cluster);
            const where = { node: f.target_node || '-', cluster: cluster || '-' };
            const np = data && data.node_packages && Array.isArray(data.node_packages.items) && data.node_packages.items.length ? data.node_packages : null;
            const stepNo = (id) => w.steps.indexOf(id) + 1;
            const go = (id) => () => w.goTo(id);
            const warns = data && Array.isArray(data.warnings) ? data.warnings : [];
            const errs = data && !data.ok && Array.isArray(data.errors) ? data.errors : [];
            const items = data && Array.isArray(data.items) ? data.items : [];
            const bad = items.filter(it => (it.errors || []).length).length;
            const errSteps = CR_EB_FIELD_STEP.filter(([s, re]) => w.steps.includes(s) && errs.some(e => re.test(String(e)))).map(([s]) => s);
            const pkgLine = () => {
                if (!np.checked) return [`${t('v2pPkgCouldNotCheck')}${np.error ? `: ${np.error}` : ''}`, 'todo'];
                const missing = np.items.filter(p => p.installed === false).map(p => p.package);
                if (!missing.length) return [crFill(t('crEsxiWizPkgAll'), { node: np.node || where.node }), 'ok'];
                if (np.allow_install) return [crFill(t('crEsxiWizPkgInstall'), { node: np.node || where.node, list: missing.join(', ') }), 'ok'];
                return [crFill(t('crEsxiWizPkgMissing'), { node: np.node || where.node, list: missing.join(', ') }), 'todo'];
            };
            const gib = (b) => (crEwGib(b) == null ? t('v2pReviewUnknown') : `${crEsxiNum(crEwGib(b))} GiB`);
            const verifyWord = f.verify === 'full' ? t('crEsxiWizVerifyFull') : f.verify === 'off' ? t('v2pVerifyOff') : t('crEsxiWizVerifySample');
            const what = [];
            if (data) {
                what.push(['guests', t('esxiBulkStepGuests'), crFill(t('crEsxiGuestsN'), { n: w.guests.length }), 'guests']);
                what.push(['target', t('crEsxiWizStepTarget'), <span className="cr-mono">{[cluster, f.target_node, f.target_storage].filter(Boolean).join(' / ')}</span>, 'target']);
                what.push(['width', t('esxiBulkWidth'), crFill(t('crEsxiBulkWidth'), { n: Number(f.width) || 1 }), 'target']);
                what.push(['mode', t('crEsxiFactMode'), `${crEsxiMode(t, f.transfer_mode)}, ${crFill(t('crEsxiWizVerifyIs'), { v: verifyWord })}`, 'target']);
                what.push(['switch', t('crEsxiFactSwitch'), [f.wait_for_confirmation ? t('crEsxiFactOnConfirm') : t('crEsxiFactAuto'),
                    f.start_after ? t('crEsxiFactStarts') : t('crEsxiFactStaysOff'), f.remove_source && w.mayManage ? t('crEsxiFactRemoves') : ''].filter(Boolean).join(', '), 'target']);
                what.push(['hardware', t('crEsxiWizStepHardware'), t('crEsxiBulkHwAsDetected'), null]);
                if (w.win) {
                    const auto = f.install_virtio_drivers !== false;
                    const block = v2pTwoStageBlock({ transfer_mode: f.transfer_mode }, (auto && f.transfer_mode !== 'sshfs_boot') || f.guest_prep);
                    what.push(['windows', t('crEsxiWizStepWindows'), (
                        <span className="cr-esxi-wiz-lines" data-esxi-bulk-review-win="">
                            <span>{t('v2pReviewWinPrep')}: {auto ? t('v2pReviewWinAuto') : t('v2pReviewWinOff')}</span>
                            <span>{t('v2pReviewTwoStage')}: {!block && f.two_stage_boot !== false ? t('crVcOn') : t('v2pReviewWinOff')}</span>
                            {f.guest_prep && <span>{t('v2pReviewGuestPrep')}: {t('crVcOn')}</span>}
                        </span>
                    ), 'windows']);
                }
                const stores = Array.isArray(data.storages) ? data.storages : [];
                if (stores.length) {
                    what.push(['space', t('v2pReviewStorages'), (
                        <span className="cr-esxi-wiz-lines">
                            {stores.map(st => {
                                const need = Number(st.needed_bytes) || 0, avail = Number(st.avail_bytes);
                                const pct = Number.isFinite(avail) && avail > 0 ? Math.min(100, need / avail * 100) : null;
                                return (
                                    <span key={st.storage} className="cr-esxi-wiz-space" data-esxi-bulk-review-storage={st.storage}>
                                        <span className="cr-mono cr-esxi-wiz-space-name">{st.storage}</span>
                                        <span className={CR_EW_METER[st.ok === false ? 'error' : pct != null && pct > 85 ? 'warning' : 'success']}>
                                            <span className="cr-meter-track" aria-hidden="true"><span className="cr-meter-fill" style={{ width: `${pct || 0}%` }} /></span>
                                            <span className="cr-meter-val">{crFill(t('crEsxiWizNeededOf'), { need: gib(need), free: gib(st.avail_bytes) })}</span>
                                        </span>
                                        {st.guests != null && <span className="cr-muted cr-esxi-bulk-nowrap">{crFill(t('crEsxiGuestsN'), { n: st.guests })}</span>}
                                    </span>
                                );
                            })}
                        </span>
                    ), 'guests']);
                }
                if (np) {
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
                    ), 'target']);
                }
            }
            return (
                <>
                    {data && current && rv.at && (
                        <p className="cr-vc-hint" data-esxi-bulk-review-at="">{crFill(t('crEsxiWizCheckedAt'), { node: where.node, time: crFmtTime(rv.at) })}</p>
                    )}
                    {w.startErr && (
                        <div className="cr-callout cr-callout-error" role="alert" data-esxi-bulk-start-error="">
                            <Icons.AlertCircle className="w-4 h-4" />
                            <div><p className="cr-strong">{t('crEsxiBulkStartFailed')}</p><p>{w.startErr}</p></div>
                        </div>
                    )}
                    <CrVcSection id="checklist" title={t('crEsxiWizChecklist')}>
                        <ul className="cr-esxi-wiz-checks" data-esxi-bulk-checklist="">
                            {rv.state === 'loading' && <CrEwCheckLine k="check" state="busy">{t('esxiBulkChecking')}</CrEwCheckLine>}
                            {data && !busy && !current && (
                                <CrEwCheckLine k="check" state="todo" go={w.runCheck} goLabel={t('v2pReviewCheckAgain')}>{t('v2pReviewStale')} </CrEwCheckLine>
                            )}
                            {data && current && data.ok && <CrEwCheckLine k="check" state="ok">{t('esxiBulkReviewOk')}</CrEwCheckLine>}
                            {data && current && !data.ok && (
                                <CrEwCheckLine k="check" state="error">
                                    <span>{bad ? crFill(t('crEsxiBulkNotFit'), { n: bad, total: items.length }) : t('esxiBulkReviewFailed')}</span>
                                    {errs.length > 0 && <ul className="cr-esxi-wiz-errs" data-esxi-bulk-review-errors="">{errs.map((e, i) => <li key={i}>{e}</li>)}</ul>}
                                    {errSteps.length > 0 && (
                                        <span className="cr-esxi-wiz-row">
                                            {errSteps.map(s => (
                                                <CrButton key={s} className="cr-btn-xs" onClick={go(s)} data-esxi-bulk-edit-in={s}>{crFill(t('crCwEditIn'), { step: t(CR_EB_STEP_WORD[s]) })}</CrButton>
                                            ))}
                                        </span>
                                    )}
                                </CrEwCheckLine>
                            )}
                            {data && current && np && (() => { const [text, state] = pkgLine(); return <CrEwCheckLine k="packages" state={state}>{text}</CrEwCheckLine>; })()}
                            {w.points.map(p => (
                                <CrEwCheckLine key={p.k} k={p.k} state="todo" hook={p.hook} go={p.step ? go(p.step) : null} goLabel={p.step ? crFill(t('crEsxiWizToStep'), { n: stepNo(p.step) }) : ''}>
                                    {p.text}{' '}
                                </CrEwCheckLine>
                            ))}
                        </ul>
                    </CrVcSection>
                    {current && warns.length > 0 && (
                        <div className="cr-callout cr-callout-warning" role="status" data-esxi-bulk-review-warnings="">
                            <Icons.AlertTriangle className="w-4 h-4" />
                            <div>
                                <p className="cr-strong">{warns.length === 1 ? t('crEsxiWizWarnOne') : crFill(t('crEsxiWizWarnN'), { n: warns.length })}</p>
                                {warns.map((x, i) => <p key={i}>{x}</p>)}
                            </div>
                        </div>
                    )}
                    {items.length > 0 && (
                        <CrVcSection id="guests" title={t('esxiBulkStepGuests')}
                            aside={<span className="cr-esxi-bulk-count">{bad ? crFill(t('crEsxiBulkFitOf'), { n: items.length - bad, total: items.length }) : crFill(t('crEsxiGuestsN'), { n: items.length })}</span>}>
                            <table className={`cr-table cr-esxi-wiz-map cr-esxi-bulk-rv${current ? '' : ' cr-esxi-wiz-stale'}`} data-esxi-bulk-review-guests="">
                                <thead>
                                    <tr>
                                        <th>{t('name')}</th><th>{t('crEsxiBulkColCheck')}</th><th>{t('v2pTargetVmid')}</th>
                                        <th>{t('crCwStepNetwork')}</th><th>{t('crCwStepDisks')}</th><th>{t('crEsxiWizStepWindows')}</th><th />
                                    </tr>
                                </thead>
                                {items.map(it => <CrEbReviewGuest key={it.vm_id} w={w} it={it} data={data} />)}
                            </table>
                        </CrVcSection>
                    )}
                    {what.length > 0 && (
                        <CrVcSection id="what" title={t('crEsxiWizWhat')}>
                            <dl className={`cr-esxi-wiz-what${current ? '' : ' cr-esxi-wiz-stale'}`} data-esxi-bulk-what="">
                                {what.map(([k, label, value, step]) => (
                                    <div key={k} className="cr-esxi-wiz-what-row" data-esxi-bulk-what-row={k}>
                                        <dt>{label}</dt>
                                        <dd>{value}</dd>
                                        <dd className="cr-esxi-wiz-what-edit">
                                            {step && (
                                                <button type="button" className="cr-esxi-wiz-link" onClick={go(step)}
                                                    aria-label={`${t('crEsxiWizChange')}: ${label}`} data-esxi-bulk-what-edit={k}>{t('crEsxiWizChange')}</button>
                                            )}
                                        </dd>
                                    </div>
                                ))}
                            </dl>
                        </CrVcSection>
                    )}
                </>
            );
        }

        const CR_EB_VIEW = { target: CrEbTarget, windows: CrEbWindows, guests: CrEbGuests, review: CrEbReview };

        // --- the wizard ------------------------------------------------------------------------------

        function CrEsxiBulk({ esxi, picked }) {
            const { t } = useTranslation();
            const { haReadOnly } = useAuth();
            const x = esxi;
            const srv = x.server;
            const sid = srv.id;
            const alive = useRef(true);
            useEffect(() => () => { alive.current = false; }, []);
            const mayManage = !!x.may.manage;
            const [guests, setGuests] = useState(() => (Array.isArray(picked) ? picked : []));
            const listed = useMemo(() => {
                const out = {};
                (x.vms || []).forEach(v => { out[String(crEsxiId(v))] = v; });
                return out;
            }, [x.vms]);
            const osOf = (id) => { const v = listed[String(id)]; return v ? (v.guest_OS || v.guest_os || '') : ''; };

            // the clusters, nodes and storages to pick from: what the plan of the first guest lists
            const [planRead, setPlanRead] = useState({ state: 'loading' });
            const first = guests.length ? guests[0].id : null;
            const readPlan = () => {
                if (first == null) return;
                setPlanRead({ state: 'loading' });
                v2pReadPlan(x.authFetch, sid, first).then(r => {
                    if (!alive.current) return;
                    if (!r.ok) { setPlanRead({ state: 'error', error: r.error || (r.status ? `HTTP ${r.status}` : t('connectionFailed')) }); return; }
                    const targets = Array.isArray((r.data || {}).targets) ? r.data.targets : [];
                    // a single cluster, and its single node, are the target already; the storage is a choice
                    const one = targets.length === 1 ? targets[0] : null;
                    const node = one && (one.nodes || []).length === 1 ? one.nodes[0] : '';
                    setF(p => (p.target_cluster || !one ? p : { ...p, target_cluster: one.cluster_id, target_node: node }));
                    setPlanRead({ state: 'ok', targets });
                });
            };
            useEffect(readPlan, []);
            const targets = planRead.state === 'ok' ? planRead.targets : null;

            const [f, setF] = useState(crEbFormStart);
            const touched = useRef(false);
            const set = (key, value) => { touched.current = true; setF(p => ({ ...p, [key]: value })); };
            const setMany = (patch) => { touched.current = true; setF(p => ({ ...p, ...patch })); };
            const [modeNote, setModeNote] = useState(false);
            const setMode = (v) => { setModeNote(false); setMany({ transfer_mode: v, ...(v === 'sshfs_boot' && f.verify === 'full' ? { verify: 'sample' } : {}) }); };
            // the preparation in the guest copies best with Auto: Live Clone would copy what it writes in the downtime
            const setGuestPrep = (on) => {
                const patch = { guest_prep: on, ...(on ? {} : { guest_user: '', guest_password: '' }),
                                ...(on && f.transfer_mode === 'vmkfstools_clone' ? { transfer_mode: 'auto' } : {}) };
                setModeNote(!!patch.transfer_mode);
                if (!on) setLogins({});
                setMany(patch);
            };

            // a guest's own choices: a row per adapter and disk (from the check), its VMID, its Windows login
            const [rows, setRows] = useState({});
            const [vmids, setVmids] = useState({});
            const [vmidFrom, setVmidFrom] = useState('');
            const [logins, setLogins] = useState({});
            const [open, setOpen] = useState({});
            const setNic = (id, i, patch) => { touched.current = true; setRows(p => ({ ...p, [id]: { ...p[id], nics: p[id].nics.map((n, j) => (j === i ? { ...n, ...patch } : n)) } })); };
            const setDisk = (id, i, patch) => { touched.current = true; setRows(p => ({ ...p, [id]: { ...p[id], disks: p[id].disks.map((d, j) => (j === i ? { ...d, ...patch } : d)) } })); };
            const setVmid = (id, v) => { touched.current = true; setVmids(p => ({ ...p, [id]: v })); };
            const setLogin = (id, patch) => { touched.current = true; setLogins(p => ({ ...p, [id]: { ...(p[id] || {}), ...patch } })); };
            // numbers the guests one after the other from the given VMID; the check says which are taken
            const fillVmids = () => {
                const from = parseInt(vmidFrom, 10);
                if (!Number.isFinite(from) || from < 100) return;
                touched.current = true;
                setVmids(Object.fromEntries(guests.map((g, i) => [g.id, String(from + i)])));
            };
            const toggle = (id) => setOpen(o => ({ ...o, [id]: !o[id] }));

            // the node's bridges and storages once a target is picked: a dry run of the first guest without maps
            // what was read belongs to its node (at), the check's answer too: another node's never stands in
            const [inv, setInv] = useState(null);
            const invAt = `${f.target_cluster}/${f.target_node}`;
            useEffect(() => {
                if (!targets || first == null || !f.target_cluster || !f.target_node || !f.target_storage) { setInv(null); return undefined; }
                let gone = false;
                const at = invAt;
                setInv(p => (p && p.state === 'ok' && p.at === at ? p : { state: 'loading', at }));
                v2pReadInventory(x.authFetch, sid, first, f).then(data => {
                    if (!gone) setInv(data && data.available ? { state: 'ok', available: data.available, at } : { state: 'error', at });
                });
                return () => { gone = true; };
            }, [!!targets, f.target_cluster, f.target_node, f.target_storage]);

            // the check: a dry run of the request; what it answers for a request that changed meanwhile lands nowhere
            const [review, setReview] = useState({ state: 'idle' });
            const itemsById = useMemo(() => {
                const out = {};
                ((review.data && review.data.items) || []).forEach(it => { if (it && it.vm_id != null) out[it.vm_id] = it; });
                return out;
            }, [review]);
            const winIds = guests.filter(g => crEbWin(osOf(g.id)) || !!((itemsById[g.id] || {}).windows_prep || {}).windows).map(g => g.id);
            const win = winIds.length > 0;
            const opt = { win, manage: mayManage };
            const key = JSON.stringify(crEbBody(f, guests, rows, vmids, logins, opt, true));
            const checkTok = useRef(0);
            const canCheck = !!(f.target_cluster && f.target_node && f.target_storage && guests.length);
            const runCheck = () => {
                if (!canCheck) return;
                const my = ++checkTok.current;
                const sent = key;
                const where = invAt;
                setReview(p => ({ ...p, state: 'loading', key: sent }));
                crEbCheck(x.authFetch, sid, sent, t).then(data => {
                    if (!alive.current || checkTok.current !== my) return;
                    setReview({ state: 'ok', key: sent, data, at: new Date(), where });
                    // a row per adapter and disk of each guest, seeded from what the check found; a guest the
                    // check could not read (no adapters, no disks) gets its rows from a later check that could
                    setRows(prev => {
                        const out = { ...prev };
                        (data.items || []).forEach(it => {
                            const had = it && out[it.vm_id];
                            if (!it || (had && (had.nics.length || had.disks.length))) return;
                            out[it.vm_id] = { nics: (it.nics || []).map(n => ({ index: n.index, bridge: '', vlan: '', skip: false })),
                                              disks: (it.disks || []).map(d => ({ index: d.index, storage: '', skip: false })) };
                        });
                        return out;
                    });
                });
            };
            const current = review.state === 'ok' && review.key === key;
            const avail = (review.data && review.where === invAt && review.data.available)
                || (inv && inv.state === 'ok' && inv.at === invAt ? inv.available : null);
            const bridges = avail && Array.isArray(avail.bridges) ? avail.bridges : null;
            const stores = avail && Array.isArray(avail.storages) ? avail.storages : null;

            const steps = ['target', ...(win ? ['windows'] : []), 'guests', 'review'];
            const [atId, setAtId] = useState('target');
            const [seen, setSeen] = useState(['target']);
            const stepId = steps.includes(atId) ? atId : 'guests';
            const at = steps.indexOf(stepId);
            const reached = Math.max(0, ...seen.map(s => steps.indexOf(s)));
            const [shown, setShown] = useState({});
            const [prepOpen, setPrepOpen] = useState(false);
            const headRef = useRef(null);
            const rootRef = useRef(null);
            const [focusReq, setFocusReq] = useState(0);
            const onChecked = stepId === 'guests' || stepId === 'review';
            useEffect(() => {
                if (onChecked && !current && !(review.state === 'loading' && review.key === key)) runCheck();
            }, [stepId]);

            // what is wrong with the fields of a step
            const vlanBad = (n) => !n.skip && crEwTrim(n.vlan) !== '' && !crEwWhole(n.vlan, 1, 4094);
            const vmidBad = (id) => crEwTrim(vmids[id]) !== '' && !crEwWhole(vmids[id], 100, 999999999);
            const errs = {
                target: [...crEwCheck('target', f, { nics: [] }), ...crEwCheck('transfer', f)],
                windows: win ? crEwCheck('windows', f) : [],
                guests: [...guests.filter(g => vmidBad(g.id)).map(g => ({ field: `vmid_${g.id}`, msg: 'crCwVmidRange' })),
                         ...guests.filter(g => rows[g.id] && rows[g.id].nics.some(vlanBad)).map(g => ({ field: `vlan_${g.id}`, msg: 'crCwWholeRange' }))],
                review: [],
            };
            const errMap = {};
            steps.forEach(s => {
                if (!shown[s]) return;
                errs[s].forEach(e => { if (!errMap[e.field]) errMap[e.field] = crFill(t(e.msg), e.args || {}); });
            });

            // what the start still waits for, besides the check
            const loginMissing = win && f.guest_prep && !(f.guest_user && f.guest_password) && guests.some(g => !crEbLogin(logins[g.id]));
            const points = [];
            if (targets && !f.target_storage) points.push({ k: 'target', step: 'target', text: t('crEsxiWizNoTarget'), short: t('crEsxiWizOpenTarget') });
            if (targets && !f.esxi_password) points.push({ k: 'password', step: 'target', text: t('crEsxiWizNoPassword'), short: t('crEsxiWizOpenPassword') });
            if (loginMissing) {
                points.push({ k: 'login', step: 'windows', text: t('esxiBulkGuestPrepNeedsLogin'), short: t('crEsxiWizOpenLogin'),
                              hook: { 'data-esxi-bulk-needs-login': '' } });
            }

            // a step change: the body back to the top, the step's heading takes the focus
            useEffect(() => {
                const box = rootRef.current && rootRef.current.closest('.cr-sb-dbody');
                if (box) box.scrollTop = 0;
                if (headRef.current) headRef.current.focus({ preventScroll: true });
            }, [stepId]);
            useEffect(() => {
                if (!focusReq || !rootRef.current) return;
                const el = rootRef.current.querySelector('[aria-invalid="true"]');
                if (el) { el.focus({ preventScroll: true }); el.scrollIntoView({ block: 'center' }); }
            }, [focusReq]);

            const [busy, setBusy] = useState(false);
            const [startErr, setStartErr] = useState('');
            const openStep = (id) => { setAtId(id); setSeen(s => (s.includes(id) ? s : [...s, id])); };
            // Review checks every step first: the first one with a marked field opens instead
            const goTo = (id) => {
                if (busy || id === stepId) return;
                const ahead = steps.indexOf(id) > at;
                const bad = ahead && steps.slice(0, steps.indexOf(id)).find(s => errs[s].length > 0);
                if (bad) { setShown(sh => ({ ...sh, [bad]: true })); openStep(bad); setFocusReq(n => n + 1); return; }
                openStep(id);
            };
            const next = () => {
                setShown(sh => ({ ...sh, [stepId]: true }));
                if (errs[stepId].length) { setFocusReq(n => n + 1); return; }
                goTo(steps[at + 1]);
            };
            const back = () => { if (at > 0) openStep(steps[at - 1]); };
            const leaveOut = (id) => { touched.current = true; setGuests(gs => gs.filter(g => g.id !== id)); };

            const may = !haReadOnly && x.may.migrate;
            const data = review.state === 'ok' ? review.data : null;
            const canStart = may && current && !!data && data.ok && !points.length && !busy && guests.length > 0;
            const start = async () => {
                if (!canStart) return;
                setBusy(true);
                setStartErr('');
                const r = await crEbPost(x.authFetch, sid, JSON.stringify(crEbBody(f, guests, rows, vmids, logins, opt, false)));
                if (!alive.current) return;
                setBusy(false);
                if (r.status === 202 && r.data && r.data.run) { x.bulkStarted(r.data.run); return; }
                // a refusal with the guests: the check of what was sent, so each says why
                if (r.data && Array.isArray(r.data.items)) {
                    setReview({ state: 'ok', key, at: new Date(), where: invAt, data: { ...r.data, ok: false, errors: [r.data.error, ...(r.data.errors || [])].filter(Boolean) } });
                }
                setStartErr(r.data.error || r.why || (r.status ? `HTTP ${r.status}` : t('connectionFailed')));
                if (headRef.current) headRef.current.focus({ preventScroll: true });
            };

            // Escape and Cancel ask before choices or a typed password go
            const [leave, setLeave] = useState(false);
            const cancel = () => {
                if (busy) return;
                if (touched.current) setLeave(true);
                else x.closeBulk();
            };
            const [scriptErr, setScriptErr] = useState(false);
            const downloadScript = async () => { setScriptErr(false); if (!(await v2pDownloadPrepScript(x.authFetch)) && alive.current) setScriptErr(true); };

            const onReview = stepId === 'review';
            const stepErrs = shown[stepId] ? errs[stepId] : [];
            let why = '';
            if (stepErrs.length) why = crFill(t('crCwWhyFields'), { n: stepErrs.length });
            else if (onChecked && review.state === 'loading') why = t('esxiBulkChecking');
            else if (onReview) {
                const open1 = [...(current && data && !data.ok ? [{ text: t('crEsxiReviewNotOk') }] : []),
                               ...(!current && review.state === 'ok' ? [{ text: t('v2pReviewStale') }] : []), ...points];
                why = open1.length === 1 ? open1[0].text : open1.length ? crFill(t('crEsxiWizOpenN'), { n: open1.length }) : '';
            } else {
                const later = points.filter(p => p.k !== 'target');
                if (later.length) why = crFill(t('crEsxiWizStillOpen'), { list: later.map(p => p.short).join(', ') });
            }
            if (onReview && !may && !why) why = t('crUpdWhyStandby');

            const names = guests.slice(0, 3).map(g => g.name || g.id);
            const sub = [crFill(t('crEsxiWizFrom'), { host: srv.name || srv.host }),
                `${names.join(', ')}${guests.length > 3 ? ` ${crFill(t('crEsxiBulkMore'), { n: guests.length - 3 })}` : ''}`].filter(Boolean).join(' · ');

            const w = {
                t, f, steps, targets: targets || [], inv: inv && inv.at === invAt ? inv : null, bridges, stores, guests, rows, vmids, vmidFrom, logins, open, review, current,
                itemsById, points, startErr, modeNote, prepOpen, win, winIds, mayManage, osOf,
                clusterName: x.clusterName || ((c) => c),
                set, setMany, setMode, setGuestPrep, setPrepOpen, setNic, setDisk, setVmid, setVmidFrom, setLogin, fillVmids, toggle,
                runCheck, goTo, leaveOut, downloadScript, vlanBad, vmidBad,
                id: crEwId,
                err: (field) => errMap[field] || '',
                ctl: (field, base) => ({ 'data-cr-cw-field': field, className: `${base}${errMap[field] ? ' cr-vc-invalid' : ''}`,
                                         'aria-invalid': errMap[field] ? 'true' : undefined,
                                         'aria-describedby': errMap[field] ? `${crEwId(field)}-err` : undefined }),
            };
            const View = CR_EB_VIEW[stepId];
            const footer = (
                <>
                    <span className="cr-cw-why" title={why} {...(onReview && why ? { 'data-esxi-bulk-start-why': '' } : {})} data-cr-cw-why="">{why}</span>
                    <CrButton onClick={cancel} disabled={busy} data-esxi-bulk-cancel="">{t('cancel')}</CrButton>
                    {at > 0 && <CrButton icon={<Icons.ArrowLeft />} onClick={back} disabled={busy} data-esxi-bulk-back="">{t('back')}</CrButton>}
                    {onReview ? (
                        <CrButton variant="primary" icon={<Icons.PlayCircle />} onClick={start} disabled={!canStart}
                            title={!canStart && why ? why : undefined} data-esxi-bulk-start="">
                            {busy ? t('esxiBulkStarting') : crFill(t('esxiBulkStart'), { n: guests.length })}
                        </CrButton>
                    ) : (
                        <CrButton variant="primary" onClick={next} disabled={!targets} data-esxi-bulk-next="">{t('next')}</CrButton>
                    )}
                </>
            );
            return (
                <>
                    <CrUpdDialog id="esxi-bulk" title={crFill(t(guests.length === 1 ? 'crEsxiBulkTitleOne' : 'crEsxiBulkTitle'), { n: guests.length })}
                        sub={sub} busy={busy} onCancel={cancel} footer={footer} wide sticky>
                        <div className="cr-cw cr-esxi-wiz" ref={rootRef} data-esxi-bulk={guests.length}>
                            {targets && <div className="cr-cw-stepbar">
                                <CrSteps id="esxi-bulk" steps={steps.map(s => ({ id: s, label: t(CR_EB_STEP_WORD[s]) }))} at={at} reached={reached}
                                    onPick={busy ? null : (n) => goTo(steps[n])} label={t('crCwSteps')} />
                                <span className="cr-cw-adv">
                                    {onChecked && (
                                        <CrButton variant="ghost" icon={<Icons.RotateCw className={review.state === 'loading' ? 'animate-spin' : undefined} />}
                                            onClick={runCheck} disabled={busy || !canCheck} data-esxi-bulk-check-again="">{t('v2pReviewCheckAgain')}</CrButton>
                                    )}
                                </span>
                            </div>}
                            <div className="cr-cw-step" data-esxi-bulk-step={stepId}>
                                <h3 tabIndex={-1} className="cr-sr-only" ref={headRef}>{t(CR_EB_STEP_WORD[stepId])}</h3>
                                {planRead.state === 'loading' && <CrNcState id="esxi-bulk-plan" kind="loading" data-esxi-bulk-plan="loading">{t('esxiBulkLoadingTargets')}</CrNcState>}
                                {planRead.state === 'error' && (
                                    <CrNcState id="esxi-bulk-plan" kind="error" onRetry={readPlan} data-esxi-bulk-plan="error">
                                        {crFill(t('crEsxiBulkTargetsFailed'), { why: planRead.error })}
                                    </CrNcState>
                                )}
                                {scriptErr && <CrUpdNote tone="error" id="esxi-bulk-script">{t('v2pGuestPrepScriptFailed')}</CrUpdNote>}
                                {targets && <View w={w} />}
                            </div>
                        </div>
                    </CrUpdDialog>
                    {leave && (
                        <CrNcConfirm id="esxi-bulk-leave" title={t('crEsxiBulkLeaveTitle')} goLabel={t('crEsxiWizLeaveGo')}
                            onCancel={() => setLeave(false)} onConfirm={() => { setLeave(false); x.closeBulk(); }}>
                            <p>{t('crEsxiWizLeaveText')}</p>
                        </CrNcConfirm>
                    )}
                </>
            );
        }
